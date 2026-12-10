/*
 * qg_resmgr.c - /dev/qguard/{stats,events,control} resource manager
 *
 * Runs in its own low-priority thread inside qguardd, so operators and
 * tooling can observe and steer the gateway with ordinary POSIX file I/O
 * (cat, echo, open/read/write from any language) without ever competing
 * with the real-time frame path. Rendering happens from a snapshot copied
 * under the lock, so the hot path is held for a memcpy, not for printf.
 *
 *   /dev/qguard/stats    r--r-----  live counters, per-group latency, policy sha256
 *   /dev/qguard/events   r--r-----  security events (coalesced, flood-proof)
 *   /dev/qguard/events.json r--r--- the same events as JSON Lines for SOC export
 *   /dev/qguard/control  rw-------  commands in, result of last command out
 *
 * stats/events are readable by root and by the telemetry group (qguardd -g),
 * not by everyone: what was detected, and how, is exactly the feedback a
 * compromised ECU would use to tune its next attempt.
 *
 * Commands (one per line, root only):
 *   mode enforce|monitor
 *   learn <seconds>                  discard learned models and learn again
 *   reload [file] [sha256=<hex>]     parse and atomically swap the policy; the
 *                                    file must live in the startup policy's
 *                                    directory and pass the ownership checks
 *   reset                            zero counters and the event ring
 *   help
 * Every command is written to stderr as an audit record with the caller's
 * kernel-attested pid and uid.
 *
 * Each open file has its own snapshot buffer (extended OCB), so concurrent
 * readers (qgtop + cat) never see each other's pages.
 *
 * SPDX-License-Identifier: MIT
 */
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* extended OCB: must be declared before <sys/iofunc.h> */
struct qg_ocb;
#define IOFUNC_OCB_T struct qg_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>

#include "qg_sha256.h"
#include "qg_shared.h"

#define OUT_MAX   32768
#define CMD_MAX   1024
#define MAX_OPEN  32                     /* concurrent telemetry handles */

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

struct qg_ocb {
    iofunc_ocb_t hdr;                    /* must be first */
    size_t       len;
    char         buf[OUT_MAX];
};

enum { F_STATS = 0, F_EVENTS = 1, F_JSON = 2, F_CONTROL = 3, F_COUNT };

static const char *const paths[F_COUNT] = {
    "/dev/qguard/stats", "/dev/qguard/events", "/dev/qguard/events.json",
    "/dev/qguard/control",
};
static const mode_t modes[F_COUNT] = { 0440, 0440, 0440, 0600 };

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attrs[F_COUNT];
static dispatch_t            *dpp;
static qg_shared_t           *sh;
static int                    open_count;    /* dispatch thread only */
static qg_snapshot_t          snap;          /* dispatch thread only */

/* ---- extended OCB --------------------------------------------------------- */

static IOFUNC_OCB_T *ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr)
{
    (void)ctp;
    (void)attr;
    if (open_count >= MAX_OPEN) {        /* bound memory held by readers */
        errno = ENFILE;
        return NULL;
    }
    struct qg_ocb *o = calloc(1, sizeof *o);
    if (o)
        open_count++;
    return o;
}

static void ocb_free(IOFUNC_OCB_T *ocb)
{
    if (ocb) {
        open_count--;
        free(ocb);
    }
}

static iofunc_funcs_t ocb_funcs = {
    .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free
};
static iofunc_mount_t mountpoint = { .funcs = &ocb_funcs };

static int file_of(const iofunc_attr_t *a)
{
    for (int i = 0; i < F_COUNT; i++)
        if (a == &attrs[i])
            return i;
    return -1;
}

static void regenerate(struct qg_ocb *o, int f)
{
    if (f == F_CONTROL) {
        pthread_mutex_lock(&sh->lock);
        int n = snprintf(o->buf, OUT_MAX, "%s", sh->last_result);
        pthread_mutex_unlock(&sh->lock);
        o->len = n < 0 ? 0 : (size_t)n;
    } else {
        pthread_mutex_lock(&sh->lock);
        qg_engine_snapshot(sh->eng, qg_now_ns(), &snap);
        pthread_mutex_unlock(&sh->lock);
        o->len = f == F_STATS  ? qg_render_stats(&snap, o->buf, OUT_MAX)
               : f == F_JSON   ? qg_render_events_json(&snap, o->buf, OUT_MAX)
                               : qg_render_events(&snap, o->buf, OUT_MAX);
    }
    if (o->len >= OUT_MAX)
        o->len = OUT_MAX - 1;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb)
{
    int status = iofunc_read_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;

    int f = file_of(ocb->hdr.attr);
    if (f < 0)
        return EBADF;

    /* a fresh read (offset 0) takes a fresh snapshot into this open file's
     * own buffer; continuation reads keep reading it, so `cat` never sees a
     * torn page even with several readers at once */
    if (ocb->hdr.offset == 0)
        regenerate(ocb, f);

    size_t want = _IO_READ_GET_NBYTES(msg);
    size_t off = (size_t)ocb->hdr.offset;
    size_t left = ocb->len > off ? ocb->len - off : 0;
    size_t n = left < want ? left : want;
    int nparts = 0;

    if (n > 0) {
        SETIOV(ctp->iov, ocb->buf + off, n);
        _IO_SET_READ_NBYTES(ctp, n);
        ocb->hdr.offset += n;
        nparts = 1;
    } else {
        _IO_SET_READ_NBYTES(ctp, 0);
    }
    if (want > 0)
        ocb->hdr.attr->flags |= IOFUNC_ATTR_ATIME;
    return _RESMGR_NPARTS(nparts);
}

/* ---- control commands ----------------------------------------------------- */

typedef struct {
    int pid;
    int uid;
} caller_t;

static void result(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void result(const char *fmt, ...)
{
    /* caller holds sh->lock */
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(sh->last_result, sizeof sh->last_result, fmt, ap);
    va_end(ap);
}

/* Copy for logging with control characters neutralised (no log injection). */
static void sanitize(char *dst, size_t len, const char *src)
{
    size_t i = 0;
    for (; src && *src && i + 1 < len; src++, i++)
        dst[i] = (*src >= 0x20 && *src < 0x7F) ? *src : '?';
    dst[i] = '\0';
}

static void audit(const caller_t *who, const char *cmd, const char *arg)
{
    char c[64], a[160], r[200];
    sanitize(c, sizeof c, cmd);
    sanitize(a, sizeof a, arg);
    pthread_mutex_lock(&sh->lock);
    sanitize(r, sizeof r, sh->last_result);
    size_t n = strlen(sh->last_result);  /* results end in '\n': drop it, not '?' */
    if (n && n < sizeof r && sh->last_result[n - 1] == '\n')
        r[n - 1] = '\0';
    pthread_mutex_unlock(&sh->lock);
    fprintf(stderr, "qguardd: audit: pid=%d uid=%d cmd=\"%s%s%s\" -> %s\n",
            who->pid, who->uid, c, arg ? " " : "", a, r);
}

/* Strict number for `learn`: finite, 0 < s <= QG_MAX_LEARN_S. */
static int parse_seconds(const char *s, double *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (errno || end == s || *end != '\0' || !isfinite(v) || v <= 0 || v > QG_MAX_LEARN_S)
        return -1;
    *out = v;
    return 0;
}

/*
 * Reload is confined to the directory the startup policy came from. A bare
 * name is looked up there; a path must resolve (symlinks and .. included)
 * to a file directly inside it. Otherwise `reload /etc/shadow` would make the
 * gateway read an arbitrary file and echo its first token in a parse error.
 */
static int resolve_policy(const char *arg, char *out, size_t outlen, const char **why)
{
    char cand[PATH_MAX], real[PATH_MAX], dir[QG_PATH_LEN + 1];
    pthread_mutex_lock(&sh->lock);
    snprintf(dir, sizeof dir, "%s", sh->policy_dir);
    if (!arg)
        snprintf(cand, sizeof cand, "%s", sh->policy_path);
    pthread_mutex_unlock(&sh->lock);

    if (arg) {
        int n = strchr(arg, '/') ? snprintf(cand, sizeof cand, "%s", arg)
                                 : snprintf(cand, sizeof cand, "%s/%s", dir, arg);
        if (n < 0 || (size_t)n >= sizeof cand) {
            *why = "path too long";
            return -1;
        }
    }
    if (!realpath(cand, real)) {
        *why = strerror(errno);
        return -1;
    }
    size_t dl = strlen(dir);
    int in_dir = dl > 0 && strncmp(real, dir, dl) == 0 &&
                 (dir[dl - 1] == '/' || real[dl] == '/');
    const char *leaf = in_dir ? real + dl + (dir[dl - 1] == '/' ? 0 : 1) : NULL;
    if (!in_dir || !*leaf || strchr(leaf, '/')) {
        *why = "outside the policy directory";
        return -1;
    }
    if (strlen(real) >= outlen) {
        *why = "path too long";
        return -1;
    }
    snprintf(out, outlen, "%s", real);
    return 0;
}

static void do_reload(const char *arg, const char *arg2)
{
    /* `reload sha256=<hex>` reloads the current file with a pin */
    if (arg && strncmp(arg, "sha256=", 7) == 0 && !arg2) {
        arg2 = arg;
        arg = NULL;
    }
    uint8_t pin[QG_SHA256_LEN];
    int pinned = 0;
    if (arg2) {
        if (strncmp(arg2, "sha256=", 7) != 0 || qg_sha256_parse_hex(arg2 + 7, pin) != 0) {
            pthread_mutex_lock(&sh->lock);
            result("error: expected sha256=<64 hex digits>\n");
            pthread_mutex_unlock(&sh->lock);
            return;
        }
        pinned = 1;
    }

    char path[QG_PATH_LEN], err[256];
    const char *why = NULL;
    if (resolve_policy(arg, path, sizeof path, &why) != 0) {
        pthread_mutex_lock(&sh->lock);
        result("error: reload rejected, previous policy kept: %s\n", why);
        pthread_mutex_unlock(&sh->lock);
        return;
    }

    /* parse outside the lock; swap pointers inside it */
    qg_policy_t *np = calloc(1, sizeof *np);
    if (!np) {
        pthread_mutex_lock(&sh->lock);
        result("error: out of memory\n");
        pthread_mutex_unlock(&sh->lock);
        return;
    }
    qg_policy_load_opts_t o = { 1, sh->trusted_uid, pinned ? pin : NULL };
    int rc = qg_policy_load_file_ex(np, path, &o, err, sizeof err);
    pthread_mutex_lock(&sh->lock);
    if (rc != 0) {
        result("error: reload rejected, previous policy kept: %s\n", err);
        pthread_mutex_unlock(&sh->lock);
        free(np);
        return;
    }
    qg_policy_t *old = sh->pol;
    sh->pol = np;
    qg_engine_set_policy(sh->eng, np, qg_now_ns());
    snprintf(sh->policy_path, sizeof sh->policy_path, "%s", path);
    char hex[QG_SHA256_HEX_LEN], tail[96];
    qg_sha256_hex(np->sha256, hex);
    snprintf(tail, sizeof tail, " (sha256 %s)", hex);
    result("ok: policy reloaded from %s%s\n", path, tail);
    pthread_mutex_unlock(&sh->lock);
    free(old);                           /* no reader can still hold it */
}

static void run_command(char *line, const caller_t *who)
{
    char *save = NULL;
    char *cmd = strtok_r(line, " \t\r", &save);
    char *arg = strtok_r(NULL, " \t\r", &save);
    char *arg2 = strtok_r(NULL, " \t\r", &save);
    char *extra = strtok_r(NULL, " \t\r", &save);
    if (!cmd)
        return;

    if (strcmp(cmd, "reload") == 0 && !extra) {
        do_reload(arg, arg2);
        audit(who, cmd, arg);
        return;
    }

    double secs = 0;
    char c[48];
    sanitize(c, sizeof c, cmd);          /* echoed back through the control file */
    pthread_mutex_lock(&sh->lock);
    if (arg2 || extra) {
        result("error: too many arguments to '%s' (try: help)\n", c);
    } else if (strcmp(cmd, "mode") == 0 && arg && strcmp(arg, "enforce") == 0) {
        sh->eng->mode = QG_MODE_ENFORCE;
        result("ok: mode enforce\n");
    } else if (strcmp(cmd, "mode") == 0 && arg && strcmp(arg, "monitor") == 0) {
        sh->eng->mode = QG_MODE_MONITOR;
        result("ok: mode monitor (statistical anomalies are forwarded)\n");
    } else if (strcmp(cmd, "learn") == 0 && parse_seconds(arg, &secs) == 0) {
        qg_engine_relearn(sh->eng, qg_now_ns(), secs);
        result("ok: relearning for %g seconds\n", secs);
    } else if (strcmp(cmd, "learn") == 0) {
        result("error: learn needs seconds in (0, 3600]\n");
    } else if (strcmp(cmd, "reset") == 0 && !arg) {
        qg_engine_reset_counters(sh->eng);
        result("ok: counters reset\n");
    } else if (strcmp(cmd, "help") == 0) {
        result("commands: mode enforce|monitor | learn <s> | "
               "reload [file] [sha256=<hex>] | reset\n");
    } else {
        result("error: unknown command '%s%s' (try: help)\n", c, arg ? " ..." : "");
    }
    pthread_mutex_unlock(&sh->lock);
    audit(who, cmd, arg);
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
    int status = iofunc_write_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    if (file_of(ocb->hdr.attr) != F_CONTROL)
        return EROFS;                    /* even root cannot write the stats */

    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes > CMD_MAX)
        return EFBIG;

    char buf[CMD_MAX + 1];
    if (nbytes > 0 && resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i)) == -1)
        return errno;
    buf[nbytes] = '\0';
    if (memchr(buf, '\0', nbytes))
        return EINVAL;                   /* commands are text */

    /* kernel-attested caller for the audit trail */
    caller_t who = { ctp->info.pid, -1 };
    struct _client_info ci;
    if (ConnectClientInfo(ctp->info.scoid, &ci, 0) != -1)
        who.uid = (int)ci.cred.euid;

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
        run_command(line, &who);

    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    if (nbytes > 0)
        ocb->hdr.attr->flags |= IOFUNC_ATTR_MTIME | IOFUNC_ATTR_CTIME;
    return _RESMGR_NPARTS(0);
}

static void *dispatch_thread(void *arg)
{
    (void)arg;
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) {
        fprintf(stderr, "qguardd: dispatch_context_alloc failed\n");
        return NULL;
    }
    for (;;) {
        dispatch_context_t *next = dispatch_block(ctp);
        if (!next) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "qguardd: dispatch_block: %s\n", strerror(errno));
            break;
        }
        ctp = next;
        dispatch_handler(ctp);
    }
    return NULL;
}

int qg_resmgr_start(qg_shared_t *shared)
{
    sh = shared;
    dpp = dispatch_create();
    if (!dpp) {
        perror("qguardd: dispatch_create");
        return -1;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read;
    io_funcs.read64 = io_read;
    io_funcs.write = io_write;
    io_funcs.write64 = io_write;

    for (int i = 0; i < F_COUNT; i++) {
        iofunc_attr_init(&attrs[i], S_IFNAM | modes[i], NULL, NULL);
        attrs[i].uid = 0;                               /* owner: root */
        attrs[i].gid = i == F_CONTROL ? 0 : (gid_t)sh->telemetry_gid;
        attrs[i].mount = &mountpoint;                   /* per-open buffers */
        if (resmgr_attach(dpp, &rattr, paths[i], _FTYPE_ANY, 0,
                          &connect_funcs, &io_funcs, &attrs[i]) == -1) {
            fprintf(stderr, "qguardd: resmgr_attach(%s): %s\n", paths[i], strerror(errno));
            return -1;
        }
    }

    /* priority is fixed at creation, so it does not depend on abilities the
     * main thread drops a moment later */
    pthread_t tid;
    pthread_attr_t pa;
    struct sched_param sp = { .sched_priority = sh->resmgr_prio };
    pthread_attr_init(&pa);
    pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED);
    pthread_attr_setinheritsched(&pa, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&pa, SCHED_RR);
    pthread_attr_setschedparam(&pa, &sp);
    int rc = pthread_create(&tid, &pa, dispatch_thread, NULL);
    pthread_attr_destroy(&pa);
    if (rc != 0) {
        fprintf(stderr, "qguardd: pthread_create: %s\n", strerror(rc));
        return -1;
    }
    return 0;
}
