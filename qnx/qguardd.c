/*
 * qguardd.c - QGuard zero-trust in-vehicle network gateway for QNX 8.0
 *
 * Every ECU is a separate QNX process. ECUs never talk to each other directly:
 * each CAN frame is a synchronous MsgSend() to qguardd, which authorizes it
 * and replies with a verdict. What this daemon relies on that a plain CAN bus
 * (or a Linux socket) cannot offer:
 *
 *   - Kernel-attested identity. The uid and pid of the sender come from the
 *     microkernel (ConnectClientInfo / MsgReceive info), so an infotainment
 *     process cannot claim to be the brake ECU, and a second process cannot
 *     silently start producing an identifier owned by another process.
 *   - Priority-ordered receive + priority inheritance. A 5 ms brake frame
 *     sent at priority 40 is received ahead of a flood queued at priority 10,
 *     and qguardd processes it at priority 40.
 *   - Fault isolation. A crashing or hostile ECU process cannot corrupt the
 *     gateway's address space; when it dies, the kernel sends us a disconnect
 *     pulse and we release whatever it owned.
 *   - Least privilege. Once the gateway's names are attached, it can drop to
 *     an unprivileged uid (-U) and permanently drops the abilities it no
 *     longer needs (procmgr_ability).
 *
 * Telemetry and control live in the path space via a resource manager:
 *   cat /dev/qguard/stats      live counters, latency, decision cost, policy sha256
 *   cat /dev/qguard/events     security events (coalesced, flood-proof)
 *   echo "mode monitor" > /dev/qguard/control
 *
 * SPDX-License-Identifier: MIT
 */
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>

#include "qg_engine.h"
#include "qg_policy.h"
#include "qg_sha256.h"
#include "qg_shared.h"
#include "qguard_proto.h"

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#define PULSE_TICK          (_PULSE_CODE_MINAVAIL + 1)
#define CLIENT_SLOTS        256
/* Connection quotas: a compromised process opening hundreds of connections
 * must not exhaust the table and lock out a restarting safety ECU. */
#define MAX_CONN_PER_UID    8      /* a real ECU needs 1                     */
#define MAX_CONN_UNBOUND    16     /* total for uids not bound in the policy */
#define MAX_LATENCY_US      10000000ull   /* ignore implausible tx_ns (> 10 s) */

typedef union {
    uint16_t       type;
    struct _pulse  pulse;
    qg_msg_frame_t frame;
} rx_msg_t;

/* scoid -> kernel-attested credentials, filled once per connection */
typedef struct {
    int      scoid;
    int      used;
    uint32_t pid;
    uint32_t euid;
} client_t;

static client_t        clients[CLIENT_SLOTS];
static qg_shared_t     g_sh;
static volatile sig_atomic_t g_stop;
static int             g_verbose;
static int             g_opaque;          /* -Q: do not reveal drop reasons */
static uint64_t        g_cycles_per_sec;
static uint64_t        g_refused_conn;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* caller holds g_sh.lock (reads the live policy) */
static int uid_bound_in_policy(uint32_t uid)
{
    const qg_policy_t *p = g_sh.pol;
    for (int i = 0; p && i < p->necus; i++)
        if (p->ecus[i].uid == uid || p->ecus[i].uid == QG_UID_ANY)
            return 1;
    return 0;
}

static int quota_ok(uint32_t euid)
{
    int same_uid = 0, unbound = 0;
    pthread_mutex_lock(&g_sh.lock);
    int bound = uid_bound_in_policy(euid);
    for (int i = 0; i < CLIENT_SLOTS; i++) {
        if (!clients[i].used)
            continue;
        if (clients[i].euid == euid)
            same_uid++;
        if (!bound && !uid_bound_in_policy(clients[i].euid))
            unbound++;
    }
    pthread_mutex_unlock(&g_sh.lock);
    if (same_uid >= MAX_CONN_PER_UID)
        return 0;
    if (!bound && unbound >= MAX_CONN_UNBOUND)
        return 0;
    return 1;
}

static client_t *client_lookup(int scoid, int create)
{
    unsigned h = (unsigned)scoid % CLIENT_SLOTS;
    for (unsigned i = 0; i < CLIENT_SLOTS; i++) {
        client_t *c = &clients[(h + i) % CLIENT_SLOTS];
        if (c->used && c->scoid == scoid)
            return c;
        if (!c->used) {
            if (!create)
                return NULL;
            struct _client_info ci;
            if (ConnectClientInfo(scoid, &ci, 0) == -1)
                return NULL;
            if (!quota_ok((uint32_t)ci.cred.euid)) {
                g_refused_conn++;
                return NULL;
            }
            c->used = 1;
            c->scoid = scoid;
            c->pid = (uint32_t)ci.pid;
            c->euid = (uint32_t)ci.cred.euid;
            return c;
        }
    }
    return NULL;   /* table full: refuse rather than guess */
}

static void client_forget(int scoid)
{
    client_t *c = client_lookup(scoid, 0);
    if (!c)
        return;
    pthread_mutex_lock(&g_sh.lock);
    qg_engine_release_producer(g_sh.eng, c->pid);
    pthread_mutex_unlock(&g_sh.lock);

    /* delete with backward-shift so linear probing stays correct */
    unsigned i = (unsigned)(c - clients);
    c->used = 0;
    for (unsigned j = (i + 1) % CLIENT_SLOTS; clients[j].used; j = (j + 1) % CLIENT_SLOTS) {
        client_t tmp = clients[j];
        clients[j].used = 0;
        unsigned h = (unsigned)tmp.scoid % CLIENT_SLOTS;
        while (clients[h].used)
            h = (h + 1) % CLIENT_SLOTS;
        clients[h] = tmp;
    }
}

static uint64_t cycles_to_ns(uint64_t cycles)
{
    if (g_cycles_per_sec == 0)
        return 0;
    return (uint64_t)((double)cycles * 1e9 / (double)g_cycles_per_sec);
}

static void handle_frame(int rcvid, const struct _msg_info *info, const qg_msg_frame_t *m)
{
    qg_msg_reply_t reply = { QG_ACT_DROP, QG_R_MALFORMED, 0 };

    /* exact size only: a short message would leave stale bytes from the
     * previous one in the receive buffer */
    if (info->msglen != sizeof *m || info->srcmsglen != sizeof *m ||
        m->version != QG_PROTO_VERSION) {
        MsgError(rcvid, EINVAL);
        return;
    }

    client_t *c = client_lookup(info->scoid, 1);
    if (!c) {
        MsgError(rcvid, EAGAIN);
        return;
    }

    qg_frame_t f;
    f.ecu_id = m->ecu_id;
    f.sender_uid = c->euid;              /* from the kernel, not the message */
    f.producer = c->pid;                 /* from the kernel, not the message */
    f.can_id = m->can_id;
    f.dlc = m->dlc;
    memcpy(f.data, m->data, sizeof f.data);

    pthread_mutex_lock(&g_sh.lock);
    uint64_t now = qg_now_ns();
    uint64_t c0 = ClockCycles();
    qg_verdict_t v = qg_engine_inspect(g_sh.eng, &f, now);
    uint64_t c1 = ClockCycles();
    /* tx_ns is supplied by the sender. Only count it once the sender is
     * proven to be that group's ECU, and only if plausible, so a spoofer
     * cannot poison the brake group's latency figures. */
    uint64_t gw_ns = now > m->tx_ns ? now - m->tx_ns : 0;
    qg_engine_record_decide(g_sh.eng, cycles_to_ns(c1 - c0));
    if (v.group >= 0 && v.reason != QG_R_UNKNOWN_ECU && v.reason != QG_R_IDENTITY &&
        m->tx_ns != 0 && gw_ns / 1000 <= MAX_LATENCY_US)
        qg_engine_record_latency(g_sh.eng, v.group, gw_ns / 1000);
    pthread_mutex_unlock(&g_sh.lock);

    reply.action = v.action;
    reply.reason = v.reason;
    if (g_opaque) {
        /* -Q: senders learn only forward/drop, never which detector fired
         * (an ALERT in monitor mode would otherwise reveal it too) */
        if (reply.action == QG_ACT_ALERT)
            reply.action = QG_ACT_FORWARD;
        reply.reason = reply.action == QG_ACT_DROP ? -1 : QG_R_OK;
    }
    reply.gw_ns = gw_ns;
    MsgReply(rcvid, EOK, &reply, sizeof reply);

    if (g_verbose && v.reason != QG_R_OK)
        fprintf(stderr, "qguardd: %-5s %-12s ecu=%u id=0x%03X pid=%u uid=%u prio=%d\n",
                qg_action_str(v.action), qg_reason_str(v.reason), f.ecu_id, f.can_id,
                f.producer, f.sender_uid, info->priority);
}

static void drop_abilities(void)
{
    /* Gateway needs none of these after start-up; LOCK makes it permanent. */
    const unsigned flags = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT |
                           PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK;
    int rc = procmgr_ability(0,
                             flags | PROCMGR_AID_SPAWN,
                             flags | PROCMGR_AID_FORK,
                             flags | PROCMGR_AID_PATHSPACE,
                             flags | PROCMGR_AID_SETUID,
                             flags | PROCMGR_AID_SETGID,
                             flags | PROCMGR_AID_IO,
                             flags | PROCMGR_AID_INTERRUPT,
                             flags | PROCMGR_AID_MEM_PHYS,
                             PROCMGR_AID_EOL);
    if (rc != EOK)
        fprintf(stderr, "qguardd: warning: procmgr_ability: %s\n", strerror(rc));
    else
        printf("qguardd: dropped spawn/fork/pathspace/setuid/setgid/io/irq/physmem abilities\n");
}

/* ---- strict command-line parsing ----------------------------------------- */

static int parse_long(const char *s, long lo, long hi, long *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

static int parse_double(const char *s, double lo, double hi, double *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (errno || end == s || *end != '\0' || !isfinite(v) || v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

/* "uid" or "uid:gid" */
static int parse_ids(const char *s, long *uid, long *gid)
{
    char tmp[32];
    if (!s || strlen(s) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", s);
    char *colon = strchr(tmp, ':');
    if (colon)
        *colon = '\0';
    if (parse_long(tmp, 1, 0x7FFFFFFF, uid) != 0)      /* not root */
        return -1;
    if (!colon) {
        *gid = *uid;
        return 0;
    }
    return parse_long(colon + 1, 1, 0x7FFFFFFF, gid);
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s -p <policy> [-l learn_s] [-m enforce|monitor] [-P prio] [-R prio]\n"
            "          [-H sha256] [-U uid[:gid]] [-g gid] [-Q] [-v]\n"
            "  -p  policy file (required; must not be writable by non-root users)\n"
            "  -l  learning window in seconds, 0..3600 (default 10, 0 = no learning)\n"
            "  -m  enforce (default): statistical anomalies are dropped\n"
            "      monitor: statistical anomalies are forwarded and logged\n"
            "  -P  gateway thread base priority (default 10; inherits sender priority)\n"
            "  -R  resource manager thread priority (default 8)\n"
            "  -H  refuse to start unless the policy file has this SHA-256\n"
            "  -U  after attaching names, run as this unprivileged uid (and gid)\n"
            "  -g  group allowed to read /dev/qguard/stats and events (default 0)\n"
            "  -Q  opaque verdicts: do not tell senders why a frame was dropped\n"
            "  -v  log every non-OK verdict to stderr\n", argv0);
}

int main(int argc, char **argv)
{
    const char *policy_path = NULL, *pin_hex = NULL;
    double learn_s = 10.0;
    qg_mode_t mode = QG_MODE_ENFORCE;
    long base_prio = 10, rm_prio = 8, run_uid = -1, run_gid = -1, tel_gid = 0;
    int opt;
    int pmin = sched_get_priority_min(SCHED_RR), pmax = sched_get_priority_max(SCHED_RR);
    if (pmin < 1)
        pmin = 1;
    if (pmax < pmin)
        pmax = 63;

    while ((opt = getopt(argc, argv, "p:l:m:P:R:H:U:g:Qvh")) != -1) {
        int bad = 0;
        switch (opt) {
        case 'p': policy_path = optarg; break;
        case 'l': bad = parse_double(optarg, 0, QG_MAX_LEARN_S, &learn_s); break;
        case 'm':
            if (strcmp(optarg, "monitor") == 0) mode = QG_MODE_MONITOR;
            else if (strcmp(optarg, "enforce") == 0) mode = QG_MODE_ENFORCE;
            else bad = 1;
            break;
        case 'P': bad = parse_long(optarg, pmin, pmax, &base_prio); break;
        case 'R': bad = parse_long(optarg, pmin, pmax, &rm_prio); break;
        case 'H': pin_hex = optarg; break;
        case 'U': bad = parse_ids(optarg, &run_uid, &run_gid); break;
        case 'g': bad = parse_long(optarg, 0, 0x7FFFFFFF, &tel_gid); break;
        case 'Q': g_opaque = 1; break;
        case 'v': g_verbose = 1; break;
        case 'h': usage(argv[0]); return EXIT_SUCCESS;
        default:  usage(argv[0]); return EXIT_FAILURE;
        }
        if (bad) {
            fprintf(stderr, "qguardd: invalid value for -%c: '%s'\n", opt, optarg);
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (!policy_path || optind != argc) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* ---- policy + engine ------------------------------------------------ */
    uint8_t pin[QG_SHA256_LEN];
    if (pin_hex && qg_sha256_parse_hex(pin_hex, pin) != 0) {
        fprintf(stderr, "qguardd: -H needs 64 hex digits\n");
        return EXIT_FAILURE;
    }
    char real[PATH_MAX];
    if (!realpath(policy_path, real)) {
        fprintf(stderr, "qguardd: policy %s: %s\n", policy_path, strerror(errno));
        return EXIT_FAILURE;
    }
    if (strlen(real) >= sizeof g_sh.policy_path) {
        fprintf(stderr, "qguardd: policy path too long\n");
        return EXIT_FAILURE;
    }

    char err[256];
    qg_policy_t *pol = calloc(1, sizeof *pol);
    qg_engine_t *eng = calloc(1, sizeof *eng);
    if (!pol || !eng) {
        fprintf(stderr, "qguardd: out of memory\n");
        return EXIT_FAILURE;
    }
    uint32_t trusted = run_uid > 0 ? (uint32_t)run_uid : (uint32_t)geteuid();
    qg_policy_load_opts_t lo = { 1, trusted, pin_hex ? pin : NULL };
    if (qg_policy_load_file_ex(pol, real, &lo, err, sizeof err) != 0) {
        fprintf(stderr, "qguardd: policy error: %s\n", err);
        return EXIT_FAILURE;
    }
    if (pol->default_allow)
        fprintf(stderr, "qguardd: WARNING: policy uses 'default allow' (not zero-trust)\n");
    qg_engine_init(eng, pol, qg_now_ns(), learn_s, mode);

    pthread_mutexattr_t ma;
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&g_sh.lock, &ma);
    pthread_mutexattr_destroy(&ma);
    g_sh.eng = eng;
    g_sh.pol = pol;
    g_sh.resmgr_prio = (int)rm_prio;
    g_sh.trusted_uid = trusted;
    g_sh.telemetry_gid = (int)tel_gid;
    snprintf(g_sh.policy_path, sizeof g_sh.policy_path, "%s", real);
    snprintf(g_sh.policy_dir, sizeof g_sh.policy_dir, "%s", real);
    char *slash = strrchr(g_sh.policy_dir, '/');
    if (slash == g_sh.policy_dir)
        slash[1] = '\0';                  /* policy in "/" */
    else if (slash)
        *slash = '\0';
    snprintf(g_sh.last_result, sizeof g_sh.last_result, "ok: started\n");

    g_cycles_per_sec = SYSPAGE_ENTRY(qtime)->cycles_per_sec;

    /* Real-time hygiene: no page faults on the hot path. */
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1)
        fprintf(stderr, "qguardd: warning: mlockall: %s\n", strerror(errno));

    /* ---- names: message-passing service + /dev/qguard ------------------- */
    name_attach_t *attach = name_attach(NULL, QG_SERVICE_NAME, 0);
    if (!attach) {
        fprintf(stderr, "qguardd: name_attach(%s): %s\n", QG_SERVICE_NAME, strerror(errno));
        return EXIT_FAILURE;
    }
    if (qg_resmgr_start(&g_sh) != 0) {
        fprintf(stderr, "qguardd: cannot start resource manager\n");
        return EXIT_FAILURE;
    }

    /* 1 Hz housekeeping pulse closes the learning window even when idle
     * (qg_engine_inspect also closes it, so a failure here is not fatal). */
    int self_coid = ConnectAttach(0, 0, attach->chid, _NTO_SIDE_CHANNEL, 0);
    if (self_coid == -1) {
        fprintf(stderr, "qguardd: warning: ConnectAttach: %s (no housekeeping tick)\n",
                strerror(errno));
    } else {
        struct sigevent tick_ev;
        SIGEV_PULSE_INIT(&tick_ev, self_coid, base_prio, PULSE_TICK, 0);
        timer_t tick_timer;
        struct itimerspec its = { { 1, 0 }, { 1, 0 } };
        if (timer_create(CLOCK_MONOTONIC, &tick_ev, &tick_timer) != 0 ||
            timer_settime(tick_timer, 0, &its, NULL) != 0)
            fprintf(stderr, "qguardd: warning: tick timer: %s\n", strerror(errno));
    }

    struct sched_param sp = { .sched_priority = (int)base_prio };
    int prc = pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    if (prc != EOK)
        fprintf(stderr, "qguardd: warning: priority %ld: %s\n", base_prio, strerror(prc));

    /* ---- least privilege -------------------------------------------------- */
    if (run_uid > 0) {
        /* supplementary groups first: setgid/setuid leave root's groups */
        if (setgroups(0, NULL) == -1 || setgid((gid_t)run_gid) == -1 ||
            setuid((uid_t)run_uid) == -1) {
            fprintf(stderr, "qguardd: cannot drop to uid %ld: %s\n", run_uid, strerror(errno));
            return EXIT_FAILURE;
        }
        if (setuid(0) == 0) {            /* must be irreversible */
            fprintf(stderr, "qguardd: privilege drop is reversible; refusing to run\n");
            return EXIT_FAILURE;
        }
        printf("qguardd: running as uid %ld gid %ld\n", run_uid, run_gid);
    }
    drop_abilities();

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    char hex[QG_SHA256_HEX_LEN];
    qg_sha256_hex(pol->sha256, hex);
    printf("qguardd: serving '%s' (policy %s, %d groups, %d ecus, mode %s, learning %.1fs%s)\n"
           "qguardd: policy sha256 %s\n",
           QG_SERVICE_NAME, pol->source, pol->ngroups, pol->necus,
           mode == QG_MODE_ENFORCE ? "enforce" : "monitor", learn_s,
           g_opaque ? ", opaque verdicts" : "", hex);
    fflush(stdout);

    /* ---- receive loop ---------------------------------------------------- */
    rx_msg_t msg;
    struct _msg_info info;
    while (!g_stop) {
        int rcvid = MsgReceive(attach->chid, &msg, sizeof msg, &info);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            perror("qguardd: MsgReceive");
            break;
        }

        if (rcvid == 0) {                       /* pulse */
            switch (msg.pulse.code) {
            case _PULSE_CODE_DISCONNECT:
                client_forget(msg.pulse.scoid);
                ConnectDetach(msg.pulse.scoid);
                break;
            case PULSE_TICK:
                pthread_mutex_lock(&g_sh.lock);
                qg_engine_tick(g_sh.eng, qg_now_ns());
                pthread_mutex_unlock(&g_sh.lock);
                break;
            case _PULSE_CODE_UNBLOCK:            /* we reply immediately anyway */
            default:
                break;
            }
            continue;
        }

        if (info.msglen < (ssize_t)sizeof msg.type) {  /* too short to have a type */
            MsgError(rcvid, EINVAL);
            continue;
        }
        if (msg.type == _IO_CONNECT) {          /* from name_open() */
            MsgReply(rcvid, EOK, NULL, 0);
            continue;
        }
        if (msg.type > _IO_BASE && msg.type <= _IO_MAX) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        if (msg.type == QG_MSG_FRAME) {
            handle_frame(rcvid, &info, &msg.frame);
            continue;
        }
        MsgError(rcvid, ENOSYS);
    }

    printf("qguardd: shutting down (%llu connections refused by quota)\n",
           (unsigned long long)g_refused_conn);
    name_detach(attach, 0);
    return EXIT_SUCCESS;
}
