/*
 * qg_policy.c - policy parser
 *
 * Grammar (one statement per line, '#' starts a comment):
 *
 *   group   <name> <tag> [rate=<hz>] [timing=drop|alert]
 *   ecu     <ecu_id> <group> <name> [uid=<uid>|uid=any] [rate=<hz>]
 *   allow   <group> <can_id>[-<can_id>]
 *   default deny|allow
 *
 * Numbers accept decimal or 0x-hex.
 *
 * SPDX-License-Identifier: MIT
 */
#include "qg_policy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_TOK 8

static void set_err(char *err, size_t len, int line, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static void set_err(char *err, size_t len, int line, const char *fmt, ...)
{
    if (!err || len == 0)
        return;
    int n = snprintf(err, len, "line %d: ", line);
    if (n < 0 || (size_t)n >= len)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err + n, len - (size_t)n, fmt, ap);
    va_end(ap);
}

/*
 * Strict unsigned parse: decimal ("0", "2002") or hex ("0x7FF"). Rejects
 * signs, whitespace, empty strings, overflow, and decimal numbers with a
 * leading zero. strtoul(..., 0) would read "0100" as octal 64, so a typo in
 * a uid= binding could silently authorize the wrong process.
 */
static int parse_u32(const char *s, uint32_t *out)
{
    if (!s || !*s)
        return -1;
    int base = 10;
    const char *d = s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        d = s + 2;
        if (!*d)
            return -1;
    } else if (s[0] == '0' && s[1] != '\0') {
        return -1;                              /* ambiguous leading zero */
    }
    for (const char *c = d; *c; c++) {
        int ok = (*c >= '0' && *c <= '9') ||
                 (base == 16 && ((*c >= 'a' && *c <= 'f') || (*c >= 'A' && *c <= 'F')));
        if (!ok)
            return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(d, &end, base);
    if (errno || end == d || *end != '\0' || v > 0xFFFFFFFFull)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

static int valid_name(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= QG_NAME_LEN)
        return 0;
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

int qg_policy_find_group(const qg_policy_t *p, const char *name)
{
    for (int i = 0; i < p->ngroups; i++)
        if (strcmp(p->groups[i].name, name) == 0)
            return i;
    return -1;
}

static int do_group(qg_policy_t *p, char **t, int nt, int line, char *err, size_t el)
{
    uint32_t tag, rate = 0;
    int have_rate = 0, have_timing = 0, timing_alert = 0;
    if (nt < 3 || nt > 5) {
        set_err(err, el, line, "usage: group <name> <tag> [rate=<hz>] [timing=drop|alert]");
        return -1;
    }
    if (!valid_name(t[1])) {
        set_err(err, el, line, "invalid group name '%s'", t[1]);
        return -1;
    }
    if (qg_policy_find_group(p, t[1]) >= 0) {
        set_err(err, el, line, "duplicate group '%s'", t[1]);
        return -1;
    }
    if (p->ngroups >= QG_MAX_GROUPS) {
        set_err(err, el, line, "too many groups (max %d)", QG_MAX_GROUPS);
        return -1;
    }
    if (parse_u32(t[2], &tag) || tag > 0xFFFF) {
        set_err(err, el, line, "invalid tag '%s'", t[2]);
        return -1;
    }
    for (int i = 3; i < nt; i++) {
        if (strncmp(t[i], "rate=", 5) == 0 && !have_rate) {
            if (parse_u32(t[i] + 5, &rate)) {
                set_err(err, el, line, "expected rate=<hz>, got '%s'", t[i]);
                return -1;
            }
            have_rate = 1;
        } else if (strncmp(t[i], "timing=", 7) == 0 && !have_timing) {
            if (strcmp(t[i] + 7, "alert") == 0)
                timing_alert = 1;
            else if (strcmp(t[i] + 7, "drop") != 0) {
                set_err(err, el, line, "expected timing=drop|alert, got '%s'", t[i]);
                return -1;
            }
            have_timing = 1;
        } else {
            set_err(err, el, line, "unexpected or repeated option '%s'", t[i]);
            return -1;
        }
    }
    qg_group_t *g = &p->groups[p->ngroups++];
    snprintf(g->name, sizeof g->name, "%s", t[1]);
    g->tag = (uint16_t)tag;
    g->rate_hz = rate;
    g->timing_alert = (uint8_t)timing_alert;
    return 0;
}

static int do_ecu(qg_policy_t *p, char **t, int nt, int line, char *err, size_t el)
{
    uint32_t id, uid = QG_UID_ANY, rate = 0;
    int have_uid = 0, have_rate = 0;
    if (nt < 4 || nt > 6) {
        set_err(err, el, line, "usage: ecu <id> <group> <name> [uid=<uid>|uid=any] [rate=<hz>]");
        return -1;
    }
    if (parse_u32(t[1], &id) || id > QG_MAX_ECU_ID) {
        set_err(err, el, line, "invalid ecu id '%s' (0..%d)", t[1], QG_MAX_ECU_ID);
        return -1;
    }
    if (p->ecu_index[id]) {
        set_err(err, el, line, "duplicate ecu id %u", id);
        return -1;
    }
    int g = qg_policy_find_group(p, t[2]);
    if (g < 0) {
        set_err(err, el, line, "unknown group '%s' (declare groups first)", t[2]);
        return -1;
    }
    if (!valid_name(t[3])) {
        set_err(err, el, line, "invalid ecu name '%s'", t[3]);
        return -1;
    }
    for (int i = 4; i < nt; i++) {
        if (strncmp(t[i], "uid=", 4) == 0 && !have_uid) {
            if (strcmp(t[i], "uid=any") == 0) {
                uid = QG_UID_ANY;
            } else if (parse_u32(t[i] + 4, &uid) || uid == QG_UID_ANY) {
                set_err(err, el, line, "expected uid=<uid>|uid=any, got '%s'", t[i]);
                return -1;
            }
            have_uid = 1;
        } else if (strncmp(t[i], "rate=", 5) == 0 && !have_rate) {
            if (parse_u32(t[i] + 5, &rate)) {
                set_err(err, el, line, "expected rate=<hz>, got '%s'", t[i]);
                return -1;
            }
            have_rate = 1;
        } else {
            set_err(err, el, line, "unexpected or repeated option '%s'", t[i]);
            return -1;
        }
    }
    if (p->necus >= QG_MAX_ECUS) {
        set_err(err, el, line, "too many ecus (max %d)", QG_MAX_ECUS);
        return -1;
    }
    qg_ecu_t *e = &p->ecus[p->necus];
    e->ecu_id = (uint16_t)id;
    e->group = (uint8_t)g;
    e->uid = uid;
    e->rate_hz = rate;
    snprintf(e->name, sizeof e->name, "%s", t[3]);
    p->necus++;
    p->ecu_index[id] = (uint8_t)p->necus;
    return 0;
}

static int do_allow(qg_policy_t *p, char **t, int nt, int line, char *err, size_t el)
{
    uint32_t lo, hi;
    if (nt != 3) {
        set_err(err, el, line, "usage: allow <group> <id>[-<id>]");
        return -1;
    }
    int g = qg_policy_find_group(p, t[1]);
    if (g < 0) {
        set_err(err, el, line, "unknown group '%s'", t[1]);
        return -1;
    }
    char *dash = strchr(t[2], '-');
    if (dash) {
        *dash = '\0';
        if (parse_u32(t[2], &lo) || parse_u32(dash + 1, &hi)) {
            set_err(err, el, line, "invalid id range");
            return -1;
        }
    } else {
        if (parse_u32(t[2], &lo)) {
            set_err(err, el, line, "invalid id '%s'", t[2]);
            return -1;
        }
        hi = lo;
    }
    if (lo > hi || hi >= QG_CAN_IDS) {
        set_err(err, el, line, "id range must satisfy lo <= hi <= 0x7FF");
        return -1;
    }
    for (uint32_t id = lo; id <= hi; id++)
        p->groups[g].allowed[id >> 5] |= 1u << (id & 31);
    return 0;
}

int qg_policy_parse(qg_policy_t *p, const char *text, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    if (err && errlen)
        err[0] = '\0';
    if (!text)
        return 0;

    char *copy = strdup(text);
    if (!copy) {
        set_err(err, errlen, 0, "out of memory");
        return -1;
    }

    int rc = 0, line = 0;
    /* strtok_r would merge blank lines and break line numbering, so walk manually */
    char *cur = copy;
    while (cur && rc == 0) {
        char *nl = strchr(cur, '\n');
        if (nl)
            *nl = '\0';
        line++;

        char *hash = strchr(cur, '#');
        if (hash)
            *hash = '\0';

        char *tok[MAX_TOK];
        int nt = 0;
        char *save = NULL;
        for (char *s = strtok_r(cur, " \t\r", &save); s; s = strtok_r(NULL, " \t\r", &save)) {
            if (nt == MAX_TOK) {
                set_err(err, errlen, line, "too many tokens");
                rc = -1;
                break;
            }
            tok[nt++] = s;
        }

        if (rc == 0 && nt > 0) {
            if (strcmp(tok[0], "group") == 0)
                rc = do_group(p, tok, nt, line, err, errlen);
            else if (strcmp(tok[0], "ecu") == 0)
                rc = do_ecu(p, tok, nt, line, err, errlen);
            else if (strcmp(tok[0], "allow") == 0)
                rc = do_allow(p, tok, nt, line, err, errlen);
            else if (strcmp(tok[0], "default") == 0) {
                if (nt == 2 && strcmp(tok[1], "deny") == 0)
                    p->default_allow = 0;
                else if (nt == 2 && strcmp(tok[1], "allow") == 0)
                    p->default_allow = 1;
                else {
                    set_err(err, errlen, line, "usage: default deny|allow");
                    rc = -1;
                }
            } else {
                set_err(err, errlen, line, "unknown statement '%s'", tok[0]);
                rc = -1;
            }
        }
        cur = nl ? nl + 1 : NULL;
    }

    free(copy);
    if (rc == 0 && p->ngroups == 0) {
        set_err(err, errlen, line, "policy declares no groups");
        rc = -1;
    }
    if (rc != 0)
        memset(p, 0, sizeof *p);     /* fail closed: never leave a partial rule set */
    return rc;
}

static int load_fail(qg_policy_t *p, char *err, size_t errlen, const char *path,
                     const char *why)
{
    if (err && errlen)
        snprintf(err, errlen, "%s: %s", path, why);
    memset(p, 0, sizeof *p);
    return -1;
}

int qg_policy_load_file_ex(qg_policy_t *p, const char *path, const qg_policy_load_opts_t *o,
                           char *err, size_t errlen)
{
    static const qg_policy_load_opts_t defaults = { 0, 0, NULL };
    if (!o)
        o = &defaults;
    if (!path)
        return load_fail(p, err, errlen, "(null)", "no path");

    /* O_NONBLOCK: opening a FIFO must not hang the caller (the resmgr thread).
     * Every check below is made on the descriptor that is read (fstat, not
     * stat), so the file cannot be swapped between the check and the read. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return load_fail(p, err, errlen, path, strerror(errno));

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return load_fail(p, err, errlen, path, strerror(e));
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return load_fail(p, err, errlen, path, "not a regular file");
    }
    if (o->strict_perms) {
        if (st.st_mode & S_IWOTH) {
            close(fd);
            return load_fail(p, err, errlen, path, "world-writable policy refused");
        }
        if ((st.st_mode & S_IWGRP) && st.st_gid != 0) {
            close(fd);
            return load_fail(p, err, errlen, path,
                             "group-writable policy refused (group is not root)");
        }
        if (st.st_uid != 0 && (uint32_t)st.st_uid != o->trusted_uid) {
            close(fd);
            return load_fail(p, err, errlen, path,
                             "policy must be owned by root or the gateway's uid");
        }
    }
    if (st.st_size > QG_POLICY_MAX_BYTES) {
        close(fd);
        return load_fail(p, err, errlen, path, "policy larger than 16384 bytes");
    }

    char *buf = malloc(QG_POLICY_MAX_BYTES + 2);
    if (!buf) {
        close(fd);
        return load_fail(p, err, errlen, path, "out of memory");
    }
    size_t n = 0;
    for (;;) {                                  /* read to EOF, bounded */
        ssize_t r = read(fd, buf + n, QG_POLICY_MAX_BYTES + 1 - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            int e = errno;
            close(fd);
            free(buf);
            return load_fail(p, err, errlen, path, strerror(e));
        }
        if (r == 0)
            break;
        n += (size_t)r;
        if (n > QG_POLICY_MAX_BYTES)
            break;
    }
    close(fd);
    if (n > QG_POLICY_MAX_BYTES) {              /* file grew after fstat */
        free(buf);
        return load_fail(p, err, errlen, path, "policy larger than 16384 bytes");
    }
    if (memchr(buf, '\0', n)) {                 /* parse would stop early */
        free(buf);
        return load_fail(p, err, errlen, path, "policy contains NUL bytes");
    }
    buf[n] = '\0';

    uint8_t digest[QG_SHA256_LEN];
    qg_sha256(buf, n, digest);
    if (o->expect_sha256 && !qg_sha256_equal(digest, o->expect_sha256)) {
        free(buf);
        char hex[QG_SHA256_HEX_LEN], why[128];
        qg_sha256_hex(digest, hex);
        snprintf(why, sizeof why, "sha256 mismatch (file is %.16s...)", hex);
        return load_fail(p, err, errlen, path, why);
    }

    int rc = qg_policy_parse(p, buf, err, errlen);
    free(buf);
    const char *base = strrchr(path, '/');
    snprintf(p->source, sizeof p->source, "%s", base ? base + 1 : path);
    if (rc == 0) {
        memcpy(p->sha256, digest, sizeof p->sha256);
        p->has_digest = 1;
    }
    return rc;
}

int qg_policy_load_file(qg_policy_t *p, const char *path, char *err, size_t errlen)
{
    return qg_policy_load_file_ex(p, path, NULL, err, errlen);
}
