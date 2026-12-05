/*
 * qg_client.h - helpers shared by ecu_sim and qg_attack
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_CLIENT_H
#define QG_CLIENT_H

#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/dispatch.h>
#include <sys/neutrino.h>

#include "qg_engine.h"       /* qg_action_t / qg_reason_t / qg_reason_str */
#include "qg_hist.h"
#include "qguard_proto.h"

typedef struct {
    uint64_t sent, forwarded, alerted, dropped, errors, deadline_miss;
    uint64_t by_reason[QG_R__COUNT];
    qg_hist_t rtt_us;
} qg_client_stats_t;

static inline uint64_t qgc_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Set priority first (needs privileges), then drop to the ECU's uid/gid.
 * After this the process cannot regain root: its identity is fixed and the
 * gateway will see exactly this uid via ConnectClientInfo(). */
static inline int qgc_become(int prio, long uid)
{
    if (prio > 0) {
        struct sched_param sp = { .sched_priority = prio };
        int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
        if (rc != 0) {
            fprintf(stderr, "warning: cannot set priority %d: %s\n", prio, strerror(rc));
        }
    }
    if (uid >= 0) {
        /* Clear supplementary groups first: setgid()/setuid() alone would
         * leave the process in root's groups (CWE-273). */
        if (setgroups(0, NULL) == -1 || setgid((gid_t)uid) == -1 ||
            setuid((uid_t)uid) == -1) {
            fprintf(stderr, "error: cannot become uid %ld: %s (start as root)\n",
                    uid, strerror(errno));
            return -1;
        }
        if (uid != 0 && setuid(0) == 0) {
            fprintf(stderr, "error: privilege drop to uid %ld is reversible\n", uid);
            return -1;
        }
    }
    return 0;
}

/* Strict numeric option parsing (decimal or 0x-hex) with a range check. */
static inline int qgc_parse_long(const char *s, long lo, long hi, long *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 0);
    if (errno || end == s || *end != '\0' || v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

static inline int qgc_parse_double(const char *s, double lo, double hi, double *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (errno || end == s || *end != '\0' || !(v >= lo && v <= hi))
        return -1;
    *out = v;
    return 0;
}

static inline int qgc_connect(void)
{
    for (int attempt = 0; attempt < 50; attempt++) {
        int coid = name_open(QG_SERVICE_NAME, 0);
        if (coid != -1)
            return coid;
        usleep(100000);                  /* gateway may still be starting */
    }
    fprintf(stderr, "error: cannot reach '%s': %s (is qguardd running?)\n",
            QG_SERVICE_NAME, strerror(errno));
    return -1;
}

/* Send one frame; returns 0 and fills *r, or -1 on transport error. */
static inline int qgc_send(int coid, qg_msg_frame_t *m, qg_msg_reply_t *r,
                           qg_client_stats_t *st, uint64_t deadline_us)
{
    m->type = QG_MSG_FRAME;
    m->version = QG_PROTO_VERSION;
    uint64_t t0 = qgc_now_ns();
    m->tx_ns = t0;
    st->sent++;
    if (MsgSend(coid, m, sizeof *m, r, sizeof *r) == -1) {
        st->errors++;
        return -1;
    }
    uint64_t rtt_us = (qgc_now_ns() - t0) / 1000;
    qg_hist_add(&st->rtt_us, rtt_us);
    if (deadline_us && rtt_us > deadline_us)
        st->deadline_miss++;
    if (r->reason >= 0 && r->reason < QG_R__COUNT)
        st->by_reason[r->reason]++;
    if (r->action == QG_ACT_FORWARD)      st->forwarded++;
    else if (r->action == QG_ACT_ALERT)   st->alerted++;
    else                                  st->dropped++;
    return 0;
}

static inline void qgc_report(const char *who, const qg_client_stats_t *st, int final)
{
    printf("%s%-11s sent=%-7llu fwd=%-7llu drop=%-7llu alert=%-5llu "
           "rtt p50=%lluus p99=%lluus max=%lluus miss=%llu",
           final ? "== " : "   ", who,
           (unsigned long long)st->sent, (unsigned long long)st->forwarded,
           (unsigned long long)st->dropped, (unsigned long long)st->alerted,
           (unsigned long long)qg_hist_pct(&st->rtt_us, 0.50),
           (unsigned long long)qg_hist_pct(&st->rtt_us, 0.99),
           (unsigned long long)st->rtt_us.max,
           (unsigned long long)st->deadline_miss);
    int first = 1;
    for (int r = 1; r < QG_R__COUNT; r++) {
        if (st->by_reason[r]) {
            printf("%s%s=%llu", first ? "  blocked: " : " ", qg_reason_str(r),
                   (unsigned long long)st->by_reason[r]);
            first = 0;
        }
    }
    printf("\n");
    fflush(stdout);
}

static inline void qgc_timespec_add_ns(struct timespec *ts, uint64_t ns)
{
    ts->tv_nsec += (long)(ns % 1000000000ull);
    ts->tv_sec += (time_t)(ns / 1000000000ull);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_nsec -= 1000000000L;
        ts->tv_sec++;
    }
}

#endif /* QG_CLIENT_H */
