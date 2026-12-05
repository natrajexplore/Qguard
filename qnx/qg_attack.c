/*
 * qg_attack.c - adversary processes for demonstrating QGuard
 *
 *   qg_attack -m flood    compromised head unit floods an id it is allowed to
 *                         send (DoS against the shared bus)       -> rate
 *   qg_attack -m spoof    head unit sends the brake id under its own identity
 *                         (policy), then claims to BE the brake ECU (identity)
 *   qg_attack -m inject   a second process running with the brake ECU's uid
 *                         starts producing the brake id          -> dup_producer
 *   qg_attack -m scan     head unit sweeps all 2048 ids (reconnaissance)
 *                                                                -> policy/rate
 *
 * Defaults match policy/vehicle.policy; override with -e/-u/-i.
 * Start as root so the process can drop to the attacker's uid.
 *
 * These modes mirror the attack classes used in public automotive IDS
 * research (DoS, spoofing, injection/masquerade, fuzzing/recon). Fuzzing and
 * timing injection by a *legitimate* ECU are simulated by ecu_sim -C.
 *
 * SPDX-License-Identifier: MIT
 */
#include <signal.h>

#include "qg_client.h"

static volatile sig_atomic_t g_stop;
static void on_stop(int s) { (void)s; g_stop = 1; }

typedef enum { M_FLOOD, M_SPOOF, M_INJECT, M_SCAN } mode_t_;

static void usage(const char *a)
{
    fprintf(stderr,
            "usage: %s -m flood|spoof|inject|scan [-s seconds] [-r rate_hz] [-p prio]\n"
            "          [-e ecu_id] [-u uid] [-i can_id]\n"
            "  -s  duration (default 5)\n"
            "  -r  frames per second, 0 = as fast as possible (default: mode-specific)\n"
            "  -p  SCHED_FIFO priority (default 10, below every real ECU)\n", a);
}

int main(int argc, char **argv)
{
    mode_t_ mode = M_FLOOD;
    int have_mode = 0, prio = 10, opt;
    long ecu = -1, uid = -2, can_id = -1;
    double secs = 5, rate = -1;

    long lv;
    while ((opt = getopt(argc, argv, "m:s:r:p:e:u:i:h")) != -1) {
        int bad = 0;
        switch (opt) {
        case 'm':
            have_mode = 1;
            if (!strcmp(optarg, "flood")) mode = M_FLOOD;
            else if (!strcmp(optarg, "spoof")) mode = M_SPOOF;
            else if (!strcmp(optarg, "inject")) mode = M_INJECT;
            else if (!strcmp(optarg, "scan")) mode = M_SCAN;
            else bad = 1;
            break;
        case 's': bad = qgc_parse_double(optarg, 0, 3600, &secs); break;
        case 'r': bad = qgc_parse_double(optarg, 0, 1e6, &rate); break;
        case 'p': bad = qgc_parse_long(optarg, 0, 255, &lv); prio = (int)lv; break;
        case 'e': bad = qgc_parse_long(optarg, 0, 0xFFFF, &ecu); break;
        case 'u': bad = qgc_parse_long(optarg, -1, 0x7FFFFFFF, &uid); break;
        case 'i': bad = qgc_parse_long(optarg, 0, 0x7FF, &can_id); break;
        default: usage(argv[0]); return opt == 'h' ? 0 : 1;
        }
        if (bad) {
            fprintf(stderr, "invalid value for -%c: '%s'\n", opt, optarg);
            usage(argv[0]);
            return 1;
        }
    }
    if (!have_mode) {
        usage(argv[0]);
        return 1;
    }

    /* defaults from policy/vehicle.policy */
    static const char *const names[] = { "flood", "spoof", "inject", "scan" };
    long d_ecu = 4, d_uid = 4004, d_id = 0x5F0;
    double d_rate = 0;
    if (mode == M_SPOOF)  { d_id = 0x0A0; d_rate = 200; }
    if (mode == M_INJECT) { d_ecu = 2; d_uid = 2002; d_id = 0x0A0; d_rate = 500; }
    if (mode == M_SCAN)   { d_id = 0; d_rate = 2000; }
    if (ecu < 0) ecu = d_ecu;
    if (uid == -2) uid = d_uid;
    if (can_id < 0) can_id = d_id;
    if (rate < 0) rate = d_rate;

    if (qgc_become(prio, uid) != 0)
        return 1;
    int coid = qgc_connect();
    if (coid == -1)
        return 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    char label[32];
    snprintf(label, sizeof label, "atk-%s", names[mode]);
    printf("%s: pid %d uid %d prio %d claims ecu %ld, id 0x%03lX, %s for %.0fs\n",
           label, getpid(), (int)getuid(), prio, ecu, can_id,
           rate > 0 ? "rate-paced" : "max rate", secs);
    fflush(stdout);

    qg_client_stats_t st;
    memset(&st, 0, sizeof st);
    qg_msg_frame_t m;
    qg_msg_reply_t r;
    memset(&m, 0, sizeof m);
    m.dlc = 8;

    const uint64_t t0 = qgc_now_ns(), dur = (uint64_t)(secs * 1e9);
    const uint64_t gap_ns = rate > 0 ? (uint64_t)(1e9 / rate) : 0;
    uint64_t next_report = t0 + 1000000000ull;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    uint32_t i = 0;

    while (!g_stop && qgc_now_ns() - t0 < dur) {
        m.ecu_id = (uint16_t)ecu;
        m.can_id = (uint16_t)can_id;
        switch (mode) {
        case M_SPOOF:
            /* odd frames: claim to be the brake ECU itself (ecu 2) */
            m.ecu_id = (i & 1) ? 2 : (uint16_t)ecu;
            break;
        case M_SCAN:
            m.can_id = (uint16_t)(i % QG_CAN_IDS);
            break;
        default:
            break;
        }
        for (int b = 0; b < 8; b++)
            m.data[b] = (uint8_t)(i + b);
        m.seq = i++;

        if (qgc_send(coid, &m, &r, &st, 0) == -1 && errno != EINTR) {
            perror("MsgSend");
            break;
        }
        if (qgc_now_ns() >= next_report) {
            qgc_report(label, &st, 0);
            next_report += 1000000000ull;
        }
        if (gap_ns) {
            qgc_timespec_add_ns(&next, gap_ns);
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR &&
                   !g_stop)
                ;
        }
    }

    qgc_report(label, &st, 1);
    name_close(coid);
    return 0;
}
