/*
 * ecu_sim.c - a simulated ECU: one QNX process producing one periodic CAN id
 *
 *   ecu_sim -n brake_ecu -e 2 -i 0x0A0 -t 5 -p 40 -u 2002
 *
 * The process sets its scheduling priority, permanently drops to the ECU's
 * uid, connects to qguardd and sends one frame per period on an absolute
 * CLOCK_MONOTONIC schedule (no drift). It measures the round-trip latency
 * of every frame and counts a deadline miss when a frame takes longer than
 * its own period to be accepted.
 *
 * Send SIGUSR1 to simulate a firmware compromise (toggle):
 *   -C fuzz   payload bytes become random            -> payload anomaly
 *   -C burst  3 extra frames injected after each one -> timing anomaly
 *
 * SPDX-License-Identifier: MIT
 */
#include <signal.h>

#include "qg_client.h"
#include "qg_payload.h"

static volatile sig_atomic_t g_stop, g_compromised;

static void on_stop(int s) { (void)s; g_stop = 1; }
static void on_usr1(int s) { (void)s; g_compromised = !g_compromised; }

static void usage(const char *a)
{
    fprintf(stderr,
            "usage: %s -e <ecu_id> -i <can_id> -t <period_ms> [options]\n"
            "  -n name     label for reports (default ecu<id>)\n"
            "  -d dlc      payload length 0..8 (default 8)\n"
            "  -u uid      drop to this uid/gid before connecting (start as root)\n"
            "  -p prio     SCHED_FIFO priority (default: inherit)\n"
            "  -s seconds  run time, 0 = until SIGINT (default 0)\n"
            "  -r seconds  report interval (default 5)\n"
            "  -C fuzz|burst  behaviour when compromised via SIGUSR1 (default fuzz)\n", a);
}

static void build_payload(qg_msg_frame_t *m, uint32_t seq, double t_s, int fuzz)
{
    if (fuzz) {
        for (int i = 0; i < m->dlc; i++)
            m->data[i] = (uint8_t)(rand() & 0xFF);
        return;
    }
    qg_sim_payload(m->data, m->dlc, m->can_id, seq, t_s);
}

int main(int argc, char **argv)
{
    const char *name = NULL;
    long ecu = -1, can_id = -1, uid = -1;
    double period_ms = 0, run_s = 0, report_s = 5;
    int dlc = 8, prio = 0, burst = 0, opt;

    long lv;
    while ((opt = getopt(argc, argv, "n:e:i:t:d:u:p:s:r:C:h")) != -1) {
        int bad = 0;
        switch (opt) {
        case 'n': name = optarg; break;
        case 'e': bad = qgc_parse_long(optarg, 0, 0xFFFF, &ecu); break;
        case 'i': bad = qgc_parse_long(optarg, 0, 0x7FF, &can_id); break;
        case 't': bad = qgc_parse_double(optarg, 0.1, 60000, &period_ms); break;
        case 'd': bad = qgc_parse_long(optarg, 0, 8, &lv); dlc = (int)lv; break;
        case 'u': bad = qgc_parse_long(optarg, 0, 0x7FFFFFFF, &uid); break;
        case 'p': bad = qgc_parse_long(optarg, 0, 255, &lv); prio = (int)lv; break;
        case 's': bad = qgc_parse_double(optarg, 0, 86400, &run_s); break;
        case 'r': bad = qgc_parse_double(optarg, 0, 86400, &report_s); break;
        case 'C':
            if (strcmp(optarg, "burst") == 0) burst = 1;
            else if (strcmp(optarg, "fuzz") == 0) burst = 0;
            else bad = 1;
            break;
        default: usage(argv[0]); return opt == 'h' ? 0 : 1;
        }
        if (bad) {
            fprintf(stderr, "invalid value for -%c: '%s'\n", opt, optarg);
            usage(argv[0]);
            return 1;
        }
    }
    if (ecu < 0 || can_id < 0 || period_ms <= 0) {
        usage(argv[0]);
        return 1;
    }
    char label[32];
    snprintf(label, sizeof label, "%s", name ? name : "ecu");
    if (!name)
        snprintf(label, sizeof label, "ecu%ld", ecu);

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
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    srand((unsigned)getpid());
    printf("%s: pid %d uid %d prio %d -> id 0x%03lX every %.1f ms (deadline %.1f ms)\n",
           label, getpid(), (int)getuid(), prio, can_id, period_ms, period_ms);
    fflush(stdout);

    qg_client_stats_t st;
    memset(&st, 0, sizeof st);
    qg_msg_frame_t m;
    qg_msg_reply_t r;
    memset(&m, 0, sizeof m);
    m.ecu_id = (uint16_t)ecu;
    m.can_id = (uint16_t)can_id;
    m.dlc = (uint8_t)dlc;

    const uint64_t period_ns = (uint64_t)(period_ms * 1e6);
    const uint64_t deadline_us = period_ns / 1000;
    const uint64_t t_start = qgc_now_ns();
    uint64_t next_report = t_start + (uint64_t)(report_s * 1e9);
    int was_compromised = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);

    while (!g_stop) {
        uint64_t now = qgc_now_ns();
        if (run_s > 0 && now - t_start >= (uint64_t)(run_s * 1e9))
            break;

        int comp = g_compromised;
        if (comp != was_compromised) {
            printf("%s: *** firmware %s (%s) ***\n", label,
                   comp ? "COMPROMISED" : "restored", burst ? "burst injection" : "fuzzing");
            fflush(stdout);
            was_compromised = comp;
        }

        m.seq++;
        build_payload(&m, m.seq, (now - t_start) / 1e9, comp && !burst);
        if (qgc_send(coid, &m, &r, &st, deadline_us) == -1 && errno != EINTR) {
            perror("MsgSend");
            break;
        }
        if (comp && burst) {
            for (int k = 0; k < 3; k++) {     /* injected frames, same process */
                usleep(300);
                m.seq++;
                qgc_send(coid, &m, &r, &st, 0);
            }
        }

        if (report_s > 0 && qgc_now_ns() >= next_report) {
            qgc_report(label, &st, 0);
            next_report += (uint64_t)(report_s * 1e9);
        }

        qgc_timespec_add_ns(&next, period_ns);
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR && !g_stop)
            ;
    }

    qgc_report(label, &st, 1);
    name_close(coid);
    return 0;
}
