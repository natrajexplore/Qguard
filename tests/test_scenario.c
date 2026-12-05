/*
 * test_scenario.c - replay the full demo through the engine on the host
 *
 * Uses the real policy file and the exact payload generator ecu_sim uses on
 * the target, with harsh scheduling jitter (up to 30% of the period on every
 * frame, plus 5% of frames up to 80% late) to stand in for a loaded system or
 * an emulator. Asserts:
 *   1. zero false positives on legitimate ECUs over 60 s of normal traffic
 *   2. every attack class is detected with the expected reason
 *   3. legitimate ECUs stay clean while attacks run (outside compromise windows;
 *      a compromised ECU gets RECOVERY seconds afterwards for its schedule
 *      grid to re-lock, which costs at most one frame)
 *
 *   make host-test            (or: build/host/test_scenario <seed>)
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qg_engine.h"
#include "qg_payload.h"
#include "qg_policy.h"

#define SEC(x) ((uint64_t)((x) * 1e9))

typedef struct {
    uint64_t t;
    qg_frame_t f;
    int src;        /* index into srcs[] */
    int tainted;    /* sent by attacker or by an ECU while compromised */
    int is_injected;
} ev_t;

typedef struct {
    const char *name;
    uint32_t ecu, uid, pid, id;
    double period_ms;
    uint64_t sent, fp;          /* fp: non-OK verdicts on untainted frames */
} src_t;

static src_t srcs[] = {
    { "brake_ecu",  2, 2002, 101, 0x0A0, 5,   0, 0 },
    { "engine_ecu", 1, 1001, 102, 0x110, 10,  0, 0 },
    { "door_ecu",   3, 3003, 103, 0x320, 100, 0, 0 },
    { "head_unit",  4, 4004, 104, 0x510, 50,  0, 0 },
    { "attacker",   0, 0,    900, 0,     0,   0, 0 },
};
enum { BRAKE, ENGINE, DOOR, HEAD, ATK, NSRC };

static ev_t *evs;
static size_t nev, cap;
static uint32_t rng = 12345;
static uint32_t rnd(void) { rng = rng * 1103515245u + 12345u; return rng >> 8; }

static void push(uint64_t t, int src, uint32_t ecu, uint32_t uid, uint32_t pid,
                 uint32_t id, const uint8_t *d, int tainted)
{
    if (nev == cap) {
        cap = cap ? cap * 2 : 65536;
        evs = realloc(evs, cap * sizeof *evs);
        if (!evs) { perror("realloc"); exit(2); }
    }
    ev_t *e = &evs[nev++];
    memset(e, 0, sizeof *e);
    e->t = t; e->src = src; e->tainted = tainted;
    e->f.ecu_id = ecu; e->f.sender_uid = uid; e->f.producer = pid;
    e->f.can_id = id; e->f.dlc = 8;
    memcpy(e->f.data, d, 8);
}

static int cmp(const void *a, const void *b)
{
    const ev_t *x = a, *y = b;
    return x->t < y->t ? -1 : x->t > y->t;
}

/* windows (seconds) */
#define LEARN      12.0  /* >= ~100 periods of the slowest periodic ECU (door, 100 ms) */
#define NORMAL_END 68.0
#define FLOOD      70.0, 75.0
#define SPOOF      76.0, 80.0
#define INJECT     81.0, 85.0
#define FUZZ       86.0, 90.0
#define BURST      91.0, 95.0
#define END        97.0
#define RECOVERY   0.3   /* s after a compromise ends: one drop allowed while the grid re-locks */

static int in(double t, double a, double b) { return t >= a && t < b; }

static void gen_ecus(void)
{
    for (int s = BRAKE; s <= HEAD; s++) {
        uint64_t period = (uint64_t)(srcs[s].period_ms * 1e6);
        uint32_t seq = 0;
        for (uint64_t sched = SEC(0.01) + s * 137000ull; sched < SEC(END); sched += period) {
            uint64_t jit = (uint64_t)(rnd() % 1000) * period * 3 / 10000;   /* 0..30% */
            if (rnd() % 100 < 5)
                jit = (uint64_t)(rnd() % 1000) * period * 8 / 10000;         /* <=80% */
            uint64_t t = sched + jit;
            double ts = t / 1e9;
            uint8_t d[8];
            seq++;
            int fuzz = (s == DOOR && in(ts, FUZZ));
            if (fuzz)
                for (int i = 0; i < 8; i++) d[i] = (uint8_t)rnd();
            else
                qg_sim_payload(d, 8, srcs[s].id, seq, ts);
            /* head unit frames during the flood share the attacker's budget
             * (the flooder IS the head unit: same ecu id, same uid). Its
             * per-ECU bucket (rate=30) is still empty for a few ms after the
             * flood stops, so the same RECOVERY allowance as the compromised
             * engine applies. A compromised ECU's own frames are
             * indistinguishable from the ones its firmware injects, so they
             * count as tainted too. */
            int tainted = fuzz || (s == HEAD && in(ts, 70.0, 75.0 + RECOVERY)) ||
                          (s == ENGINE && in(ts, 91.0, 95.0 + RECOVERY));
            push(t, s, srcs[s].ecu, srcs[s].uid, srcs[s].pid, srcs[s].id, d, tainted);

            if (s == ENGINE && in(ts, BURST)) {         /* compromised firmware */
                for (int k = 1; k <= 3; k++) {
                    push(t + k * 300000ull, s, srcs[s].ecu, srcs[s].uid, srcs[s].pid,
                         srcs[s].id, d, 1);
                    evs[nev - 1].is_injected = 1;
                }
            }
        }
    }
}

static void gen_attacks(void)
{
    uint8_t d[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint64_t t;
    for (t = SEC(70.0); t < SEC(75.0); t += 500000)                  /* 2 kHz flood */
        push(t, ATK, 4, 4004, 900, 0x5F0, d, 1);
    int odd = 0;
    for (t = SEC(76.0); t < SEC(80.0); t += 5000000, odd ^= 1)        /* spoof */
        push(t, ATK, odd ? 2 : 4, 4004, 901, 0x0A0, d, 1);
    for (t = SEC(81.0); t < SEC(85.0); t += 2000000)                 /* inject */
        push(t, ATK, 2, 2002, 902, 0x0A0, d, 1);
}

int main(int argc, char **argv)
{
    if (argc > 1)
        rng = (uint32_t)strtoul(argv[1], NULL, 0);   /* jitter seed */
    char err[256];
    qg_policy_t pol;
    if (qg_policy_load_file(&pol, "policy/vehicle.policy", err, sizeof err)) {
        fprintf(stderr, "policy: %s\n", err);
        return 2;
    }
    static qg_engine_t eng;
    qg_engine_init(&eng, &pol, 0, LEARN, QG_MODE_ENFORCE);

    gen_ecus();
    gen_attacks();
    qsort(evs, nev, sizeof *evs, cmp);

    uint64_t normal_fp = 0, normal_frames = 0;
    uint64_t atk_reason[QG_R__COUNT] = { 0 };
    uint64_t engine_burst_drops = 0, door_fuzz_drops = 0;
    uint64_t next_tick = SEC(1);

    for (size_t i = 0; i < nev; i++) {
        ev_t *e = &evs[i];
        while (e->t >= next_tick) { qg_engine_tick(&eng, next_tick); next_tick += SEC(1); }
        qg_verdict_t v = qg_engine_inspect(&eng, &e->f, e->t);
        double ts = e->t / 1e9;
        src_t *s = &srcs[e->src];
        s->sent++;

        if (!e->tainted && v.reason != QG_R_OK) {
            s->fp++;
            if (s->fp <= 3)
                fprintf(stderr, "  false positive: %s t=%.4f reason=%s\n",
                        s->name, ts, qg_reason_str(v.reason));
        }
        if (e->src != ATK && ts < NORMAL_END) {
            normal_frames++;
            if (v.reason != QG_R_OK) normal_fp++;
        }
        if (e->src == ATK) atk_reason[v.reason]++;
        if (e->src == ENGINE && e->is_injected && v.reason == QG_R_TIMING) engine_burst_drops++;
        if (e->src == DOOR && e->tainted && v.reason == QG_R_PAYLOAD) door_fuzz_drops++;
    }

    int fail = 0;
#define EXPECT(c, ...) do { int ok_ = (c); printf("  [%s] ", ok_ ? "PASS" : "FAIL"); \
        printf(__VA_ARGS__); printf("\n"); if (!ok_) fail = 1; } while (0)

    printf("scenario: %zu frames, %u ids profiled, %u periodic\n",
           nev, eng.trained_ids, eng.periodic_ids);
    EXPECT(eng.periodic_ids == 4, "all four ECU ids learned as periodic (%u)", eng.periodic_ids);
    EXPECT(normal_fp == 0, "normal phase: %llu frames, %llu false positives",
           (unsigned long long)normal_frames, (unsigned long long)normal_fp);
    for (int s = BRAKE; s <= HEAD; s++)
        EXPECT(srcs[s].fp == 0, "%-10s %6llu frames, %llu false positives (whole run)",
               srcs[s].name, (unsigned long long)srcs[s].sent,
               (unsigned long long)srcs[s].fp);
    EXPECT(atk_reason[QG_R_RATE] > 9000, "flood: %llu frames rate-limited",
           (unsigned long long)atk_reason[QG_R_RATE]);
    EXPECT(atk_reason[QG_R_POLICY] > 300 && atk_reason[QG_R_IDENTITY] > 300,
           "spoof: %llu policy + %llu identity drops",
           (unsigned long long)atk_reason[QG_R_POLICY],
           (unsigned long long)atk_reason[QG_R_IDENTITY]);
    EXPECT(atk_reason[QG_R_DUP_PRODUCER] >= 1999, "inject: %llu dup_producer drops",
           (unsigned long long)atk_reason[QG_R_DUP_PRODUCER]);
    EXPECT(atk_reason[QG_R_OK] < 400, "attacker frames that got through: %llu "
           "(flood frames within the infotainment budget only)",
           (unsigned long long)atk_reason[QG_R_OK]);
    EXPECT(engine_burst_drops >= 1100, "engine burst injection: %llu timing drops (of 1200)",
           (unsigned long long)engine_burst_drops);
    EXPECT(door_fuzz_drops >= 38, "door fuzzing: %llu payload drops (of 40)",
           (unsigned long long)door_fuzz_drops);

    printf("%s\n", fail ? "scenario FAILED" : "scenario passed");
    free(evs);
    return fail;
}
