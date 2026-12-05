/*
 * test_fuzz.c - robustness harness for the policy parser and decision engine
 *
 * The gateway parses operator-supplied policy text and inspects frames whose
 * every field (except uid and pid) is attacker-controlled. This harness feeds
 * both with hostile input and checks invariants after every step:
 *
 *   - verdict action/reason/group are always in range
 *   - frames == forwarded + alerted + dropped, and the per-reason counters sum
 *     to frames
 *   - an unknown sender, an identity mismatch or a policy violation is
 *     ALWAYS dropped (hard checks cannot be bypassed in any mode)
 *   - renderers never overrun and return strlen() of what they wrote
 *   - a failed parse leaves an empty policy (fail closed)
 *
 * Two builds from this one file:
 *   make fuzz             standalone: N pseudo-random cases (deterministic seed)
 *   make fuzz-libfuzzer   clang + libFuzzer coverage-guided target
 * Both are meant to run under ASan + UBSan (`make sanitize` does so).
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qg_engine.h"
#include "qg_policy.h"

#define FAIL(...) do { fprintf(stderr, "INVARIANT VIOLATED: " __VA_ARGS__); \
                       fprintf(stderr, "\n"); abort(); } while (0)

static const char *BASE_POLICY =
    "group powertrain 10 timing=alert\n"
    "group chassis 20\n"
    "group body 30 rate=200\n"
    "group infotainment 40 rate=60\n"
    "ecu 1 powertrain engine_ecu uid=1001\n"
    "ecu 2 chassis brake_ecu uid=2002\n"
    "ecu 3 body door_ecu uid=3003\n"
    "ecu 4 infotainment head_unit uid=4004 rate=30\n"
    "ecu 9 body bench uid=any\n"
    "allow powertrain 0x100-0x1FF\n"
    "allow chassis 0x080-0x0FF\n"
    "allow body 0x300-0x3FF\n"
    "allow infotainment 0x500-0x5FF\n"
    "default deny\n";

static qg_policy_t g_pol;
static qg_engine_t g_eng;
static char g_out[32768];

static void check_counters(const qg_engine_t *e)
{
    const qg_counters_t *c = &e->c;
    if (c->frames != c->forwarded + c->alerted + c->dropped)
        FAIL("frames %llu != fwd+alert+drop", (unsigned long long)c->frames);
    uint64_t sum = 0;
    for (int r = 0; r < QG_R__COUNT; r++)
        sum += c->by_reason[r];
    if (sum != c->frames)
        FAIL("by_reason sum %llu != frames %llu", (unsigned long long)sum,
             (unsigned long long)c->frames);
}

static void check_render(const qg_engine_t *e, uint64_t now, size_t cap)
{
    static qg_snapshot_t snap;
    qg_engine_snapshot(e, now, &snap);
    if (cap > sizeof g_out)
        cap = sizeof g_out;
    memset(g_out, 0x5A, sizeof g_out);
    size_t n = qg_render_stats(&snap, g_out, cap);
    if (cap && (n >= cap || strlen(g_out) != n))
        FAIL("render_stats length %zu cap %zu", n, cap);
    if (cap < sizeof g_out && (unsigned char)g_out[cap] != 0x5A)
        FAIL("render_stats wrote past cap");
    n = qg_render_events(&snap, g_out, cap);
    if (cap && (n >= cap || strlen(g_out) != n))
        FAIL("render_events length %zu cap %zu", n, cap);
    n = qg_render_events_json(&snap, g_out, cap);
    if (cap && (n >= cap || strlen(g_out) != n))
        FAIL("render_events_json length %zu cap %zu", n, cap);
    if (n > 0 && g_out[n - 1] != '\n')
        FAIL("render_events_json emitted a partial record");
}

/* Interpret bytes as: [policy text] 0xFF [frames...]. If there is no 0xFF,
 * the base policy is used and every byte is frame data. */
static void run_one(const uint8_t *data, size_t size)
{
    const uint8_t *sep = memchr(data, 0xFF, size);
    char err[256];
    if (sep) {
        size_t plen = (size_t)(sep - data);
        char *txt = malloc(plen + 1);
        if (!txt)
            return;
        memcpy(txt, data, plen);
        txt[plen] = '\0';
        int rc = qg_policy_parse(&g_pol, txt, err, sizeof err);
        free(txt);
        if (rc != 0) {
            if (g_pol.ngroups != 0 || g_pol.necus != 0)
                FAIL("failed parse left %d groups / %d ecus", g_pol.ngroups, g_pol.necus);
            if (!memchr(err, '\0', sizeof err))
                FAIL("error message not terminated");
            if (qg_policy_parse(&g_pol, BASE_POLICY, err, sizeof err) != 0)
                FAIL("base policy rejected: %s", err);
        }
        size -= plen + 1;
        data = sep + 1;
    } else if (qg_policy_parse(&g_pol, BASE_POLICY, err, sizeof err) != 0) {
        FAIL("base policy rejected: %s", err);
    }

    /* learning window and mode come from the first two bytes */
    double learn = size > 0 ? (data[0] % 4) * 0.05 : 0;
    qg_mode_t mode = (size > 1 && (data[1] & 1)) ? QG_MODE_MONITOR : QG_MODE_ENFORCE;
    qg_engine_init(&g_eng, &g_pol, 1000000000ull, learn, mode);

    uint64_t now = 1000000000ull;
    static const uint32_t uids[] = { 1001, 2002, 3003, 4004, 0, 12345 };
    for (size_t off = 2; off + 16 <= size; off += 16) {
        const uint8_t *b = data + off;
        qg_frame_t f;
        memset(&f, 0, sizeof f);
        f.ecu_id     = b[0] < 0xF0 ? b[0] % 12 : (uint32_t)b[0] << 8 | b[1];
        f.sender_uid = uids[b[1] % 6];
        f.producer   = 100 + b[2] % 6;
        f.can_id     = (uint32_t)(b[3] | b[4] << 8) & (b[4] & 0x80 ? 0xFFFF : 0x7FF);
        f.dlc        = b[5] % 12;            /* includes invalid 9..11 */
        memcpy(f.data, b + 6, 8);
        now += (uint64_t)(b[14] | b[15] << 8) * 1000ull;   /* 0..65 ms steps */

        if (b[2] == 0xEE)                     /* occasionally simulate a disconnect */
            qg_engine_release_producer(&g_eng, f.producer);
        if (b[2] == 0xEF)
            qg_engine_tick(&g_eng, now);

        qg_verdict_t v = qg_engine_inspect(&g_eng, &f, now);
        if (v.action > QG_ACT_DROP)
            FAIL("action %u out of range", v.action);
        if (v.reason >= QG_R__COUNT)
            FAIL("reason %u out of range", v.reason);
        if (v.group < -1 || v.group >= g_pol.ngroups)
            FAIL("group %d out of range", v.group);

        /* hard checks are never bypassed, in either mode */
        const qg_ecu_t *ecu = qg_policy_find_ecu(&g_pol, f.ecu_id);
        if (!ecu && v.action != QG_ACT_DROP)
            FAIL("unknown ecu %u forwarded", f.ecu_id);
        if (ecu && ecu->uid != QG_UID_ANY && ecu->uid != f.sender_uid &&
            v.action != QG_ACT_DROP)
            FAIL("identity mismatch forwarded (ecu %u uid %u)", f.ecu_id, f.sender_uid);
        if (ecu && f.can_id < QG_CAN_IDS && f.dlc <= 8 &&
            (ecu->uid == QG_UID_ANY || ecu->uid == f.sender_uid) &&
            !qg_policy_id_allowed(&g_pol, ecu->group, f.can_id) && v.action != QG_ACT_DROP)
            FAIL("policy violation forwarded (id 0x%X)", f.can_id);
        if ((f.can_id >= QG_CAN_IDS || f.dlc > 8) && v.action != QG_ACT_DROP)
            FAIL("malformed frame forwarded");
        if (v.action != QG_ACT_DROP && v.reason != QG_R_OK && v.action != QG_ACT_ALERT)
            FAIL("non-OK reason with FORWARD");
    }
    check_counters(&g_eng);
    check_render(&g_eng, now, size ? (size_t)data[size - 1] * 64 + 1 : sizeof g_out);
}

#ifdef QG_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    run_one(data, size);
    return 0;
}
#else
static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void)
{
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

/* Policy-shaped garbage: base policy lines, mutated tokens, random bytes. */
static size_t gen_policy(uint8_t *buf, size_t cap)
{
    static const char *const frags[] = {
        "group ", "ecu ", "allow ", "default ", "deny", "allow", "rate=", "uid=",
        "uid=any", "0x", "0x7FF", "0x800", "-", "0", "00", "0100", "4294967295",
        "4294967296", "-1", "+5", "a", "chassis", "brake_ecu", " ", "\t", "\n", "#",
        "timing=", "timing=alert", "timing=drop", "rate=0", " rate=30",
        "\r\n", "255", "256", "65535", "65536", "0x080-0x0FF", "0x0FF-0x080",
    };
    size_t n = 0;
    if (rnd() % 3 == 0) {                         /* start from the real policy */
        size_t bl = strlen(BASE_POLICY);
        size_t cut = rnd() % (bl + 1);
        memcpy(buf, BASE_POLICY, cut);
        n = cut;
    }
    int pieces = (int)(rnd() % 40);
    for (int i = 0; i < pieces && n + 32 < cap; i++) {
        if (rnd() % 8 == 0) {
            buf[n++] = (uint8_t)(rnd() % 0xFF);   /* raw byte, never the separator */
        } else {
            const char *f = frags[rnd() % (sizeof frags / sizeof frags[0])];
            size_t fl = strlen(f);
            memcpy(buf + n, f, fl);
            n += fl;
        }
    }
    return n;
}

int main(int argc, char **argv)
{
    long iters = argc > 1 ? strtol(argv[1], NULL, 10) : 100000;
    if (argc > 2)
        rng = strtoull(argv[2], NULL, 0) | 1;
    static uint8_t buf[8192];
    for (long it = 0; it < iters; it++) {
        size_t n = 0;
        if (rnd() % 2) {
            n = gen_policy(buf, 2048);
            buf[n++] = 0xFF;
        }
        size_t frames = rnd() % 256;
        for (size_t i = 0; i < frames * 16 + 2 && n < sizeof buf; i++)
            buf[n++] = (uint8_t)rnd();
        run_one(buf, n);
        if ((it + 1) % 50000 == 0)
            printf("  %ld cases\n", it + 1);
    }
    printf("fuzz: %ld cases, all invariants held\n", iters);
    return 0;
}
#endif
