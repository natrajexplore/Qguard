/*
 * test_core.c - host unit tests for the portable QGuard core
 *
 *   make host-test
 *
 * SPDX-License-Identifier: MIT
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "qg_engine.h"
#include "qg_policy.h"
#include "qg_sha256.h"

static int failures, checks;

#define CHECK(cond) do {                                                   \
        checks++;                                                          \
        if (!(cond)) {                                                     \
            failures++;                                                    \
            fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                  \
    } while (0)

#define MS(x) ((uint64_t)(x) * 1000000ull)

static const char *POLICY =
    "# test policy\n"
    "group powertrain   10\n"
    "group chassis      20\n"
    "group body         30\n"
    "group infotainment 40 rate=50\n"
    "\n"
    "ecu 1 powertrain   engine_ecu uid=1001\n"
    "ecu 2 chassis      brake_ecu  uid=2002\n"
    "ecu 3 body         door_ecu   uid=3003\n"
    "ecu 4 infotainment head_unit  uid=4004\n"
    "ecu 9 body         bench_tool uid=any\n"
    "\n"
    "allow powertrain   0x100-0x1FF\n"
    "allow chassis      0x080-0x0FF\n"
    "allow body         0x300-0x3FF\n"
    "allow infotainment 0x500-0x5FF\n"
    "default deny\n";

static qg_frame_t frame(uint32_t ecu, uint32_t uid, uint32_t pid, uint32_t id,
                        uint8_t dlc, uint8_t b0, uint8_t b1)
{
    qg_frame_t f;
    memset(&f, 0, sizeof f);
    f.ecu_id = ecu; f.sender_uid = uid; f.producer = pid; f.can_id = id; f.dlc = dlc;
    f.data[0] = b0; f.data[1] = b1;
    for (int i = 2; i < 8; i++) f.data[i] = 0x10;
    return f;
}

static qg_policy_t pol;
static qg_engine_t eng;

static void setup(double learn_s, qg_mode_t mode)
{
    char err[128];
    int rc = qg_policy_parse(&pol, POLICY, err, sizeof err);
    if (rc) { fprintf(stderr, "policy: %s\n", err); exit(2); }
    qg_engine_init(&eng, &pol, MS(1000), learn_s, mode);
}

static void test_policy_parse(void)
{
    puts("policy_parse");
    char err[128];
    CHECK(qg_policy_parse(&pol, POLICY, err, sizeof err) == 0);
    CHECK(pol.ngroups == 4);
    CHECK(pol.necus == 5);
    CHECK(qg_policy_find_ecu(&pol, 2) != NULL);
    CHECK(strcmp(qg_policy_find_ecu(&pol, 2)->name, "brake_ecu") == 0);
    CHECK(qg_policy_find_ecu(&pol, 7) == NULL);
    CHECK(qg_policy_find_ecu(&pol, 9)->uid == QG_UID_ANY);
    CHECK(qg_policy_id_allowed(&pol, 1, 0x0A0) == 1);
    CHECK(qg_policy_id_allowed(&pol, 3, 0x0A0) == 0);
    CHECK(qg_policy_id_allowed(&pol, 3, 0x5FF) == 1);
    CHECK(qg_policy_id_allowed(&pol, 3, 0x600) == 0);
    CHECK(pol.groups[3].rate_hz == 50);

    CHECK(qg_policy_parse(&pol, "group a 1\necu 1 nope x\n", err, sizeof err) == -1);
    CHECK(strstr(err, "line 2") != NULL);
    CHECK(qg_policy_parse(&pol, "group a 1\nallow a 0x900\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&pol, "group a 1\ngroup a 2\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&pol, "bogus\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&pol, "# nothing\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&pol, "group a 1\necu 300 a x\n", err, sizeof err) == -1);
}

static void test_hard_checks(void)
{
    puts("hard_checks");
    setup(0, QG_MODE_ENFORCE);
    qg_frame_t f;
    qg_verdict_t v;

    f = frame(2, 2002, 100, 0x0A0, 8, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1001));
    CHECK(v.action == QG_ACT_FORWARD && v.reason == QG_R_OK);

    /* unknown ecu */
    f = frame(42, 2002, 100, 0x0A0, 8, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1002));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_UNKNOWN_ECU);

    /* head unit (uid 4004) claims to be the brake ecu: identity */
    f = frame(2, 4004, 200, 0x0A0, 8, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1003));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_IDENTITY);

    /* head unit honestly identified, but sends a brake id: policy */
    f = frame(4, 4004, 200, 0x0A0, 8, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1004));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_POLICY);

    /* malformed */
    f = frame(2, 2002, 100, 0x0A0, 9, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1005));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_MALFORMED);

    /* uid=any ecu accepts any uid */
    f = frame(9, 12345, 300, 0x310, 2, 1, 2);
    v = qg_engine_inspect(&eng, &f, MS(1006));
    CHECK(v.action == QG_ACT_FORWARD);

    CHECK(eng.c.frames == 6);
    CHECK(eng.c.dropped == 4);
    CHECK(eng.ev_total == 4);
}

static void test_rate_limit(void)
{
    puts("rate_limit");
    setup(0, QG_MODE_ENFORCE);
    /* rate=50 Hz => bucket of 5; a 1 kHz flood for 1 s should pass ~55 */
    int pass = 0, drop = 0;
    for (int i = 0; i < 1000; i++) {
        qg_frame_t f = frame(4, 4004, 400, 0x510, 8, 0, 0);
        qg_verdict_t v = qg_engine_inspect(&eng, &f, MS(1000) + (uint64_t)i * 1000000ull);
        if (v.action == QG_ACT_FORWARD) pass++;
        else if (v.reason == QG_R_RATE) drop++;
    }
    CHECK(pass >= 50 && pass <= 60);
    CHECK(drop == 1000 - pass);
    /* other groups are unaffected by the infotainment flood */
    qg_frame_t f = frame(2, 2002, 100, 0x0A0, 8, 0, 0);
    CHECK(qg_engine_inspect(&eng, &f, MS(2001)).action == QG_ACT_FORWARD);
}

static void test_dup_producer(void)
{
    puts("dup_producer");
    setup(0, QG_MODE_ENFORCE);
    qg_frame_t legit = frame(2, 2002, 100, 0x0A0, 8, 0, 0);
    qg_frame_t rogue = frame(2, 2002, 666, 0x0A0, 8, 0, 0);   /* same uid, other pid */
    CHECK(qg_engine_inspect(&eng, &legit, MS(1001)).action == QG_ACT_FORWARD);
    qg_verdict_t v = qg_engine_inspect(&eng, &rogue, MS(1002));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_DUP_PRODUCER);
    /* legit process exits: a restarted process may take over */
    qg_engine_release_producer(&eng, 100);
    CHECK(qg_engine_inspect(&eng, &rogue, MS(1003)).action == QG_ACT_FORWARD);
    CHECK(qg_engine_inspect(&eng, &legit, MS(1004)).reason == QG_R_DUP_PRODUCER);
}

/* learn a 5 ms periodic id with a slowly varying signal byte */
static uint64_t learn_brake(void)
{
    uint64_t t = MS(1000);
    for (int i = 0; i < 400; i++) {             /* 2 s of 5 ms frames */
        uint64_t jitter = (uint64_t)((i * 7919) % 400) * 1000ull;   /* 0..0.4 ms */
        qg_frame_t f = frame(2, 2002, 100, 0x0A0, 8, (uint8_t)(i & 0x0F),
                             (uint8_t)(20 + (i % 60)));
        qg_verdict_t v = qg_engine_inspect(&eng, &f, t + jitter);
        CHECK(v.action == QG_ACT_FORWARD);
        t += MS(5);
    }
    return t;
}

static void test_learning_and_timing(void)
{
    puts("learning_and_timing");
    setup(2.0, QG_MODE_ENFORCE);
    uint64_t t = learn_brake();
    qg_engine_tick(&eng, t);
    CHECK(eng.learning == 0);
    CHECK(eng.trained_ids == 1);
    CHECK(eng.periodic_ids == 1);

    /* normal frames keep flowing */
    qg_frame_t f = frame(2, 2002, 100, 0x0A0, 8, 3, 40);
    CHECK(qg_engine_inspect(&eng, &f, t).action == QG_ACT_FORWARD);
    t += MS(5);
    CHECK(qg_engine_inspect(&eng, &f, t).action == QG_ACT_FORWARD);

    /* compromised firmware injects an extra frame 1 ms later */
    qg_verdict_t v = qg_engine_inspect(&eng, &f, t + MS(1));
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_TIMING);

    /* the next on-schedule frame is still accepted */
    t += MS(5);
    CHECK(qg_engine_inspect(&eng, &f, t).action == QG_ACT_FORWARD);

    /* a late frame (4 ms late) followed by an on-time one is jitter, not attack */
    t += MS(5);
    CHECK(qg_engine_inspect(&eng, &f, t + MS(4)).action == QG_ACT_FORWARD);
    t += MS(5);
    CHECK(qg_engine_inspect(&eng, &f, t).action == QG_ACT_FORWARD);
}

static void test_payload_and_monitor(void)
{
    puts("payload_and_monitor");
    setup(2.0, QG_MODE_MONITOR);
    uint64_t t = learn_brake();
    qg_engine_tick(&eng, t);

    qg_frame_t fuzz = frame(2, 2002, 100, 0x0A0, 8, 3, 40);
    fuzz.data[5] = 0xEE;                       /* constant 0x10 during learning */
    qg_verdict_t v = qg_engine_inspect(&eng, &fuzz, t);
    CHECK(v.action == QG_ACT_ALERT && v.reason == QG_R_PAYLOAD);   /* monitor */

    eng.mode = QG_MODE_ENFORCE;
    t += MS(5);
    v = qg_engine_inspect(&eng, &fuzz, t);
    CHECK(v.action == QG_ACT_DROP && v.reason == QG_R_PAYLOAD);

    qg_frame_t shortf = frame(2, 2002, 100, 0x0A0, 4, 3, 40);
    t += MS(5);
    v = qg_engine_inspect(&eng, &shortf, t);
    CHECK(v.reason == QG_R_PAYLOAD);           /* dlc changed */

    /* relearn wipes the model but keeps ownership */
    qg_engine_relearn(&eng, t, 1.0);
    CHECK(eng.learning == 1);
    CHECK(eng.ids[0x0A0].owner == 100);
    CHECK(eng.ids[0x0A0].trained == 0);
}

static void test_hist(void)
{
    puts("histogram");
    qg_hist_t h;
    memset(&h, 0, sizeof h);
    CHECK(qg_hist_pct(&h, 0.5) == 0);
    for (int i = 1; i <= 1000; i++)
        qg_hist_add(&h, (uint64_t)i);
    uint64_t p50 = qg_hist_pct(&h, 0.50), p99 = qg_hist_pct(&h, 0.99);
    CHECK(p50 >= 500 && p50 <= 560);
    CHECK(p99 >= 990 && p99 <= 1000);
    CHECK(h.max == 1000);
    for (int i = 0; i < QG_HIST_N; i++)        /* buckets are monotonic */
        CHECK(i == 0 || qg_hist_upper(i) > qg_hist_upper(i - 1));
    for (uint64_t v = 0; v < 100000; v += 37)  /* value <= its bucket's upper */
        CHECK(v <= qg_hist_upper(qg_hist_idx(v)));
}

static void test_render(void)
{
    puts("render");
    setup(0, QG_MODE_ENFORCE);
    qg_frame_t f = frame(4, 4004, 200, 0x0A0, 8, 1, 2);
    qg_engine_inspect(&eng, &f, MS(1001));
    qg_engine_record_latency(&eng, 1, 42);
    qg_snapshot_t snap;
    qg_engine_snapshot(&eng, MS(1500), &snap);

    char big[8192], tiny[40];
    size_t n = qg_render_stats(&snap, big, sizeof big);
    CHECK(n > 0 && n < sizeof big);
    CHECK(strstr(big, "ENFORCE") != NULL);
    CHECK(strstr(big, "chassis") != NULL);
    n = qg_render_stats(&snap, tiny, sizeof tiny);  /* must truncate safely */
    CHECK(n < sizeof tiny && strlen(tiny) == n);
    n = qg_render_events(&snap, big, sizeof big);
    CHECK(strstr(big, "policy") != NULL && strstr(big, "0x0A0") != NULL);
}

/* ---------------------------------------------------------------------------
 * Security hardening regression tests
 * ------------------------------------------------------------------------- */

static void test_sha256(void)
{
    puts("sha256 (FIPS 180-4 vectors)");
    uint8_t d[QG_SHA256_LEN];
    char hex[QG_SHA256_HEX_LEN];

    qg_sha256("", 0, d);
    qg_sha256_hex(d, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    qg_sha256("abc", 3, d);
    qg_sha256_hex(d, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    const char *m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    qg_sha256(m448, strlen(m448), d);
    qg_sha256_hex(d, hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    /* one million 'a', fed in odd-sized chunks to exercise buffering */
    qg_sha256_t c;
    qg_sha256_init(&c);
    char chunk[997];
    memset(chunk, 'a', sizeof chunk);
    size_t left = 1000000;
    while (left) {
        size_t n = left < sizeof chunk ? left : sizeof chunk;
        qg_sha256_update(&c, chunk, n);
        left -= n;
    }
    qg_sha256_final(&c, d);
    qg_sha256_hex(d, hex);
    CHECK(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);

    uint8_t back[QG_SHA256_LEN];
    CHECK(qg_sha256_parse_hex(hex, back) == 0 && qg_sha256_equal(back, d));
    CHECK(qg_sha256_parse_hex("cdc7", back) == -1);            /* too short   */
    char longer[80];
    snprintf(longer, sizeof longer, "%s0", hex);
    CHECK(qg_sha256_parse_hex(longer, back) == -1);             /* too long    */
    hex[10] = 'g';
    CHECK(qg_sha256_parse_hex(hex, back) == -1);                /* not hex     */
    back[31] ^= 1;
    CHECK(!qg_sha256_equal(back, d));
}

static void test_strict_numbers(void)
{
    puts("strict_numbers");
    char err[128];
    qg_policy_t p;
    /* octal ambiguity: "0100" must not silently become uid 64 */
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=0100\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=-1\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=+5\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\nallow a 0x\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\nallow a 0x1G\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 99999999999\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1 rate=4294967296\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\nallow a 0x200-0x100\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=4294967295\n", err, sizeof err) == -1);
    /* accepted forms */
    CHECK(qg_policy_parse(&p, "group a 0\necu 0 a x uid=0\nallow a 0x7FF\n", err, sizeof err) == 0);
    CHECK(qg_policy_find_ecu(&p, 0) && qg_policy_find_ecu(&p, 0)->uid == 0);
    CHECK(qg_policy_parse(&p, "group a 0x10\necu 0x2 a x uid=0x7D2\n", err, sizeof err) == 0);
    CHECK(qg_policy_find_ecu(&p, 2) && qg_policy_find_ecu(&p, 2)->uid == 2002);
    CHECK(p.groups[0].tag == 16);
    /* default allow is accepted but reported */
    CHECK(qg_policy_parse(&p, "group a 1\ndefault allow\n", err, sizeof err) == 0);
    CHECK(p.default_allow == 1);
    /* parse() alone never claims a file digest */
    CHECK(p.has_digest == 0);
    /* fail closed: an error on line 3 must not leave lines 1-2 in effect
     * (regression for a bug found by tests/test_fuzz.c) */
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x\nbogus\n", err, sizeof err) == -1);
    CHECK(p.ngroups == 0 && p.necus == 0 && qg_policy_find_ecu(&p, 1) == NULL);
}

static int write_tmp(char *path, size_t len, const void *data, size_t n, mode_t mode)
{
    snprintf(path, len, "/tmp/qg_test_XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0)
        return -1;
    if (n && write(fd, data, n) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    close(fd);
    return chmod(path, mode);
}

static void test_secure_load(void)
{
    puts("secure_load");
    char err[256], path[64];
    qg_policy_t p;
    const char *txt = "group a 1\necu 1 a x uid=7\nallow a 0x100\n";

    /* digest of a loaded file equals the digest of its bytes */
    CHECK(write_tmp(path, sizeof path, txt, strlen(txt), 0644) == 0);
    CHECK(qg_policy_load_file(&p, path, err, sizeof err) == 0);
    uint8_t want[QG_SHA256_LEN];
    qg_sha256(txt, strlen(txt), want);
    CHECK(p.has_digest == 1 && qg_sha256_equal(p.sha256, want));

    /* pinning: right digest loads, wrong digest is refused */
    qg_policy_load_opts_t o = { 0, 0, want };
    CHECK(qg_policy_load_file_ex(&p, path, &o, err, sizeof err) == 0);
    uint8_t wrong[QG_SHA256_LEN];
    memcpy(wrong, want, sizeof wrong);
    wrong[0] ^= 0x80;
    o.expect_sha256 = wrong;
    CHECK(qg_policy_load_file_ex(&p, path, &o, err, sizeof err) == -1);
    CHECK(strstr(err, "sha256 mismatch") != NULL);
    CHECK(p.ngroups == 0);                       /* failed load leaves nothing */

    /* strict permissions: world-writable is refused, 0644 accepted */
    qg_policy_load_opts_t strict = { 1, (uint32_t)getuid(), NULL };
    CHECK(qg_policy_load_file_ex(&p, path, &strict, err, sizeof err) == 0);
    CHECK(chmod(path, 0666) == 0);
    CHECK(qg_policy_load_file_ex(&p, path, &strict, err, sizeof err) == -1);
    CHECK(strstr(err, "world-writable") != NULL);
    CHECK(qg_policy_load_file(&p, path, err, sizeof err) == 0);   /* non-strict ok */
    if (getuid() != 0) {                         /* owner check (root always ok) */
        CHECK(chmod(path, 0644) == 0);
        strict.trusted_uid = (uint32_t)getuid() + 1;
        CHECK(qg_policy_load_file_ex(&p, path, &strict, err, sizeof err) == -1);
    }
    unlink(path);

    /* embedded NUL would truncate the rule set: refused */
    const char nul[] = "group a 1\n\0default allow\n";
    CHECK(write_tmp(path, sizeof path, nul, sizeof nul - 1, 0644) == 0);
    CHECK(qg_policy_load_file(&p, path, err, sizeof err) == -1);
    CHECK(strstr(err, "NUL") != NULL);
    unlink(path);

    /* oversize file refused */
    static char big[QG_POLICY_MAX_BYTES + 100];
    memset(big, '#', sizeof big);
    CHECK(write_tmp(path, sizeof path, big, sizeof big, 0644) == 0);
    CHECK(qg_policy_load_file(&p, path, err, sizeof err) == -1);
    unlink(path);

    /* not a regular file (directory) refused; missing file refused */
    CHECK(qg_policy_load_file(&p, "/tmp", err, sizeof err) == -1);
    CHECK(strstr(err, "regular") != NULL);
    CHECK(qg_policy_load_file(&p, "/nonexistent/qg.policy", err, sizeof err) == -1);
    CHECK(qg_policy_load_file(&p, NULL, err, sizeof err) == -1);
}

static void test_event_integrity(void)
{
    puts("event_integrity");
    setup(0, QG_MODE_ENFORCE);

    /* 1. the attack begins with an identity masquerade */
    qg_frame_t masq = frame(2, 4004, 200, 0x0A0, 8, 1, 2);
    CHECK(qg_engine_inspect(&eng, &masq, MS(1001)).reason == QG_R_IDENTITY);

    /* 2. a 5,000-frame flood of one id must not evict that evidence */
    for (int i = 0; i < 5000; i++) {
        qg_frame_t fl = frame(4, 4004, 200, 0x510, 8, 0, 0);
        qg_engine_inspect(&eng, &fl, MS(1002) + (uint64_t)i * 10000ull);
    }
    CHECK(eng.c.by_reason[QG_R_RATE] > 4000);
    CHECK(eng.ev_entries == 2);                  /* identity + one coalesced flood */
    CHECK(eng.ev_total == 1 + eng.c.by_reason[QG_R_RATE]);
    const qg_event_t *newest = &eng.ev[(eng.ev_head + QG_EV_RING - 1) % QG_EV_RING];
    CHECK(newest->reason == QG_R_RATE && newest->repeat == eng.c.by_reason[QG_R_RATE]);
    CHECK(newest->last_ns > newest->ts_ns);

    /* 3. a scan varies the id every frame, so it does fill the ring...      */
    for (uint32_t id = 0; id < 2 * QG_EV_RING; id++) {
        qg_frame_t sc = frame(3, 3003, 300, 0x600 + id, 8, 0, 0);
        qg_engine_inspect(&eng, &sc, MS(1200) + id);
    }
    int ring_has_identity = 0;
    for (int i = 0; i < QG_EV_RING; i++)
        ring_has_identity |= eng.ev[i].reason == QG_R_IDENTITY;
    CHECK(!ring_has_identity);
    /* ...but the first identity event survives outside the ring            */
    CHECK(eng.first_ev[QG_R_IDENTITY].repeat == 1);
    CHECK(eng.first_ev[QG_R_IDENTITY].uid == 4004);
    CHECK(eng.first_ev[QG_R_IDENTITY].can_id == 0x0A0);
    CHECK(eng.first_ev[QG_R_POLICY].can_id == 0x600);

    qg_snapshot_t snap;
    qg_engine_snapshot(&eng, MS(1300), &snap);
    static char out[32768];
    qg_render_events(&snap, out, sizeof out);
    CHECK(strstr(out, "first occurrence") != NULL);
    CHECK(strstr(out, "identity") != NULL);

    qg_engine_reset_counters(&eng);
    CHECK(eng.first_ev[QG_R_IDENTITY].repeat == 0 && eng.ev_entries == 0);
}

static void test_learn_clamp(void)
{
    puts("learn_clamp");
    setup(0, QG_MODE_ENFORCE);
    qg_engine_relearn(&eng, MS(1000), NAN);
    CHECK(eng.learning == 0);
    qg_engine_relearn(&eng, MS(1000), INFINITY);
    CHECK(eng.learning == 0);
    qg_engine_relearn(&eng, MS(1000), -5);
    CHECK(eng.learning == 0);
    qg_engine_relearn(&eng, MS(1000), 1e300);              /* clamped, no UB */
    CHECK(eng.learning == 1);
    CHECK(eng.learn_until_ns == MS(1000) + (uint64_t)(QG_MAX_LEARN_S * 1e9));
}

static void test_default_allow_reported(void)
{
    puts("default_allow_reported");
    char err[128];
    static qg_policy_t p;
    static qg_engine_t e;
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x\ndefault allow\n", err, sizeof err) == 0);
    qg_engine_init(&e, &p, 0, 0, QG_MODE_ENFORCE);
    qg_snapshot_t snap;
    qg_engine_snapshot(&e, 0, &snap);
    char out[8192];
    qg_render_stats(&snap, out, sizeof out);
    CHECK(strstr(out, "default ALLOW") != NULL);
    CHECK(strstr(out, "default deny") == NULL);
    /* no file, so no digest line */
    CHECK(strstr(out, "sha256") == NULL);
}

/* ---------------------------------------------------------------------------
 * Enhancements: per-ECU rate limits, per-group timing action, JSON export
 * ------------------------------------------------------------------------- */

static const char *GROUP_POLICY =
    "group infotainment 40 rate=100\n"
    "group powertrain   10 timing=alert\n"
    "ecu 4 infotainment head_unit uid=4004 rate=20\n"
    "ecu 6 infotainment nav_unit  uid=6006\n"
    "ecu 1 powertrain   engine    uid=1001\n"
    "allow infotainment 0x500-0x5FF\n"
    "allow powertrain   0x100-0x1FF\n";

static void test_option_grammar(void)
{
    puts("option_grammar");
    char err[128];
    static qg_policy_t p;
    CHECK(qg_policy_parse(&p, GROUP_POLICY, err, sizeof err) == 0);
    CHECK(p.ecus[0].rate_hz == 20 && p.ecus[1].rate_hz == 0);
    CHECK(p.groups[1].timing_alert == 1 && p.groups[0].timing_alert == 0);
    /* options in either order */
    CHECK(qg_policy_parse(&p, "group a 1 timing=drop rate=5\necu 1 a x rate=7 uid=9\n",
                          err, sizeof err) == 0);
    CHECK(p.groups[0].rate_hz == 5 && p.ecus[0].rate_hz == 7 && p.ecus[0].uid == 9);
    /* repeated, unknown or malformed options are rejected */
    CHECK(qg_policy_parse(&p, "group a 1 rate=5 rate=6\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1 timing=maybe\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1 colour=red\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=1 uid=2\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x rate=010\n", err, sizeof err) == -1);
    CHECK(qg_policy_parse(&p, "group a 1\necu 1 a x uid=1 rate=2 extra\n", err, sizeof err) == -1);
}

static void test_per_ecu_rate(void)
{
    puts("per_ecu_rate");
    char err[128];
    static qg_policy_t p;
    static qg_engine_t e;
    CHECK(qg_policy_parse(&p, GROUP_POLICY, err, sizeof err) == 0);
    qg_engine_init(&e, &p, MS(1000), 0, QG_MODE_ENFORCE);

    /* a compromised head unit floods at 1 kHz for 1 s while the nav unit in
     * the same group sends at 50 Hz: the flood is held to the head unit's own
     * 20 Hz budget, so it can never spend the group's 100 Hz and nav loses
     * nothing */
    int head_pass = 0, nav_pass = 0, nav_sent = 0;
    for (int i = 0; i < 1000; i++) {
        uint64_t t = MS(1000) + (uint64_t)i * 1000000ull;
        qg_frame_t fl = frame(4, 4004, 400, 0x510, 8, 0, 0);
        if (qg_engine_inspect(&e, &fl, t).action == QG_ACT_FORWARD)
            head_pass++;
        if (i % 20 == 10) {
            qg_frame_t nav = frame(6, 6006, 600, 0x520, 8, 0, 0);
            nav_sent++;
            if (qg_engine_inspect(&e, &nav, t + 500000).action == QG_ACT_FORWARD)
                nav_pass++;
        }
    }
    CHECK(head_pass >= 20 && head_pass <= 24);
    CHECK(nav_sent == 50 && nav_pass == nav_sent);
}

static void test_timing_alert_group(void)
{
    puts("timing_alert_group");
    char err[128];
    static qg_policy_t p;
    static qg_engine_t e;
    CHECK(qg_policy_parse(&p, GROUP_POLICY, err, sizeof err) == 0);
    qg_engine_init(&e, &p, MS(1000), 2.0, QG_MODE_ENFORCE);
    uint64_t t = MS(1000);
    for (int i = 0; i < 400; i++, t += MS(5)) {        /* learn a 5 ms engine id */
        qg_frame_t f = frame(1, 1001, 100, 0x110, 8, (uint8_t)(i & 0x0F), 40);
        qg_engine_inspect(&e, &f, t);
    }
    qg_engine_tick(&e, t);
    CHECK(e.periodic_ids == 1);
    qg_frame_t f = frame(1, 1001, 100, 0x110, 8, 3, 40);
    CHECK(qg_engine_inspect(&e, &f, t).action == QG_ACT_FORWARD);
    /* an injected frame in an occupied slot: ALERT (not DROP) in enforce mode */
    qg_verdict_t v = qg_engine_inspect(&e, &f, t + MS(1));
    CHECK(v.reason == QG_R_TIMING && v.action == QG_ACT_ALERT);
    /* payload anomalies in the same group are still dropped */
    qg_frame_t fuzz = frame(1, 1001, 100, 0x110, 8, 3, 40);
    fuzz.data[6] = 0xEE;
    v = qg_engine_inspect(&e, &fuzz, t + MS(5));
    CHECK(v.reason == QG_R_PAYLOAD && v.action == QG_ACT_DROP);
}

static void test_events_json(void)
{
    puts("events_json");
    setup(0, QG_MODE_ENFORCE);
    qg_frame_t masq = frame(2, 4004, 200, 0x0A0, 8, 1, 2);
    qg_engine_inspect(&eng, &masq, MS(1001));
    for (uint32_t id = 0; id < 10; id++) {
        qg_frame_t sc = frame(3, 3003, 300, 0x600 + id, 8, 0, 0);
        qg_engine_inspect(&eng, &sc, MS(1002) + id);
    }
    qg_snapshot_t snap;
    qg_engine_snapshot(&eng, MS(1100), &snap);

    static char out[32768];
    size_t n = qg_render_events_json(&snap, out, sizeof out);
    CHECK(n == strlen(out) && n > 0 && out[n - 1] == '\n');
    /* 11 ring entries + 2 first-occurrence records, each a whole JSON object */
    int lines = 0, well_formed = 1;
    for (char *l = out; *l; ) {
        char *nl = strchr(l, '\n');
        if (!nl) { well_formed = 0; break; }
        if (strncmp(l, "{\"schema\":\"qguard.event.v1\"", 27) != 0 || nl[-1] != '}')
            well_formed = 0;
        lines++;
        l = nl + 1;
    }
    CHECK(well_formed && lines == 13);
    CHECK(strstr(out, "\"reason\":\"identity\",\"severity\":\"high\"") != NULL);
    CHECK(strstr(out, "\"kind\":\"first\"") != NULL);

    /* a small buffer yields only whole records, never a truncated one */
    char small[600];
    n = qg_render_events_json(&snap, small, sizeof small);
    CHECK(n == strlen(small) && n < sizeof small);
    CHECK(n == 0 || small[n - 1] == '\n');
    char tiny[16];
    CHECK(qg_render_events_json(&snap, tiny, sizeof tiny) == 0 && tiny[0] == '\0');
}

int main(void)
{
    test_option_grammar();
    test_per_ecu_rate();
    test_timing_alert_group();
    test_events_json();
    test_sha256();
    test_strict_numbers();
    test_secure_load();
    test_event_integrity();
    test_learn_clamp();
    test_default_allow_reported();
    test_policy_parse();
    test_hard_checks();
    test_rate_limit();
    test_dup_producer();
    test_learning_and_timing();
    test_payload_and_monitor();
    test_hist();
    test_render();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
