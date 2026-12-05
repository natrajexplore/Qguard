/*
 * qg_engine.h - QGuard decision engine
 *
 * Every frame passes through a fixed pipeline of checks. Hard checks (identity,
 * segmentation policy, rate, producer binding) always drop. Statistical checks
 * (timing, payload envelope) drop in ENFORCE mode and only alert in MONITOR mode.
 *
 *   1. unknown_ecu   ecu_id not in policy
 *   2. identity      kernel-reported uid of the sender != uid bound to the ecu
 *   3. policy        CAN id not in the sender group's allow-list
 *   4. malformed     dlc > 8 or id > 0x7FF
 *   5. rate          ECU or group token bucket exhausted (DoS / flooding)
 *   6. dup_producer  a second process is producing an id another process owns
 *   7. timing        a second frame inside one period slot of a periodic id
 *                    (schedule-grid tracking; tolerant of late frames and
 *                    catch-up, so scheduling jitter does not false-positive;
 *                    self-heals if a regular stream keeps colliding)
 *   8. payload       dlc or byte values outside the learned envelope (fuzzing)
 *
 * The per-id model is learned during a configurable window after start
 * (Welford mean/variance of inter-arrival time; per-byte min/max). Learning
 * and inference are O(1) per frame with no dynamic allocation.
 *
 * Portable C11: no QNX headers. Unit-tested on the host.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_ENGINE_H
#define QG_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#include "qg_hist.h"
#include "qg_policy.h"

#define QG_EV_RING 64
#define QG_MAX_LEARN_S 3600.0     /* learning windows are clamped to 1 h       */

typedef enum {
    QG_ACT_FORWARD = 0,
    QG_ACT_ALERT   = 1,   /* forwarded, but flagged */
    QG_ACT_DROP    = 2,
} qg_action_t;

typedef enum {
    QG_R_OK = 0,
    QG_R_UNKNOWN_ECU,
    QG_R_IDENTITY,
    QG_R_POLICY,
    QG_R_MALFORMED,
    QG_R_RATE,
    QG_R_DUP_PRODUCER,
    QG_R_TIMING,
    QG_R_PAYLOAD,
    QG_R__COUNT
} qg_reason_t;

typedef enum {
    QG_MODE_MONITOR = 0,
    QG_MODE_ENFORCE = 1,
} qg_mode_t;

/* One frame as seen by the gateway. sender_uid and producer come from the
 * kernel (ConnectClientInfo / MsgReceive info), never from the payload. */
typedef struct {
    uint32_t ecu_id;       /* claimed by the sender          */
    uint32_t sender_uid;   /* attested by the kernel         */
    uint32_t producer;     /* attested by the kernel (pid)   */
    uint32_t can_id;
    uint8_t  dlc;
    uint8_t  data[8];
} qg_frame_t;

typedef struct {
    uint8_t action;        /* qg_action_t */
    uint8_t reason;        /* qg_reason_t */
    int8_t  group;         /* -1 if unknown */
} qg_verdict_t;

typedef struct {
    uint64_t last_ns;          /* last forwarded frame               */
    double   slot_ns;          /* schedule grid point of last frame  */
    double   period_ns;        /* grid spacing (least-squares fit)   */
    double   k_total;          /* slot index of last accepted frame  */
    double   t_anchor;         /* time origin of the fit             */
    double   rw, rk, rt, rkk, rkt;   /* weighted sums for the fit    */
    double   win_rmin;         /* earliest slot offset in window     */
    uint32_t win_n;
    uint64_t collide_ns;       /* last timing collision              */
    uint32_t collide_n;        /* consecutive period-spaced collisions */
    uint64_t n_intervals;      /* learning samples                   */
    double   mean_ns;          /* Welford                            */
    double   m2;
    uint32_t owner;            /* producing process (pid), 0 = none  */
    uint8_t  byte_min[8];
    uint8_t  byte_max[8];
    uint8_t  dlc;
    uint8_t  seen;             /* any frame during learning          */
    uint8_t  trained;          /* payload envelope valid             */
    uint8_t  periodic;         /* timing model valid                 */
    uint8_t  slot_ok;          /* schedule grid is locked            */
} qg_idstate_t;

/*
 * Security event. Identical consecutive events (same reason, action, claimed
 * ecu, id, pid and uid) are coalesced into one entry with a repeat count, so a
 * flood cannot push earlier evidence out of the ring. The first event of each
 * reason since the last reset is also kept separately (first_ev), so even a
 * scan that varies the id on every frame cannot erase how an attack began.
 */
typedef struct {
    uint64_t ts_ns;            /* first occurrence, relative to engine start */
    uint64_t last_ns;          /* latest coalesced occurrence                */
    uint32_t repeat;           /* occurrences folded into this entry (>= 1)  */
    uint32_t ecu_id;
    uint32_t can_id;
    uint32_t producer;
    uint32_t uid;
    uint8_t  reason;
    uint8_t  action;
} qg_event_t;

typedef struct {
    uint64_t frames, forwarded, alerted, dropped;
    uint64_t by_reason[QG_R__COUNT];
    uint64_t grp_fwd[QG_MAX_GROUPS];
    uint64_t grp_drop[QG_MAX_GROUPS];
    qg_hist_t grp_lat_us[QG_MAX_GROUPS];   /* gateway latency per group    */
    qg_hist_t decide_ns;                   /* cost of one qg_engine_inspect */
} qg_counters_t;

typedef struct {
    const qg_policy_t *pol;
    qg_mode_t mode;
    uint64_t  start_ns;
    uint64_t  learn_until_ns;
    int       learning;
    double    max_cv;          /* id is "periodic" if stddev/mean <= this       */
    uint32_t  trained_ids, periodic_ids;
    qg_idstate_t ids[QG_CAN_IDS];
    double    tokens[QG_MAX_GROUPS];
    uint64_t  bucket_ns[QG_MAX_GROUPS];
    double    ecu_tokens[QG_MAX_ECUS];     /* per-ECU buckets (ecu rate=)  */
    uint64_t  ecu_bucket_ns[QG_MAX_ECUS];
    qg_counters_t c;
    qg_event_t ev[QG_EV_RING];
    uint32_t  ev_head;
    uint64_t  ev_entries;      /* ring entries written (after coalescing)  */
    uint64_t  ev_total;        /* security events seen (before coalescing) */
    qg_event_t first_ev[QG_R__COUNT];   /* first event per reason, repeat=0: none */
} qg_engine_t;

/* Point-in-time copy for rendering outside the hot-path lock. */
typedef struct {
    qg_mode_t mode;
    int       learning;
    uint64_t  uptime_ns;
    uint64_t  learn_left_ns;
    uint32_t  trained_ids, periodic_ids;
    int       ngroups, necus;
    int       default_allow;
    int       has_digest;
    char      group_names[QG_MAX_GROUPS][QG_NAME_LEN];
    char      policy_source[64];
    char      policy_sha256[QG_SHA256_HEX_LEN];
    qg_counters_t c;
    qg_event_t ev[QG_EV_RING];
    uint32_t  ev_head;
    uint64_t  ev_entries;
    uint64_t  ev_total;
    qg_event_t first_ev[QG_R__COUNT];
} qg_snapshot_t;

void qg_engine_init(qg_engine_t *e, const qg_policy_t *pol, uint64_t now_ns,
                    double learn_seconds, qg_mode_t mode);

qg_verdict_t qg_engine_inspect(qg_engine_t *e, const qg_frame_t *f, uint64_t now_ns);

/* Called periodically; closes the learning window even with no traffic. */
void qg_engine_tick(qg_engine_t *e, uint64_t now_ns);

/* Producer process went away: release the ids it owned. */
void qg_engine_release_producer(qg_engine_t *e, uint32_t producer);

/* Swap the policy (caller owns the memory). Rate buckets are refilled. */
void qg_engine_set_policy(qg_engine_t *e, const qg_policy_t *pol, uint64_t now_ns);

/* Discard learned models and learn again for `seconds` (clamped to
 * QG_MAX_LEARN_S; NaN, infinities and values <= 0 mean "no learning"). */
void qg_engine_relearn(qg_engine_t *e, uint64_t now_ns, double seconds);

void qg_engine_reset_counters(qg_engine_t *e);

void qg_engine_record_latency(qg_engine_t *e, int group, uint64_t us);
void qg_engine_record_decide(qg_engine_t *e, uint64_t ns);

void qg_engine_snapshot(const qg_engine_t *e, uint64_t now_ns, qg_snapshot_t *s);

size_t qg_render_stats(const qg_snapshot_t *s, char *buf, size_t len);
size_t qg_render_events(const qg_snapshot_t *s, char *buf, size_t len);
/* JSON Lines (schema qguard.event.v1) for SOC export; whole records only. */
size_t qg_render_events_json(const qg_snapshot_t *s, char *buf, size_t len);

const char *qg_reason_str(int reason);
const char *qg_action_str(int action);

#endif /* QG_ENGINE_H */
