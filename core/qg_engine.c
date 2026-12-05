/*
 * qg_engine.c - QGuard decision engine (portable)
 *
 * SPDX-License-Identifier: MIT
 */
#include "qg_engine.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define MIN_TRAIN_INTERVALS 8
#define SLOT_MARGIN 0.05     /* earliest on-time frame sits 5% into its slot   */
#define SLOT_EARLY  0.10     /* a frame may start a slot up to 10% p early      */
#define RELOCK_AFTER 4       /* period-spaced collisions before re-locking     */

static double fit_period(const qg_idstate_t *s);

static const char *const reason_names[QG_R__COUNT] = {
    "ok", "unknown_ecu", "identity", "policy", "malformed",
    "rate", "dup_producer", "timing", "payload",
};

const char *qg_reason_str(int r)
{
    return (r >= 0 && r < QG_R__COUNT) ? reason_names[r] : "?";
}

const char *qg_action_str(int a)
{
    switch (a) {
    case QG_ACT_FORWARD: return "FWD";
    case QG_ACT_ALERT:   return "ALERT";
    case QG_ACT_DROP:    return "DROP";
    default:             return "?";
    }
}

static double bucket_cap(uint32_t rate)
{
    return rate / 10.0 < 1.0 ? 1.0 : rate / 10.0;      /* 100 ms burst */
}

static void refill_all(qg_engine_t *e, uint64_t now_ns)
{
    for (int g = 0; g < QG_MAX_GROUPS; g++) {
        uint32_t rate = (e->pol && g < e->pol->ngroups) ? e->pol->groups[g].rate_hz : 0;
        e->tokens[g] = bucket_cap(rate);
        e->bucket_ns[g] = now_ns;
    }
    for (int i = 0; i < QG_MAX_ECUS; i++) {
        uint32_t rate = (e->pol && i < e->pol->necus) ? e->pol->ecus[i].rate_hz : 0;
        e->ecu_tokens[i] = bucket_cap(rate);
        e->ecu_bucket_ns[i] = now_ns;
    }
}

static void clear_models(qg_engine_t *e)
{
    for (int i = 0; i < QG_CAN_IDS; i++) {
        uint32_t owner = e->ids[i].owner;      /* ownership survives relearn */
        memset(&e->ids[i], 0, sizeof e->ids[i]);
        e->ids[i].owner = owner;
        memset(e->ids[i].byte_min, 0xFF, 8);
    }
    e->trained_ids = e->periodic_ids = 0;
}

void qg_engine_init(qg_engine_t *e, const qg_policy_t *pol, uint64_t now_ns,
                    double learn_seconds, qg_mode_t mode)
{
    memset(e, 0, sizeof *e);
    e->pol = pol;
    e->mode = mode;
    e->start_ns = now_ns;
    e->max_cv = 0.35;
    clear_models(e);
    refill_all(e, now_ns);
    qg_engine_relearn(e, now_ns, learn_seconds);
}

void qg_engine_relearn(qg_engine_t *e, uint64_t now_ns, double seconds)
{
    clear_models(e);
    /* !(x > 0) also catches NaN; the clamp keeps the cast below defined */
    if (!(seconds > 0) || isinf(seconds))
        seconds = 0;
    if (seconds > QG_MAX_LEARN_S)
        seconds = QG_MAX_LEARN_S;
    if (seconds > 0) {
        e->learning = 1;
        e->learn_until_ns = now_ns + (uint64_t)(seconds * 1e9);
    } else {
        e->learning = 0;
        e->learn_until_ns = now_ns;
    }
}

static void finish_learning(qg_engine_t *e)
{
    e->learning = 0;
    e->trained_ids = e->periodic_ids = 0;
    for (int i = 0; i < QG_CAN_IDS; i++) {
        qg_idstate_t *s = &e->ids[i];
        if (!s->seen)
            continue;
        s->trained = 1;
        e->trained_ids++;
        if (s->n_intervals >= MIN_TRAIN_INTERVALS && s->mean_ns > 0) {
            double var = s->m2 / (double)(s->n_intervals - 1);
            double cv = sqrt(var) / s->mean_ns;
            if (cv <= e->max_cv && s->slot_ok) {
                double fp = fit_period(s);
                if (fp > 0.95 * s->mean_ns && fp < 1.05 * s->mean_ns)
                    s->period_ns = fp;
                s->periodic = 1;
                e->periodic_ids++;
            }
        }
    }
}

void qg_engine_tick(qg_engine_t *e, uint64_t now_ns)
{
    if (e->learning && now_ns >= e->learn_until_ns)
        finish_learning(e);
}

void qg_engine_set_policy(qg_engine_t *e, const qg_policy_t *pol, uint64_t now_ns)
{
    e->pol = pol;
    refill_all(e, now_ns);
}

void qg_engine_reset_counters(qg_engine_t *e)
{
    memset(&e->c, 0, sizeof e->c);
    e->ev_head = 0;
    e->ev_entries = 0;
    e->ev_total = 0;
    memset(e->ev, 0, sizeof e->ev);
    memset(e->first_ev, 0, sizeof e->first_ev);
}

void qg_engine_release_producer(qg_engine_t *e, uint32_t producer)
{
    if (producer == 0)
        return;
    for (int i = 0; i < QG_CAN_IDS; i++)
        if (e->ids[i].owner == producer) {
            e->ids[i].owner = 0;
            e->ids[i].slot_ok = 0;      /* a restarted ECU has a new phase */
        }
}

void qg_engine_record_latency(qg_engine_t *e, int group, uint64_t us)
{
    if (group >= 0 && group < QG_MAX_GROUPS)
        qg_hist_add(&e->c.grp_lat_us[group], us);
}

void qg_engine_record_decide(qg_engine_t *e, uint64_t ns)
{
    qg_hist_add(&e->c.decide_ns, ns);
}

static int same_event(const qg_event_t *ev, const qg_frame_t *f, int reason, int action)
{
    return ev->reason == reason && ev->action == action && ev->ecu_id == f->ecu_id &&
           ev->can_id == f->can_id && ev->producer == f->producer &&
           ev->uid == f->sender_uid;
}

static void fill_event(qg_event_t *ev, const qg_frame_t *f, uint64_t ts, int reason,
                       int action)
{
    ev->ts_ns = ev->last_ns = ts;
    ev->repeat = 1;
    ev->ecu_id = f->ecu_id;
    ev->can_id = f->can_id;
    ev->producer = f->producer;
    ev->uid = f->sender_uid;
    ev->reason = (uint8_t)reason;
    ev->action = (uint8_t)action;
}

static void log_event(qg_engine_t *e, const qg_frame_t *f, uint64_t now_ns,
                      int reason, int action)
{
    uint64_t ts = now_ns > e->start_ns ? now_ns - e->start_ns : 0;
    e->ev_total++;

    /* first occurrence of this reason since reset: kept outside the ring */
    if (e->first_ev[reason].repeat == 0)
        fill_event(&e->first_ev[reason], f, ts, reason, action);

    /* coalesce a repeat of the newest entry instead of evicting the oldest */
    if (e->ev_entries > 0) {
        qg_event_t *newest = &e->ev[(e->ev_head + QG_EV_RING - 1) % QG_EV_RING];
        if (same_event(newest, f, reason, action) && newest->repeat < UINT32_MAX) {
            newest->repeat++;
            newest->last_ns = ts;
            return;
        }
    }

    fill_event(&e->ev[e->ev_head], f, ts, reason, action);
    e->ev_head = (e->ev_head + 1) % QG_EV_RING;
    e->ev_entries++;
}

static qg_verdict_t finish(qg_engine_t *e, const qg_frame_t *f, uint64_t now_ns,
                           int group, int reason, int action)
{
    qg_verdict_t v = { (uint8_t)action, (uint8_t)reason, (int8_t)group };
    e->c.frames++;
    e->c.by_reason[reason]++;
    switch (action) {
    case QG_ACT_FORWARD: e->c.forwarded++; break;
    case QG_ACT_ALERT:   e->c.alerted++;   break;
    default:             e->c.dropped++;   break;
    }
    if (group >= 0) {
        if (action == QG_ACT_DROP)
            e->c.grp_drop[group]++;
        else
            e->c.grp_fwd[group]++;
    }
    if (reason != QG_R_OK)
        log_event(e, f, now_ns, reason, action);
    return v;
}

static int bucket_take(double *tokens, uint64_t *stamp, uint32_t rate, uint64_t now_ns)
{
    if (rate == 0)
        return 1;
    double cap = bucket_cap(rate);
    if (now_ns > *stamp) {
        *tokens += (double)(now_ns - *stamp) * 1e-9 * rate;
        if (*tokens > cap)
            *tokens = cap;
        *stamp = now_ns;
    }
    if (*tokens < 1.0)
        return 0;
    *tokens -= 1.0;
    return 1;
}

/*
 * Per-ECU budget first, then the group's. A flooding ECU exhausts its own
 * bucket before it can spend any of the group's, so the other members of
 * its group keep their share (e.g. a compromised head unit can no longer
 * starve another infotainment ECU).
 */
static int take_token(qg_engine_t *e, const qg_ecu_t *ecu, int g, uint64_t now_ns)
{
    int slot = (int)(ecu - e->pol->ecus);
    if (slot >= 0 && slot < QG_MAX_ECUS &&
        !bucket_take(&e->ecu_tokens[slot], &e->ecu_bucket_ns[slot], ecu->rate_hz, now_ns))
        return 0;
    return bucket_take(&e->tokens[g], &e->bucket_ns[g], e->pol->groups[g].rate_hz, now_ns);
}

/*
 * Schedule grid. A periodic ECU sends on an absolute schedule, so its frames
 * fall on a grid with spacing p (the learned period); scheduling delay only
 * ever makes a frame late, never early. slot_ns is the grid point of the slot
 * holding the last accepted frame. A frame starting a new slot must arrive at
 * least p after that grid point; anything earlier is a second frame in an
 * occupied slot - an injection. A late frame (up to ~0.9 p) stays in its own
 * slot, and the on-time frame after it lands in the next one, so jitter and
 * catch-up never trip the check.
 */
static int slot_is_new(const qg_idstate_t *s, uint64_t now_ns)
{
    return (double)now_ns - s->slot_ns >= (1.0 - SLOT_EARLY) * s->period_ns;
}

static void slot_anchor(qg_idstate_t *s, uint64_t now_ns)
{
    s->slot_ns = (double)now_ns - SLOT_MARGIN * s->period_ns;
    s->slot_ok = 1;
    s->k_total = 0;
    s->t_anchor = (double)now_ns;
    s->rw = s->rk = s->rt = s->rkk = s->rkt = 0;
    s->win_n = 0;
}

/*
 * Period estimate: least-squares fit of arrival time against slot index over
 * on-time frames, with exponential forgetting (~512 frames). Unlike the plain
 * mean of intervals, whose error is set by the jitter of the first and last
 * frame, the slope's error falls as N^-1.5, and there is no feedback loop to
 * destabilise. The origin is re-centred so the sums stay well conditioned.
 */
static void fit_add(qg_idstate_t *s, uint64_t now_ns)
{
    const double lambda = 1.0 - 1.0 / 512.0;
    double k = s->k_total, t = (double)now_ns - s->t_anchor;
    s->rw  = s->rw  * lambda + 1.0;
    s->rk  = s->rk  * lambda + k;
    s->rt  = s->rt  * lambda + t;
    s->rkk = s->rkk * lambda + k * k;
    s->rkt = s->rkt * lambda + k * t;

    if (s->k_total >= 4096) {                 /* shift origin by (K0, T0) */
        double K0 = s->k_total, T0 = t;
        s->rkt = s->rkt - K0 * s->rt - T0 * s->rk + s->rw * K0 * T0;
        s->rkk = s->rkk - 2.0 * K0 * s->rk + s->rw * K0 * K0;
        s->rk -= s->rw * K0;
        s->rt -= s->rw * T0;
        s->k_total = 0;
        s->t_anchor += T0;
    }
}

static double fit_period(const qg_idstate_t *s)
{
    if (s->rw < 16.0)
        return 0;
    double den = s->rw * s->rkk - s->rk * s->rk;
    if (den <= 0)
        return 0;
    return (s->rw * s->rkt - s->rk * s->rt) / den;
}

static void slot_advance(qg_idstate_t *s, uint64_t now_ns, int refine)
{
    double p = s->period_ns;
    double k = floor(((double)now_ns - s->slot_ns + SLOT_EARLY * p) / p);
    s->slot_ns += k * p;
    s->k_total += k;
    double r = (double)now_ns - s->slot_ns;     /* -SLOT_EARLY*p <= r < (1-SLOT_EARLY)*p */
    double m = SLOT_MARGIN * p;
    /* Phase: scheduling delay only ever makes frames late, so the earliest
     * frame seen is the best evidence of where the schedule really is.
     *  - A frame earlier than the margin snaps the grid back at once (only
     *    for the very next slot: one that skipped a slot may be an extremely
     *    late frame spilling over, and snapping to it would cost a period).
     *  - If even the earliest of the last 16 frames sits well into its slot,
     *    the grid is running early (e.g. it snapped to an injected frame):
     *    move it later so that frame lands on the margin. */
    if (r < m && k < 2.0)
        s->slot_ns -= m - r;
    if (s->win_n == 0 || r < s->win_rmin)
        s->win_rmin = r;
    if (++s->win_n >= 16) {
        if (s->win_rmin > m)
            s->slot_ns += s->win_rmin - m;
        s->win_n = 0;
    }

    if (r < 0.5 * p)
        fit_add(s, now_ns);
    if (refine) {
        double fp = fit_period(s);
        /* never let the fit wander far from what was learned */
        if (fp > 0.95 * s->mean_ns && fp < 1.05 * s->mean_ns)
            s->period_ns = fp;
    }
}

static void mark_accepted(qg_idstate_t *s, uint64_t now_ns)
{
    s->last_ns = now_ns;
    s->collide_n = 0;
    if (!s->periodic)
        return;
    if (s->slot_ok)
        slot_advance(s, now_ns, 1);
    else
        slot_anchor(s, now_ns);         /* first frame of a restarted ECU */
}

static void learn(qg_idstate_t *s, const qg_frame_t *f, uint64_t now_ns)
{
    if (s->seen && now_ns > s->last_ns) {
        double x = (double)(now_ns - s->last_ns);
        s->n_intervals++;
        double d = x - s->mean_ns;
        s->mean_ns += d / (double)s->n_intervals;
        s->m2 += d * (x - s->mean_ns);
    }
    if (s->n_intervals >= MIN_TRAIN_INTERVALS) {
        /* learning traffic is trusted: lock the grid, re-anchor on conflict.
         * The period follows the running mean; the frequency lock takes over
         * once learning ends and the estimate is stable. */
        s->period_ns = s->mean_ns;
        if (!s->slot_ok || !slot_is_new(s, now_ns))
            slot_anchor(s, now_ns);
        else
            slot_advance(s, now_ns, 0);
    }
    if (!s->seen || f->dlc > s->dlc)
        s->dlc = f->dlc;
    for (int i = 0; i < f->dlc && i < 8; i++) {
        if (f->data[i] < s->byte_min[i]) s->byte_min[i] = f->data[i];
        if (f->data[i] > s->byte_max[i]) s->byte_max[i] = f->data[i];
    }
    s->seen = 1;
}

qg_verdict_t qg_engine_inspect(qg_engine_t *e, const qg_frame_t *f, uint64_t now_ns)
{
    if (e->learning && now_ns >= e->learn_until_ns)
        finish_learning(e);

    const qg_ecu_t *ecu = e->pol ? qg_policy_find_ecu(e->pol, f->ecu_id) : NULL;
    if (!ecu)
        return finish(e, f, now_ns, -1, QG_R_UNKNOWN_ECU, QG_ACT_DROP);
    int g = ecu->group;

    if (ecu->uid != QG_UID_ANY && ecu->uid != f->sender_uid)
        return finish(e, f, now_ns, g, QG_R_IDENTITY, QG_ACT_DROP);

    if (f->can_id >= QG_CAN_IDS || f->dlc > 8)
        return finish(e, f, now_ns, g, QG_R_MALFORMED, QG_ACT_DROP);

    if (!qg_policy_id_allowed(e->pol, g, f->can_id))
        return finish(e, f, now_ns, g, QG_R_POLICY, QG_ACT_DROP);

    if (!take_token(e, ecu, g, now_ns))
        return finish(e, f, now_ns, g, QG_R_RATE, QG_ACT_DROP);

    qg_idstate_t *s = &e->ids[f->can_id];
    if (s->owner == 0)
        s->owner = f->producer;
    else if (f->producer != 0 && s->owner != f->producer)
        return finish(e, f, now_ns, g, QG_R_DUP_PRODUCER, QG_ACT_DROP);

    if (e->learning) {
        learn(s, f, now_ns);
        s->last_ns = now_ns;
        return finish(e, f, now_ns, g, QG_R_OK, QG_ACT_FORWARD);
    }

    int anomaly = QG_R_OK;
    if (s->periodic && s->slot_ok && !slot_is_new(s, now_ns)) {
        anomaly = QG_R_TIMING;
        /* Self-healing: injected frames are extra frames between real ones,
         * so they never collide once per period, regularly. If collisions do
         * arrive one period apart, a whole stream is living off the grid -
         * the grid is wrong (e.g. a burst nudged it), so re-lock to it. */
        double since = (double)(now_ns - s->collide_ns);
        if (s->collide_n && since > 0.8 * s->period_ns && since < 1.2 * s->period_ns)
            s->collide_n++;
        else
            s->collide_n = 1;
        s->collide_ns = now_ns;
        if (s->collide_n >= RELOCK_AFTER) {
            slot_anchor(s, now_ns);
            s->collide_n = 0;
            s->last_ns = now_ns;
            return finish(e, f, now_ns, g, QG_R_OK, QG_ACT_FORWARD);
        }
    } else if (s->trained) {
        if (f->dlc != s->dlc) {
            anomaly = QG_R_PAYLOAD;
        } else {
            for (int i = 0; i < f->dlc; i++) {
                /* tolerate a margin around the learned envelope so a signal
                 * that never quite hit its extremes during learning does not
                 * false-positive; constant bytes still get a tight +-2 band */
                int lo = s->byte_min[i], hi = s->byte_max[i];
                int m = (hi - lo) / 8;
                if (m < 2)
                    m = 2;
                if ((int)f->data[i] < lo - m || (int)f->data[i] > hi + m) {
                    anomaly = QG_R_PAYLOAD;
                    break;
                }
            }
        }
    }

    if (anomaly != QG_R_OK) {
        int act = e->mode == QG_MODE_ENFORCE ? QG_ACT_DROP : QG_ACT_ALERT;
        /* a group can ask for timing anomalies to alert only (high-jitter
         * domains); hard checks and payload checks are unaffected */
        if (anomaly == QG_R_TIMING && e->pol->groups[g].timing_alert)
            act = QG_ACT_ALERT;
        if (act == QG_ACT_ALERT)
            mark_accepted(s, now_ns);
        return finish(e, f, now_ns, g, anomaly, act);
    }

    mark_accepted(s, now_ns);
    return finish(e, f, now_ns, g, QG_R_OK, QG_ACT_FORWARD);
}

void qg_engine_snapshot(const qg_engine_t *e, uint64_t now_ns, qg_snapshot_t *s)
{
    memset(s, 0, sizeof *s);
    s->mode = e->mode;
    s->learning = e->learning && now_ns < e->learn_until_ns;
    s->uptime_ns = now_ns > e->start_ns ? now_ns - e->start_ns : 0;
    s->learn_left_ns = s->learning ? e->learn_until_ns - now_ns : 0;
    s->trained_ids = e->trained_ids;
    s->periodic_ids = e->periodic_ids;
    if (e->pol) {
        s->ngroups = e->pol->ngroups;
        s->necus = e->pol->necus;
        s->default_allow = e->pol->default_allow;
        s->has_digest = e->pol->has_digest;
        for (int g = 0; g < e->pol->ngroups; g++)
            memcpy(s->group_names[g], e->pol->groups[g].name, QG_NAME_LEN);
        memcpy(s->policy_source, e->pol->source, sizeof s->policy_source);
        s->policy_source[sizeof s->policy_source - 1] = '\0';
        if (e->pol->has_digest)
            qg_sha256_hex(e->pol->sha256, s->policy_sha256);
    }
    s->c = e->c;
    memcpy(s->ev, e->ev, sizeof s->ev);
    s->ev_head = e->ev_head;
    s->ev_entries = e->ev_entries;
    s->ev_total = e->ev_total;
    memcpy(s->first_ev, e->first_ev, sizeof s->first_ev);
}

/* bounded append */
typedef struct { char *buf; size_t len, pos; } sb_t;

static void sb_printf(sb_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(sb_t *b, const char *fmt, ...)
{
    if (b->pos >= b->len)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->buf + b->pos, b->len - b->pos, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    b->pos += (size_t)n;
    if (b->pos >= b->len)
        b->pos = b->len - 1;
}

size_t qg_render_stats(const qg_snapshot_t *s, char *buf, size_t len)
{
    if (!buf || len == 0)
        return 0;
    buf[0] = '\0';
    sb_t b = { buf, len, 0 };
    const qg_counters_t *c = &s->c;

    sb_printf(&b, "QGuard zero-trust CAN gateway   uptime %.1fs   mode %s\n",
              s->uptime_ns / 1e9, s->mode == QG_MODE_ENFORCE ? "ENFORCE" : "MONITOR");
    if (s->learning)
        sb_printf(&b, "phase   LEARNING (%.1fs left)\n", s->learn_left_ns / 1e9);
    else
        sb_printf(&b, "phase   PROTECTING (%u ids profiled, %u periodic)\n",
                  s->trained_ids, s->periodic_ids);
    sb_printf(&b, "policy  %s  (%d groups, %d ecus, default %s)\n",
              s->policy_source[0] ? s->policy_source : "-", s->ngroups, s->necus,
              s->default_allow ? "ALLOW - WARNING: not zero-trust" : "deny");
    if (s->has_digest)
        sb_printf(&b, "sha256  %s\n", s->policy_sha256);
    sb_printf(&b, "frames  %llu   forwarded %llu   alerted %llu   dropped %llu\n",
              (unsigned long long)c->frames, (unsigned long long)c->forwarded,
              (unsigned long long)c->alerted, (unsigned long long)c->dropped);
    sb_printf(&b, "decide  p50 %llu ns   p99 %llu ns   max %llu ns   (cost of one decision)\n\n",
              (unsigned long long)qg_hist_pct(&c->decide_ns, 0.50),
              (unsigned long long)qg_hist_pct(&c->decide_ns, 0.99),
              (unsigned long long)c->decide_ns.max);

    sb_printf(&b, "BLOCKED BY\n");
    for (int r = 1; r < QG_R__COUNT; r++)
        sb_printf(&b, "  %-13s %10llu\n", qg_reason_str(r),
                  (unsigned long long)c->by_reason[r]);

    sb_printf(&b, "\n%-14s %10s %10s %9s %9s %9s\n",
              "GROUP", "PASSED", "DROPPED", "LAT p50", "LAT p99", "LAT max");
    for (int g = 0; g < s->ngroups; g++) {
        const qg_hist_t *h = &c->grp_lat_us[g];
        sb_printf(&b, "%-14s %10llu %10llu %7lluus %7lluus %7lluus\n",
                  s->group_names[g],
                  (unsigned long long)c->grp_fwd[g], (unsigned long long)c->grp_drop[g],
                  (unsigned long long)qg_hist_pct(h, 0.50),
                  (unsigned long long)qg_hist_pct(h, 0.99),
                  (unsigned long long)h->max);
    }
    return b.pos;
}

size_t qg_render_events(const qg_snapshot_t *s, char *buf, size_t len)
{
    if (!buf || len == 0)
        return 0;
    buf[0] = '\0';
    sb_t b = { buf, len, 0 };
    uint64_t n = s->ev_entries < QG_EV_RING ? s->ev_entries : QG_EV_RING;
    sb_printf(&b, "# last %llu entries, %llu security events in total, newest first\n",
              (unsigned long long)n, (unsigned long long)s->ev_total);
    for (uint64_t i = 0; i < n; i++) {
        uint32_t idx = (s->ev_head + QG_EV_RING - 1 - (uint32_t)i) % QG_EV_RING;
        const qg_event_t *ev = &s->ev[idx];
        sb_printf(&b, "[%9.3fs] %-5s %-12s ecu=%-3u id=0x%03X pid=%-8u uid=%u",
                  ev->ts_ns / 1e9, qg_action_str(ev->action), qg_reason_str(ev->reason),
                  ev->ecu_id, ev->can_id, ev->producer, ev->uid);
        if (ev->repeat > 1)
            sb_printf(&b, " x%u (until %.3fs)", ev->repeat, ev->last_ns / 1e9);
        sb_printf(&b, "\n");
    }
    sb_printf(&b, "# first occurrence of each reason since reset (flood-proof)\n");
    for (int r = 1; r < QG_R__COUNT; r++) {
        const qg_event_t *ev = &s->first_ev[r];
        if (ev->repeat == 0)
            continue;
        sb_printf(&b, "[%9.3fs] %-5s %-12s ecu=%-3u id=0x%03X pid=%-8u uid=%u\n",
                  ev->ts_ns / 1e9, qg_action_str(ev->action), qg_reason_str(ev->reason),
                  ev->ecu_id, ev->can_id, ev->producer, ev->uid);
    }
    return b.pos;
}

/*
 * JSON Lines export for a vehicle SOC / UN R155 incident pipeline: one record
 * per line, newest ring entry first, then the first occurrence of each
 * reason. Every string value is a fixed token (reason/action names, hex
 * digest), so no escaping is needed and the output cannot be injected into.
 */
static const char *severity_of(int reason)
{
    switch (reason) {
    case QG_R_IDENTITY:
    case QG_R_DUP_PRODUCER:
    case QG_R_POLICY:
        return "high";
    case QG_R_RATE:
    case QG_R_TIMING:
    case QG_R_PAYLOAD:
        return "medium";
    default:
        return "low";
    }
}

static void json_event(sb_t *b, const qg_snapshot_t *s, const qg_event_t *ev, int first)
{
    sb_printf(b, "{\"schema\":\"qguard.event.v1\",\"kind\":\"%s\",\"ts_s\":%.6f,"
                 "\"last_s\":%.6f,\"repeat\":%u,\"action\":\"%s\",\"reason\":\"%s\","
                 "\"severity\":\"%s\",\"ecu\":%u,\"can_id\":%u,\"pid\":%u,\"uid\":%u,"
                 "\"policy_sha256\":\"%s\"}\n",
              first ? "first" : "recent", ev->ts_ns / 1e9, ev->last_ns / 1e9, ev->repeat,
              qg_action_str(ev->action), qg_reason_str(ev->reason), severity_of(ev->reason),
              ev->ecu_id, ev->can_id, ev->producer, ev->uid,
              s->has_digest ? s->policy_sha256 : "");
}

size_t qg_render_events_json(const qg_snapshot_t *s, char *buf, size_t len)
{
    if (!buf || len == 0)
        return 0;
    buf[0] = '\0';
    sb_t b = { buf, len, 0 };
    uint64_t n = s->ev_entries < QG_EV_RING ? s->ev_entries : QG_EV_RING;
    for (uint64_t i = 0; i < n; i++) {
        uint32_t idx = (s->ev_head + QG_EV_RING - 1 - (uint32_t)i) % QG_EV_RING;
        json_event(&b, s, &s->ev[idx], 0);
    }
    for (int r = 1; r < QG_R__COUNT; r++)
        if (s->first_ev[r].repeat)
            json_event(&b, s, &s->first_ev[r], 1);
    /* never emit a truncated (unparseable) last record */
    if (b.pos == len - 1) {
        char *nl = NULL;
        for (size_t i = b.pos; i > 0; i--)
            if (buf[i - 1] == '\n') {
                nl = &buf[i - 1];
                break;
            }
        b.pos = nl ? (size_t)(nl - buf) + 1 : 0;
        buf[b.pos] = '\0';
    }
    return b.pos;
}
