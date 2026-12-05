/*
 * qg_hist.h - fixed-size log-linear latency histogram (portable, header-only)
 *
 * 8 exact buckets for values 0..7, then 8 sub-buckets per power of two up to
 * 2^26 units. Constant memory, O(1) insert, ~12% worst-case percentile error.
 * The unit is chosen by the caller (QGuard uses microseconds for latency and
 * nanoseconds for decision cost).
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_HIST_H
#define QG_HIST_H

#include <stdint.h>

#define QG_HIST_N 200

typedef struct {
    uint32_t b[QG_HIST_N];
    uint64_t n;
    uint64_t sum;
    uint64_t max;
} qg_hist_t;

static inline int qg_hist_idx(uint64_t v)
{
    if (v < 8)
        return (int)v;
    int o = 63 - __builtin_clzll(v);          /* floor(log2(v)), >= 3 */
    int sub = (int)((v >> (o - 3)) & 7u);
    int idx = 8 + (o - 3) * 8 + sub;
    return idx >= QG_HIST_N ? QG_HIST_N - 1 : idx;
}

static inline uint64_t qg_hist_upper(int idx)
{
    if (idx < 8)
        return (uint64_t)idx;
    int o = (idx - 8) / 8 + 3;
    int sub = (idx - 8) % 8;
    uint64_t lower = (uint64_t)(8 + sub) << (o - 3);
    return lower + ((uint64_t)1 << (o - 3)) - 1;
}

static inline void qg_hist_add(qg_hist_t *h, uint64_t v)
{
    h->b[qg_hist_idx(v)]++;
    h->n++;
    h->sum += v;
    if (v > h->max)
        h->max = v;
}

/* p in [0,1]. Returns the upper bound of the bucket holding the p-quantile,
 * clamped to the observed maximum. 0 when empty. */
static inline uint64_t qg_hist_pct(const qg_hist_t *h, double p)
{
    if (h->n == 0)
        return 0;
    uint64_t target = (uint64_t)(p * (double)h->n);
    if (target >= h->n)
        target = h->n - 1;
    uint64_t seen = 0;
    for (int i = 0; i < QG_HIST_N; i++) {
        seen += h->b[i];
        if (seen > target) {
            uint64_t u = qg_hist_upper(i);
            return u > h->max ? h->max : u;
        }
    }
    return h->max;
}

#endif /* QG_HIST_H */
