/*
 * qg_shared.h - state shared between the gateway thread and the resource
 * manager thread inside qguardd.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef QG_SHARED_H
#define QG_SHARED_H

#include <pthread.h>
#include <stdint.h>
#include <time.h>

#include "qg_engine.h"
#include "qg_policy.h"

#define QG_PATH_LEN 256

typedef struct {
    pthread_mutex_t lock;          /* PTHREAD_PRIO_INHERIT (set in main)     */
    qg_engine_t    *eng;
    qg_policy_t    *pol;           /* owned; swapped on reload              */
    char            policy_path[QG_PATH_LEN];
    char            policy_dir[QG_PATH_LEN];   /* realpath; reloads must stay in it */
    uint32_t        trusted_uid;   /* policy files may be owned by root or this */
    int             telemetry_gid; /* group allowed to read stats/events      */
    char            last_result[512];
    int             resmgr_prio;
} qg_shared_t;

static inline uint64_t qg_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Attach /dev/qguard/{stats,events,control} (needs PROCMGR_AID_PATHSPACE,
 * so call before dropping abilities) and start the dispatch thread. */
int qg_resmgr_start(qg_shared_t *sh);

#endif /* QG_SHARED_H */
