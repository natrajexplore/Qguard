/*
 * tickstats.c - companion code for docs/CODELAB.md
 *
 * A real-time worker thread runs a 1 ms control loop and measures its own
 * wake-up latency. A low-priority resource manager thread publishes the
 * numbers as a file and accepts commands through another:
 *
 *   cat  /dev/tickstats/stats
 *   echo reset > /dev/tickstats/control
 *
 * Build:  qcc -Vgcc_ntox86_64 -O2 -Wall -o tickstats tickstats.c
 *
 * SPDX-License-Identifier: MIT
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>

/* ---------- shared state ------------------------------------------------ */

typedef struct {
    uint64_t loops;
    uint64_t late_max_ns;
    uint64_t late_sum_ns;
} stats_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static stats_t         g_stats;

static uint64_t ts_ns(const struct timespec *t)
{
    return (uint64_t)t->tv_sec * 1000000000ull + (uint64_t)t->tv_nsec;
}

/* ---------- step 1: the real-time worker -------------------------------- */

static void *worker(void *arg)
{
    (void)arg;
    struct sched_param sp = { .sched_priority = 30 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    for (;;) {
        next.tv_nsec += 1000000;                  /* 1 ms period */
        if (next.tv_nsec >= 1000000000L) {
            next.tv_nsec -= 1000000000L;
            next.tv_sec++;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t late = ts_ns(&now) - ts_ns(&next);

        pthread_mutex_lock(&g_lock);
        g_stats.loops++;
        g_stats.late_sum_ns += late;
        if (late > g_stats.late_max_ns)
            g_stats.late_max_ns = late;
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

/* ---------- step 2: files and their attributes --------------------------- */

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attr_stats, attr_control;
static char                   page[512];
static size_t                 page_len;

/* ---------- step 3: io_read - snapshot under the lock, format outside ---- */

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb)
{
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    if (ocb->attr != &attr_stats)
        return EBADF;

    if (ocb->offset == 0) {                       /* fresh read: new snapshot */
        pthread_mutex_lock(&g_lock);
        stats_t s = g_stats;
        pthread_mutex_unlock(&g_lock);
        page_len = (size_t)snprintf(page, sizeof page,
            "loops        %llu\nlate avg     %llu ns\nlate max     %llu ns\n",
            (unsigned long long)s.loops,
            (unsigned long long)(s.loops ? s.late_sum_ns / s.loops : 0),
            (unsigned long long)s.late_max_ns);
        if (page_len >= sizeof page)
            page_len = sizeof page - 1;
        ocb->attr->nbytes = page_len;
    }

    size_t want = _IO_READ_GET_NBYTES(msg);
    size_t off = (size_t)ocb->offset;
    size_t n = off < page_len ? page_len - off : 0;
    if (n > want)
        n = want;
    _IO_SET_READ_NBYTES(ctp, n);
    if (n == 0)
        return _RESMGR_NPARTS(0);
    SETIOV(ctp->iov, page + off, n);
    ocb->offset += n;
    ocb->attr->flags |= IOFUNC_ATTR_ATIME;
    return _RESMGR_NPARTS(1);
}

/* ---------- step 4: io_write - commands ---------------------------------- */

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    if (ocb->attr != &attr_control)
        return EROFS;

    char buf[64];
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (n >= sizeof buf)
        return EFBIG;
    if (n > 0 && resmgr_msgget(ctp, buf, n, sizeof(msg->i)) == -1)
        return errno;
    buf[n] = '\0';

    if (strncmp(buf, "reset", 5) == 0) {
        pthread_mutex_lock(&g_lock);
        memset(&g_stats, 0, sizeof g_stats);
        pthread_mutex_unlock(&g_lock);
    }
    _IO_SET_WRITE_NBYTES(ctp, n);
    return _RESMGR_NPARTS(0);
}

/* ---------- step 5: wire it up ------------------------------------------- */

int main(void)
{
    dispatch_t *dpp = dispatch_create();
    if (!dpp) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read;
    io_funcs.read64 = io_read;
    io_funcs.write = io_write;
    io_funcs.write64 = io_write;

    iofunc_attr_init(&attr_stats, S_IFNAM | 0444, NULL, NULL);
    iofunc_attr_init(&attr_control, S_IFNAM | 0600, NULL, NULL);
    if (resmgr_attach(dpp, &rattr, "/dev/tickstats/stats", _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr_stats) == -1 ||
        resmgr_attach(dpp, &rattr, "/dev/tickstats/control", _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr_control) == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    pthread_t tid;
    if (pthread_create(&tid, NULL, worker, NULL) != 0) {
        perror("pthread_create");
        return EXIT_FAILURE;
    }

    /* this (main) thread becomes the low-priority resource manager */
    struct sched_param sp = { .sched_priority = 8 };
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        dispatch_context_t *next = dispatch_block(ctp);
        if (!next) {
            if (errno == EINTR)
                continue;
            perror("dispatch_block");
            return EXIT_FAILURE;
        }
        ctp = next;
        dispatch_handler(ctp);
    }
}
