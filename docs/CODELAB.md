# Codelab: publish live telemetry from a real-time QNX 8.0 process as files

**Duration:** about 30 minutes · **Level:** intermediate C · **You'll need:** QNX SDP 8.0 ([QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere), free for non-commercial use), a QEMU target from `mkqnximage`, and VS Code with the QNX Toolkit (optional)

## What you'll build

A process with a **1 ms real-time control loop** that measures its own wake-up latency, and publishes the numbers through the path space:

```sh
$ cat /dev/tickstats/stats
loops        52031
late avg     3812 ns
late max     41022 ns
$ echo reset > /dev/tickstats/control
```

No sockets, no custom protocol and no client library. Any tool that can open a file can read your telemetry, from `cat` to a Python dashboard. The trick is a **resource manager**, the same mechanism QNX itself uses for `/dev/ser1` and file systems.

## What you'll learn

- How a resource manager attaches names and handles `read()` and `write()`
- How to keep telemetry from ever disturbing the real-time thread
- Why `ocb->offset` matters for a correct `cat`
- How to build, deploy and test on a QNX 8.0 target

The complete source is [`examples/codelab/tickstats.c`](../examples/codelab/tickstats.c) (~200 lines).

---

## Step 1: the real-time worker

The worker runs at `SCHED_FIFO` priority 30 and sleeps to an **absolute** deadline, so its period never drifts, no matter how long each iteration takes:

```c
clock_gettime(CLOCK_MONOTONIC, &next);
for (;;) {
    next.tv_nsec += 1000000;                       /* 1 ms period */
    if (next.tv_nsec >= 1000000000L) { next.tv_nsec -= 1000000000L; next.tv_sec++; }
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);

    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t late = ts_ns(&now) - ts_ns(&next);     /* wake-up latency */

    pthread_mutex_lock(&g_lock);
    g_stats.loops++; g_stats.late_sum_ns += late;
    if (late > g_stats.late_max_ns) g_stats.late_max_ns = late;
    pthread_mutex_unlock(&g_lock);
}
```

The critical section is three additions. Keep it that way: whatever the telemetry side does, the worker must never wait long for this lock. QNX mutexes use priority inheritance by default, so even when the low-priority reader holds the lock, it is boosted to priority 30 until it releases it.

## Step 2: attach two names

A resource manager is a server that receives messages. The library does the receiving; you register handlers:

```c
dispatch_t *dpp = dispatch_create();
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
io_funcs.read  = io_read;   io_funcs.read64  = io_read;
io_funcs.write = io_write;  io_funcs.write64 = io_write;

iofunc_attr_init(&attr_stats,   S_IFNAM | 0444, NULL, NULL);   /* r--r--r-- */
iofunc_attr_init(&attr_control, S_IFNAM | 0600, NULL, NULL);   /* rw------- */
resmgr_attach(dpp, &rattr, "/dev/tickstats/stats",   _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr_stats);
resmgr_attach(dpp, &rattr, "/dev/tickstats/control", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr_control);
```

Each name gets its own **attribute structure**. That's how one handler tells the files apart (`ocb->attr == &attr_stats`) and how the default permission checks know who may open what. The process manager creates `/dev/tickstats/` automatically.

> `resmgr_attach` needs the path-space ability (root, by default). In a production service, attach first and then permanently drop the abilities you no longer need with `procmgr_ability(... PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK ...)`.

## Step 3: `io_read`, snapshot under the lock and format outside it

```c
if (ocb->offset == 0) {                           /* fresh read: take a snapshot */
    pthread_mutex_lock(&g_lock);
    stats_t s = g_stats;                          /* a struct copy, nothing more */
    pthread_mutex_unlock(&g_lock);
    page_len = snprintf(page, sizeof page, "loops %llu\n...", ...);   /* slow part, unlocked */
    ocb->attr->nbytes = page_len;
}
size_t want = _IO_READ_GET_NBYTES(msg);
size_t off  = ocb->offset;
size_t n    = off < page_len ? page_len - off : 0;
if (n > want) n = want;
_IO_SET_READ_NBYTES(ctp, n);
if (n == 0) return _RESMGR_NPARTS(0);             /* EOF */
SETIOV(ctp->iov, page + off, n);
ocb->offset += n;
return _RESMGR_NPARTS(1);                         /* library replies for us */
```

Three details make this correct:

1. **Snapshot at offset 0 only.** `cat` may read in several chunks. If you re-render on every call, numbers change between chunks and the output tears. One snapshot per open-and-read keeps it consistent.
2. **Return 0 bytes at the end.** That's how `cat` knows to stop. Without the offset bookkeeping, `cat` loops forever.
3. **Use `_IO_READ_GET_NBYTES()`**, not `msg->i.nbytes`, so 64-bit (`_IO_READ64`) requests work too.

## Step 4: `io_write`, a command file

```c
size_t n = _IO_WRITE_GET_NBYTES(msg);
if (n >= sizeof buf) return EFBIG;
if (n > 0 && resmgr_msgget(ctp, buf, n, sizeof(msg->i)) == -1) return errno;
buf[n] = '\0';
if (strncmp(buf, "reset", 5) == 0) { /* lock, memset, unlock */ }
_IO_SET_WRITE_NBYTES(ctp, n);
return _RESMGR_NPARTS(0);
```

The data the client wrote follows the `_IO_WRITE` header. `resmgr_msgget()` copies it out of the client's buffer, even if it didn't all arrive with the first message. Reject writes to the stats file with `EROFS`, and the 0600 mode on the control file means only root can send commands.

## Step 5: run the resource manager below the real-time thread

```c
pthread_create(&tid, NULL, worker, NULL);             /* priority 30 */
struct sched_param sp = { .sched_priority = 8 };
pthread_setschedparam(pthread_self(), SCHED_RR, &sp); /* main thread: priority 8 */
dispatch_context_t *ctp = dispatch_context_alloc(dpp);
for (;;) { ctp = dispatch_block(ctp); dispatch_handler(ctp); }
```

A `cat` from the shell sends messages to the main thread, which then runs at the shell's priority (inheritance again), still below the worker. Telemetry can be read as often as you like without moving the control loop's timing.

## Step 6: build, deploy, test

```sh
source ~/qnx800/qnxsdp-env.sh
qcc -Vgcc_ntox86_64 -O2 -Wall -o tickstats examples/codelab/tickstats.c
scp tickstats root@<target-ip>:/tmp/
ssh root@<target-ip>
/tmp/tickstats &
cat /dev/tickstats/stats
echo reset > /dev/tickstats/control && cat /dev/tickstats/stats
ls -l /dev/tickstats/
```

Then try:

- `while true; do cat /dev/tickstats/stats; sleep 1; done` while running a CPU hog at priority 10 (`on -p 10 ...`). The worst-case lateness barely moves, because priority scheduling is doing its job.
- `echo hi > /dev/tickstats/stats` as root returns "Read-only file system".

For the **aarch64le** target (Raspberry Pi 4), build with `-Vgcc_ntoaarch64le`.

## Where to go next

- Add `devctl()` handling (`io_funcs.devctl`) for binary, typed commands.
- Support `select()`/`poll()` on the stats file with `io_funcs.notify`, so clients wake up when numbers change.
- See this pattern in a larger system: **QGuard** (`qnx/qg_resmgr.c` in this repository) serves `/dev/qguard/stats`, `events` and `control` for a real-time in-vehicle security gateway.

## References

- [Single-threaded device resource manager example (QNX SDP 8.0)](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/skeleton_SIMPLE_ST_EG.html)
- [Handling the `_IO_READ` message](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/read_write_HANDLING_READ_MSG.html)
- [Handling the `_IO_WRITE` message](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/read_write_HANDLING_WRITE_MSG.html)
- [QNX Toolkit for VS Code](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html)
