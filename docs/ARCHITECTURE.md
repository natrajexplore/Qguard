# QGuard architecture

## 1. Threat model

| Adversary | Example | Defended by |
|---|---|---|
| Compromised ECU flooding the network | Head unit with a remote exploit | `rate` (per-ECU, then per-group token bucket) plus QNX priority ordering |
| Compromised ECU sending another domain's ids | Head unit sends brake pressure 0x0A0 | `policy` (group allow-list, default deny) |
| Compromised ECU claiming another ECU's identity | Head unit says "I am ecu 2" | `identity` (kernel uid vs policy uid) |
| Rogue process sharing a legitimate uid | Second service running as the brake uid | `dup_producer` (kernel pid ownership) |
| Recon / scanning | Sweep of all 2,048 ids | `policy` + `rate`, all logged |
| Compromised ECU firmware, fuzzing | Door ECU sends random payloads | `payload` (learned byte envelope) |
| Compromised ECU firmware, injecting | Engine ECU adds frames between real ones | `timing` (schedule grid) |

Out of scope: physical attacks, a compromised kernel or gateway, and attacks during the learning window.

## 2. Process architecture

```
                    ┌──────────────────────── qguardd ────────────────────────┐
  ECU processes     │  gateway thread (base prio 10, inherits sender prio)    │
  (one per ECU,     │    MsgReceive ─▶ ConnectClientInfo (cached per scoid)   │
   own uid, own ───▶│               ─▶ qg_engine_inspect()  [mutex, PI]       │
   priority)        │               ─▶ MsgReply(verdict, latency)             │
                    │  resmgr thread (prio 8)                                 │
                    │    /dev/qguard/stats   snapshot → render (outside lock) │
                    │    /dev/qguard/events  coalesced, flood-proof events    │
                    │    /dev/qguard/events.json  JSON Lines for a SOC        │
                    │    /dev/qguard/control mode | learn | reload | reset    │
                    │  1 Hz timer pulse: closes learning window when idle     │
                    └──────────────────────────────────────────────────────────┘
```

### Why synchronous message passing is a feature here

- **Back-pressure.** A sender blocks until its frame has been judged, so a flood is limited by the gateway's own pace and cannot fill a shared bus.
- **Priority ordering.** The kernel queues senders by priority. With the brake ECU at 40 and a flood at 10, the brake frame is received next even when the flood got there first.
- **Priority inheritance.** While handling the brake frame, the gateway thread runs at 40, so a medium-priority process cannot preempt it (no priority inversion). The engine mutex is created with `PTHREAD_PRIO_INHERIT` for the same reason.
- **Identity.** Each message carries the sender's connection, which the kernel maps to pid and credentials. Nothing in the payload can change that.

### Start-up sequence and least privilege

1. Parse the policy and allocate the engine (all memory up front).
2. `mlockall(MCL_CURRENT|MCL_FUTURE)` so no page faults occur on the hot path.
3. `name_attach("qguard")` and `resmgr_attach` for the three `/dev/qguard` files (these need the path-space ability).
4. Create the 1 Hz timer pulse; set the scheduling policy.
5. Optionally (`-U uid[:gid]`) clear supplementary groups and drop to an unprivileged uid, verifying that `setuid(0)` then fails.
6. `procmgr_ability(... PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK ...)` permanently drops spawn, fork, pathspace, setuid, setgid, io, interrupt and physical-memory abilities. From here on, a code-execution bug in the gateway cannot start processes, attach new names, change identity or touch hardware.

## 3. Policy model

```
group     chassis       20                 # security group + numeric tag (SGT-style)
group     infotainment  40  rate=60        # optional group-wide frame budget
ecu    2  chassis       brake_ecu  uid=2002
allow     chassis       0x080-0x0FF
default   deny
```

- Allow-lists are 2,048-bit bitmaps per group, so a lookup is one AND.
- ECU lookup is an index table keyed by ecu id: O(1).
- A reload parses into a new object outside the lock and swaps pointers inside it. A bad file is rejected and the old policy stays active.

## 4. Decision pipeline

Order matters. Cheap, deterministic, always-enforced checks run first:

```
unknown_ecu → identity → malformed → policy → rate → dup_producer → [learning? learn & forward]
            → timing → payload → forward
```

`rate` runs before `dup_producer`, so a flood never takes ownership of an id. Within `rate`, the ECU's own bucket (`ecu ... rate=`) is checked before its group's, so a flooding ECU cannot spend its group-mates' budget. Ownership is taken by the first producer of an id and released when the kernel reports that producer's disconnect.

## 5. Learning

During the learning window, for every id:

- **Welford mean and variance of inter-arrival time.** At the end, an id is *periodic* if its coefficient of variation is ≤ 0.35 and it has at least 8 intervals.
- **Per-byte min/max envelope and dlc.** At check time a margin of `max(2, span/8)` is allowed, so a signal that never quite reached its extremes during learning does not false-positive. Constant bytes keep a tight ±2 band, so random fuzzing is still caught with near certainty.
- **The schedule grid** (below) is locked and re-anchored freely, since learning traffic is trusted.

## 6. The timing detector: how it got here

The first version flagged a frame when its interval fell below 50% of the mean, with an exception when the previous interval had been long. The host scenario test, which applies harsh jitter on purpose, showed this was not enough: a *run* of late frames followed by catch-up produces a short interval with no long gap before it, and that is normal behaviour for any ECU on an absolute schedule. Each revision below was driven by a failing test. (The early runs also exposed a bug in the test itself: its "rare late frame" case could be up to 8 periods late instead of 0.8, which reorders frames in a way no real sender can. It was fixed before the comparisons below.)

| Version | Rule | Result |
|---|---|---|
| 1 | interval < 0.5 × mean, unless the previous gap was long | hundreds of false positives in the normal phase |
| 2 | schedule grid: one frame per period slot | 17 FPs in 22,437 normal-phase frames |
| 3 | + never snap the grid on a skipped slot (stops spill cascades) | 6 FPs, brake ECU only |
| 4 | + 10% early tolerance; late frames excluded from phase drift | brake clean; slow door ECU drifts (period estimate from only 80 samples) |
| 5 | + frequency-locked loop refining the period | 1 FP on the reference seed, but 9 of 30 random seeds failed |
| 6 | least-squares period fit replaces the loop; windowed-minimum phase; self-healing re-lock; 12 s learning (≥ 100 periods of the slowest ECU) | **0 FPs** on the reference run; **1 FP in ~10 M legitimate frames** over 300 seeds |

### Final design

For each periodic id:

- `period_ns` is a least-squares fit of arrival time against slot index over on-time frames, with exponential forgetting (~512 frames), clamped to ±5% of the learned mean. The slope's error falls as N^-1.5, whereas the plain mean's error is set by the jitter of the first and last frame. There is no feedback loop to destabilize.
- `slot_ns` is the grid point of the slot holding the last accepted frame.
- A frame **starts a new slot** if it arrives at least `0.9 × period` after `slot_ns`. Anything earlier is a second frame in an occupied slot → `timing`.
- **Phase tracking.** Delay only ever adds lateness, so a frame earlier than the 5% margin snaps the grid back immediately (only for the very next slot, never on a skipped one). If even the earliest of the last 16 frames sits well into its slot, the grid moves later to match.
- **Self-healing.** Injected frames are extras between real ones, so they never collide once per period. If collisions do arrive one period apart four times in a row, a whole stream is living off the grid, and the grid re-locks to it.
- Ownership release on disconnect also resets the grid, since a restarted ECU has a new phase.

The cost is a handful of floating-point operations per frame and about 80 bytes of state per id.

## 7. Telemetry without disturbing real time

- The resource manager runs in its own thread at priority 8, below every ECU.
- A read at offset 0 takes a snapshot (a `memcpy` of counters and the event ring under the lock) and renders text *outside* the lock, into a buffer owned by that open file (an extended OCB). Continuation reads use the same snapshot, so `cat` never sees a torn page, even with several readers at once.
- Identical consecutive events are coalesced with a repeat count, and the first event of each reason since reset is kept outside the ring, so a flood or a scan cannot erase how an attack began.
- `/dev/qguard/stats` and `/dev/qguard/events` are mode 0440 (root plus the `-g` telemetry group) and reject writes with `EROFS`, even from root. `/dev/qguard/control` is mode 0600. Every control command is audited on stderr with the caller's kernel-attested pid and uid.
- `reload` only accepts files that resolve (via `realpath`) to the startup policy's directory, owned by root or the gateway's uid and not writable by others. The SHA-256 of the active policy appears in `stats`, and can be pinned with `-H` or `reload <file> sha256=<hex>`.

## 8. Testing strategy

| Layer | How | Where |
|---|---|---|
| Policy parser | valid and invalid grammar, error line numbers | `tests/test_core.c` |
| Each check | targeted frames for every reason code | `tests/test_core.c` |
| Learning + timing + payload | synthetic jittered traffic, injection, jitter-not-attack | `tests/test_core.c` |
| Histogram | monotonic buckets, value ≤ bucket upper bound, percentile accuracy | `tests/test_core.c` |
| Renderers | bounded output, safe truncation | `tests/test_core.c` |
| End to end | real policy file, real payload generator, harsh jitter, all attacks | `tests/test_scenario.c` |
| Robustness | 300 random jitter seeds | `make soak` |
| Memory safety | AddressSanitizer + UBSan builds of every test program | `make sanitize`, CI |
| Robustness | 200k randomized policies and hostile frame streams, invariants after every frame; libFuzzer target | `tests/test_fuzz.c`, `make fuzz`, CI |
| Security regressions | strict numbers, secure loading, SHA-256 vectors, event-log flooding, learn clamp, fail-closed parse | `tests/test_core.c` |
| Static analysis | `gcc -fanalyzer`, cppcheck | `make analyze`, CI |
| QNX layer | compiled with `qcc`; end-to-end on QEMU via `scripts/demo.sh` | target |
