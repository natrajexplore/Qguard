# QGuard — a zero-trust in-vehicle network gateway for QNX 8.0

[![ci](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Every ECU is a QNX process. Every CAN frame is a message to the gateway. Identity comes from the microkernel, never from the packet.**

QGuard is a real-time security gateway for software-defined vehicles. Each frame passes through eight checks in a constant-time pipeline before it reaches the rest of the car. Two of them are possible only because the gateway runs on QNX:

1. **Kernel-attested identity.** An infotainment process cannot claim to be the brake ECU, because the gateway reads the sender's uid from the kernel (`ConnectClientInfo`), not from the frame.
2. **Producer binding.** A second process cannot quietly start producing an identifier that another process owns, because every message arrives with the kernel-reported pid of its sender.

On a real CAN bus neither is possible: any node can transmit any identifier, and nobody can tell who sent it.

**Category:** Automotive & Mobility · **Also entering:** Best Use of QNX-specific Technologies
**Runs on:** QNX 8.0 (QNX Everywhere) on QEMU x86_64; builds for aarch64le (Raspberry Pi 4)
**License:** MIT

---

## Why this problem

- CAN, the bus that still carries brake, steering and powertrain traffic, has **no sender authentication**. Compromise one connected ECU (often the head unit) and you can inject frames that safety ECUs will trust. This class of attack has been shown on production vehicles.
- Since **July 2024, UN R155 has required a certified cybersecurity management system for every new vehicle sold in the EU** and other UNECE markets. OEMs need ways to detect and respond to in-vehicle attacks.
- Software-defined vehicles consolidate ECUs as processes on shared compute, and QNX runs that compute in many cars. Once two "ECUs" are two processes, the microkernel can answer the questions the bus never could: *who sent this, and is it theirs to send?*

QGuard applies the zero-trust segmentation model from enterprise networks (security groups, an explicit allow-list matrix, identity bound to the endpoint) inside the vehicle. It does so on a real-time foundation, so the security layer never costs the brake ECU its deadline.

## What it does

```
 brake_ecu (prio 40, uid 2002) ──MsgSend──┐
 engine_ecu (prio 30, uid 1001) ─MsgSend──┤      ┌───────────── qguardd ──────────────┐
 door_ecu  (prio 15, uid 3003) ──MsgSend──┼────▶ │ MsgReceive (priority-ordered)       │
 head_unit (prio 12, uid 4004) ──MsgSend──┤      │  └ ConnectClientInfo → uid, pid     │
 attacker  (prio 10, uid 4004) ──MsgSend──┘      │  └ qg_engine_inspect()  ~O(1)       │
                                                 │  └ MsgReply(verdict)                │
                                                 │ resmgr thread (prio 8)              │
                                                 │  /dev/qguard/stats  events  control │
                                                 └─────────────────────────────────────┘
```

| # | Check | Catches | Enforcement |
|---|-------|---------|-------------|
| 1 | `unknown_ecu` | sender not in the policy | always drop |
| 2 | `identity` | kernel uid ≠ uid bound to the claimed ECU (masquerade) | always drop |
| 3 | `policy` | CAN id outside the sender group's allow-list (spoofing) | always drop |
| 4 | `malformed` | dlc > 8, id > 0x7FF | always drop |
| 5 | `rate` | ECU or group token bucket exhausted (DoS / flooding) | always drop |
| 6 | `dup_producer` | a second process producing an id another process owns | always drop |
| 7 | `timing` | an extra frame inside a periodic id's schedule slot (injection) | drop (enforce) / alert (monitor, or a group with `timing=alert`) |
| 8 | `payload` | dlc or bytes outside the learned envelope (fuzzing) | drop (enforce) / alert (monitor) |

Checks 1–6 are deterministic policy. Checks 7–8 come from a model learned in a configurable window after start-up. All eight run in bounded time over fixed tables, with no allocation on the hot path.

### The timing detector

A naive "interval too short" rule false-positives whenever a late frame is followed by an on-time one, which is normal under load. QGuard instead locks a **schedule grid** to each periodic identifier:

- **Phase.** Scheduling delay only ever makes frames late, so the earliest frames anchor the grid.
- **Period.** A least-squares fit of arrival time against slot index, with exponential forgetting.
- **Detection.** Each slot may hold one frame. An extra frame in an occupied slot is an injection, while late frames and catch-up stay within their own slots.
- **Self-healing.** If an attack nudges the grid, it re-locks automatically.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and the iterations it took to get there.

## Policy language

```
group   <name> <tag> [rate=<hz>] [timing=drop|alert]
ecu     <id> <group> <name> [uid=<uid>|uid=any] [rate=<hz>]
allow   <group> <id>[-<id>]
default deny|allow
```

- **Per-ECU budgets** (`ecu ... rate=30`) are checked before the group's. A compromised, flooding ECU exhausts its own bucket, never its group-mates' share.
- **`timing=alert`** on a group makes timing anomalies alert-only for that domain (for example, ECUs with heavy scheduling jitter). Hard checks and payload checks still drop.
- Numbers are decimal or `0x` hex. Options may come in any order, and each may appear only once.

## Hardening the gateway itself

A security gateway is itself an attack target, so QGuard defends its own surface too. Full details are in [`SECURITY.md`](SECURITY.md). The independent code and security review is in [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md): 18 findings, all fixed, mapped to CWE, CERT C and MISRA C.

| Threat to the gateway | Control |
|---|---|
| Attacker floods to push evidence out of the event log | Identical events coalesce with a repeat count. The first event of every reason is kept outside the ring. |
| Process opens hundreds of connections to lock out a restarting brake ECU | Per-uid connection quota (8), plus a quota for uids not in the policy (16) |
| Spoofer poisons the brake group's latency figures with a forged timestamp | Latency is recorded only after identity is proven, and only if plausible |
| Tampered or swapped policy file | Ownership/permission checks on the descriptor that is read. SHA-256 is shown in `stats`, can be pinned with `-H` / `sha256=`, and is audited on reload. |
| `reload /etc/shadow` style file reads | Reload is confined to the policy directory (after `realpath`) |
| Typo `uid=0100` silently binding uid 64 (octal) | Strict number grammar: decimal or `0x` only |
| Compromised ECU learns which detector fired and adapts | Telemetry is mode 0440 (root plus a telemetry group). `-Q` makes verdicts opaque. |
| Code execution inside the gateway | Abilities permanently dropped. Optional `-U` runs it unprivileged. Built with stack protector, FORTIFY, PIE and full RELRO. |

## Where QNX is used (for reviewers)

| QNX capability | Where | Why it matters here |
|---|---|---|
| Native message passing: `name_attach`, `MsgReceive`, `MsgReply`, `MsgError`, `name_open`, `MsgSend` | `qnx/qguardd.c` (`main`, `handle_frame`), `qnx/qg_client.h` (`qgc_connect`, `qgc_send`) | Every frame is a synchronous message, giving natural back-pressure and no shared bus to flood |
| Priority-ordered receive + priority inheritance | `qnx/qguardd.c` (channel from `name_attach`, base priority set via `pthread_setschedparam`) | The brake ECU's frames (prio 40) are received ahead of a prio-10 flood, and the gateway runs at prio 40 while handling them |
| Kernel-attested credentials: `ConnectClientInfo`, `struct _msg_info` | `qnx/qguardd.c` (`client_lookup`, `handle_frame`) | Identity and producer binding come from the kernel, so the payload cannot forge them |
| Disconnect pulses: `_PULSE_CODE_DISCONNECT`, `ConnectDetach` | `qnx/qguardd.c` (receive loop, `client_forget`) | A crashed or restarted ECU releases what it owned automatically |
| Resource manager: `resmgr_attach`, `iofunc_*`, `dispatch_*`, `resmgr_msgget` | `qnx/qg_resmgr.c` | Telemetry and control through plain files (`cat`, `echo`), served from a low-priority thread |
| Least privilege: `procmgr_ability` with `PROCMGR_AOP_LOCK` | `qnx/qguardd.c` (`drop_abilities`) | After start-up the gateway permanently loses spawn, fork, pathspace, setuid/gid, io, irq and physmem |
| Real-time hygiene: `mlockall`, `SCHED_FIFO`/`SCHED_RR`, `clock_nanosleep(TIMER_ABSTIME)`, `ClockCycles`, `SYSPAGE_ENTRY(qtime)` | `qnx/qguardd.c`, `qnx/ecu_sim.c` | No page faults on the hot path; drift-free periodic ECUs; nanosecond decision-cost measurement |
| Timer pulses: `timer_create` + `SIGEV_PULSE_INIT` | `qnx/qguardd.c` | Housekeeping delivered as a message, not a signal |
| Microkernel process isolation | Architecture | Gateway, each ECU and each attacker are separate address spaces |

## Repository layout

```
core/            portable C11 decision engine (no QNX headers; unit-tested on the host)
  qg_policy.[ch]   TrustSec-style policy parser, O(1) lookups, secure file loader
  qg_sha256.[ch]   SHA-256 for policy attestation and pinning
  qg_engine.[ch]   8-check pipeline, learning, schedule grid, snapshots, renderers
  qg_hist.h        constant-memory latency histogram
  qg_payload.h     ECU payload layout shared by ecu_sim and the host scenario test
include/
  qguard_proto.h   message-passing wire protocol
qnx/             QNX 8.0 programs
  qguardd.c        the gateway
  qg_resmgr.c      /dev/qguard resource manager
  ecu_sim.c        a simulated ECU process (with firmware-compromise modes)
  qg_attack.c      adversary processes: flood, spoof, inject, scan
  qg_client.h      shared client helpers
policy/          vehicle.policy, vehicle-lockdown.policy
scripts/         demo.sh (end-to-end demo), qgtop.sh (live dashboard)
tests/           test_core.c (unit), test_scenario.c (full attack replay),
                 test_fuzz.c (randomized + libFuzzer robustness harness)
.github/         CI: tests, sanitizers, fuzzing, static analysis, soak
SECURITY.md      trust boundaries, hardening, residual risks, reporting
examples/codelab tickstats.c - companion code for docs/CODELAB.md
docs/            ARCHITECTURE.md, CODELAB.md, DEVPOST_SUBMISSION.md, VIDEO_SCRIPT.md,
                 SUBMISSION_CHECKLIST.md
```

## Build and run

**Tested configuration:** QNX SDP 8.0 (free non-commercial licence via [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)), Ubuntu 22.04/24.04 host, QEMU x86_64 target created by `mkqnximage`, toolchain `qcc -Vgcc_ntox86_64`.

### 1. Host tests (no QNX needed)

```sh
make host-test     # 3,861 unit checks + full attack scenario replay
make soak          # the scenario under 300 random jitter seeds
make check         # host-test + ASan/UBSan on every test + 200k-case fuzz run
make analyze       # gcc -fanalyzer + cppcheck
```

The same checks run in CI on every push (`.github/workflows/ci.yml`, gcc and clang), plus a coverage-guided libFuzzer run.

### 2. Build for QNX

```sh
source ~/qnx800/qnxsdp-env.sh
make                      # x86_64  -> build/x86_64/{qguardd,ecu_sim,qg_attack}
make ARCH=aarch64le       # Raspberry Pi 4 and other aarch64 boards
```

In VS Code with the [QNX Toolkit](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html), the same targets are available as tasks (`.vscode/tasks.json`).

### 3. Start a QEMU target

```sh
mkdir -p ~/qnx-vm && cd ~/qnx-vm
mkqnximage --type=qemu --arch=x86_64 --build
mkqnximage --run          # the console prints the target's IP address
```

### 4. Deploy and run the demo

```sh
make deploy TARGET=<target-ip>          # copies to /tmp/qguard on the target
ssh root@<target-ip>
cd /tmp/qguard && sh demo.sh            # ~90 s, fully scripted
```

In a second ssh session, `sh /tmp/qguard/qgtop.sh` shows a live dashboard.

### 5. Run the parts by hand

```sh
./qguardd -p vehicle.policy -l 12 -m enforce &
./ecu_sim -n brake_ecu -e 2 -i 0x0A0 -t 5 -p 40 -u 2002 &
./qg_attack -m spoof -s 5
cat /dev/qguard/stats
cat /dev/qguard/events
cat /dev/qguard/events.json              # same events as JSON Lines, for a SOC
echo "mode monitor"                      > /dev/qguard/control
echo "reload vehicle-lockdown.policy"    > /dev/qguard/control   # same directory only
cat /dev/qguard/control                  # result of the last command
```

Production-style start (see [`SECURITY.md`](SECURITY.md)):

```sh
sha256sum vehicle.policy                 # on the build host
# -H: refuse any other policy   -U: run unprivileged after start-up
# -g: telemetry group           -Q: opaque verdicts (don't tell senders why)
./qguardd -p /etc/qguard/vehicle.policy -H <sha256> -U 900:900 -g 950 -Q &
echo "reload vehicle-lockdown.policy sha256=<hex>" > /dev/qguard/control
```

## Demo walkthrough (`scripts/demo.sh`)

| Step | What happens | What QGuard should show |
|---|---|---|
| Learn | 4 ECUs at 5/10/100/50 ms, priorities 40/30/15/12 | `PROTECTING (4 ids profiled, 4 periodic)` |
| Flood | Head unit floods at max rate, prio 10 | `rate` drops; brake p99 latency unchanged |
| Spoof | Head unit sends the brake id, then claims to *be* the brake ECU | `policy` + `identity` drops |
| Inject | Second process with the brake ECU's uid sends brake frames | `dup_producer` drops |
| Scan | Head unit sweeps all 2,048 identifiers | `policy` + `rate` drops |
| Fuzz | Door ECU firmware "compromised" (SIGUSR1): random payloads | `payload` drops |
| Burst | Engine ECU firmware injects 3 extra frames per period | `timing` drops |
| Lockdown | Policy swapped at runtime via `/dev/qguard/control` | `ok: policy reloaded`, no restart |

## Verified results (host)

Measured in this repository's test suite (`make host-test`, `make soak`):

- **Unit tests:** 3,861 checks, 0 failures, with gcc 14 and clang. Also clean under AddressSanitizer and UBSan.
- **Fuzzing:** 200,000 randomized policy/frame cases per run, with invariants checked after every frame: hard checks are never bypassed, counters stay consistent, renderers stay in bounds. A libFuzzer run of 340,000+ coverage-guided executions found nothing. The harness found one real bug (a failed parse could leave a partial rule set), now fixed and covered by a regression test.
- **Static analysis:** `gcc -fanalyzer` and cppcheck (exhaustive) report nothing.
- **Attack scenario:** the full demo replayed through the engine using the real `vehicle.policy` and the exact payload generator `ecu_sim` uses. The jitter is deliberately harsh: every frame is up to 30% of its period late, and 5% of frames are up to 80% late.
  - Normal phase: **0 false positives** across 22,437 legitimate frames.
  - Flood: 9,698 frames rate-limited. Spoof: 400 policy + 400 identity drops. Inject: 2,000/2,000 `dup_producer` drops. Burst: 1,199–1,200 of 1,200 injected frames dropped. Fuzz: 40/40 dropped.
- **Soak:** 300 randomized jitter seeds, about 10 million legitimate frames, **1 false positive** (a frame more than ~85% of a period late, which no slot-based detector can tell from an injection).
- **Decision cost:** about 16 ns per frame on a 2.3 GHz Xeon host. On the target, `cat /dev/qguard/stats` reports the measured QNX figure (`decide p50/p99/max`), timed with `ClockCycles()`.

## Results on QNX 8.0 (QEMU x86_64)

> Fill in from your own run of `sh demo.sh`; the gateway measures all of these itself.

| Metric | Value |
|---|---|
| brake_ecu RTT p50 / p99 / max, normal | _from final `brake_ecu` line_ |
| brake_ecu RTT p99 during flood | _from `stats` after step 4_ |
| brake_ecu deadline misses (5 ms) | _`miss=`_ |
| decision cost p50 / p99 | _`decide` line in `stats`_ |
| frames blocked per attack class | _`BLOCKED BY` section_ |

## Limitations (stated plainly)

- **The bus is simulated over message passing.** On QEMU there is no CAN controller, so ECUs talk to the gateway as processes, which is the software-defined-vehicle case. Bridging to physical CAN through a QNX CAN driver is the next step (see roadmap).
- **11-bit standard identifiers only.** No 29-bit extended IDs or CAN FD yet.
- **Learning must be clean** and should cover at least ~100 periods of the slowest periodic ECU (12 s in the demo for a 100 ms ECU). IDs with too few samples still get policy, identity, rate and payload protection, but not timing.
- **A compromised ECU injecting from its own process, timed to land exactly where its next real frame belongs, is ambiguous** to any timing detector. QGuard alerts on it, and separate processes are always caught by `dup_producer`. After a compromise ends, the schedule grid re-locks within a few periods (at most one dropped frame in testing).
- **ECU processes must start as root** to drop to their own uid. That is the demo's stand-in for a production launcher.

## Roadmap

1. Physical CAN bridge: forward `FWD` verdicts to a QNX CAN driver on a Raspberry Pi 4 with a CAN HAT.
2. QNX security policies (secpol) to label ECU process types, so identity rests on type labels as well as uids.
3. Signed policy files, plus an audit log on a separate resource manager.
4. CAN FD and 29-bit identifiers; SOME/IP service-level policy for Ethernet backbones.
5. ~~Export of security events to a vehicle SOC~~: done. `/dev/qguard/events.json` serves JSON Lines records (schema `qguard.event.v1`); next is a forwarder to an off-board SOC.

## Development history

QGuard was created from scratch for the QNX Global Hackathon, between November 2 and December 15, 2026.
