# Devpost submission — copy-paste kit

## Form fields

| Field | Value |
|---|---|
| Project name | **QGuard** |
| Tagline (≤ 200 chars) | A zero-trust in-vehicle network gateway for QNX 8.0: every ECU is a process, every CAN frame is a message, and identity comes from the microkernel, not the packet. |
| Category | **Automotive & Mobility** |
| Repository | `https://github.com/natrajexplore/qguard` |
| Demo video | `https://youtu.be/<id>` *(public, under 3 minutes)* |
| Built with | `qnx` `qnx-sdp-8.0` `qnx-everywhere` `c` `qemu` `posix` `message-passing` `resource-manager` `automotive` `cybersecurity` |
| Bonus prizes | Best Use of QNX-specific Technologies (automatic). Optional: Best Codelab/Tutorial, by publishing `docs/CODELAB.md` and pasting its URL |

---

## Text description

### Inspiration

I spend my working days building zero-trust networks: Cisco ISE, TrustSec security groups, and segmentation matrices where every endpoint proves who it is before it can talk. Then I looked at the network inside a car. CAN has no sender authentication at all. Any node can transmit any identifier, and the brake ECU believes it. Since July 2024, UN R155 has required a certified cybersecurity management system for every new vehicle in UNECE markets, so OEMs now have to answer the question CAN never could: *who sent this frame, and was it theirs to send?*

Software-defined vehicles change the picture. When ECUs become processes on shared QNX compute, the microkernel already knows every sender's pid and uid. QGuard turns that into a security boundary.

### What it does

QGuard is a gateway process. Every ECU process sends each CAN frame to it as a synchronous QNX message, and each frame passes eight checks in bounded time:

1. **Unknown ECU.** Not in the policy.
2. **Identity.** The kernel-reported uid of the sender must match the uid bound to the ECU it claims to be.
3. **Malformed.** Bad dlc or identifier.
4. **Policy.** The CAN id must be in the sender's security-group allow-list (default deny, TrustSec style).
5. **Rate.** Per-ECU and per-group token buckets stop DoS floods. A compromised ECU spends only its own budget.
6. **Duplicate producer.** A second process cannot produce an id another process owns, identified by kernel pid.
7. **Timing.** A learned schedule grid catches frames injected between real ones without false-positiving on jitter.
8. **Payload.** A learned per-byte envelope catches fuzzing.

Operators observe and control it through plain files: `cat /dev/qguard/stats` for live counters, per-group latency percentiles and the measured cost of each decision; `cat /dev/qguard/events` for flood-proof security events; and `echo "reload lockdown.policy" > /dev/qguard/control` for an atomic policy swap with no restart.

The demo runs four ECUs at realistic periods and priorities, then attacks them: flood, spoof, masquerade, rogue-process injection, scan, and compromised-firmware fuzzing and injection. Each attack class is caught by the check designed for it, while the brake ECU's latency and deadline record are tracked throughout. (During the flood and scan, a few frames pass because they are valid head-unit ids within its rate budget. That is by design.)

### Results on QNX 8.0 (QEMU x86_64, software emulation)

From the logged run in `docs/demo-qnx800-qemu.log`:

| Measurement | Result |
|---|---|
| Head-unit flood | 83,165 of 83,296 frames dropped |
| Spoofed and masqueraded brake frames | 1,000 of 1,000 dropped |
| Rogue process using the brake ECU's uid | 2,500 of 2,500 dropped |
| Identifier scan | 5,984 of 6,000 dropped |
| Brake ECU | 9,057 of 9,057 frames forwarded, 0 missed deadlines, p99 round trip 255 µs against a 5 ms deadline |
| Cost of one decision | p50 1.7 µs, p99 9.2 µs |

These are emulated-CPU numbers and vary between runs. In one later run the timing check wrongly dropped 2 of 9,051 genuine brake frames, still with 0 missed deadlines. I have not yet found the cause.

### How I built it

- **Portable C11 core** (`core/`): policy parser, the 8-check engine, learning, and the schedule-grid detector. It has no QNX dependencies, so it is unit-tested on the host: 3,863 checks, a full attack-scenario replay, ASan/UBSan, fuzzing and static analysis in CI.
- **Hardened like the security product it is**: flood-proof event log, connection quotas, SHA-256 policy attestation and pinning, confined and audited reloads, strict input grammar, optional unprivileged run-as and opaque verdicts. See `SECURITY.md`.
- **QNX layer** (`qnx/`): the gateway (`name_attach`, `MsgReceive`, `ConnectClientInfo`, disconnect pulses, timer pulses, `mlockall`, `procmgr_ability`), a resource manager for `/dev/qguard`, an ECU simulator with drift-free `clock_nanosleep(TIMER_ABSTIME)` scheduling, and an attack tool.
- **Built and run** with QNX SDP 8.0 from QNX Everywhere, `qcc` (x86_64 and aarch64le), and a `mkqnximage` x86_64 target running under QEMU. The unedited demo output is in `docs/demo-qnx800-qemu.log`.

### How it uses QNX (where to look)

| QNX capability | File / function |
|---|---|
| Message passing (`name_attach`, `MsgReceive`, `MsgReply`, `name_open`, `MsgSend`) | `qnx/qguardd.c` `main`, `handle_frame`; `qnx/qg_client.h` |
| Priority-ordered receive and priority inheritance | `qnx/qguardd.c` (channel from `name_attach`, base priority 10) |
| Kernel-attested identity (`ConnectClientInfo`, `_msg_info`) | `qnx/qguardd.c` `client_lookup` |
| Disconnect pulses → ownership release | `qnx/qguardd.c` receive loop, `client_forget` |
| Resource manager (`resmgr_attach`, `iofunc_*`, `resmgr_msgget`) | `qnx/qg_resmgr.c` |
| Permanent privilege drop (`procmgr_ability` + `PROCMGR_AOP_LOCK`) | `qnx/qguardd.c` `drop_abilities` |
| `ClockCycles` + `SYSPAGE_ENTRY(qtime)` decision timing | `qnx/qguardd.c` `handle_frame` |

### Why QNX is the right foundation

A security layer in the safety path must never cost a safety ECU its deadline. QNX gives that guarantee structurally. Receive is ordered by priority, so the brake ECU's frame is handled before a queued flood. Priority inheritance means the gateway runs at the brake ECU's priority while judging its frame. Microkernel isolation means a hostile process can't corrupt the gateway, and when an ECU dies the kernel tells the gateway. Most importantly, the kernel provides the sender identity that CAN lacks. On Linux sockets or a raw CAN bus you would have to bolt all of this on; on QNX it is the architecture.

### Challenges

The timing detector. My first rule, "flag an interval shorter than half the period", produced hundreds of false positives under the harsh jitter of my scenario test: a run of late frames followed by catch-up *looks* like an injection. It took six test-driven iterations to get right, plus fixing a bug in the test's own jitter model along the way. The result is a per-id schedule grid with a least-squares period fit, phase anchored to the earliest arrivals (delay only ever adds lateness), and self-healing re-lock. The final version runs 300 randomized jitter seeds, about 10 million legitimate frames, with one false positive, while still dropping 1,199–1,200 of 1,200 injected frames.

### Accomplishments

- Identity and producer binding that cannot be spoofed from the payload, which a physical CAN bus cannot offer at all.
- Measured, not claimed: the gateway times every decision with `ClockCycles()` and every ECU tracks its own round-trip percentiles and deadline misses.
- An operator interface that is just files, so it works from `cat`, a shell script or any language.

### What I learned

- How QNX's synchronous message passing turns priority into an end-to-end property, not a per-thread one.
- How to write a resource manager, and why rendering outside the lock matters.
- That anomaly detection lives or dies on its false-positive rate, and that a simulation which is harsher than reality is the fastest way to find out.

### What's next

A physical CAN bridge on a Raspberry Pi 4 with a CAN HAT; QNX security policies (secpol) to label ECU process types; signed policies with an audit log; CAN FD and 29-bit ids; and export of events as R155-style incident records to a vehicle SOC.

### New project statement

QGuard was created from scratch during the submission period (November 2 – December 15, 2026). The repository history starts within that period.

---

## YouTube upload

**Title:** QGuard: Zero-Trust In-Vehicle CAN Gateway on QNX 8.0 | QNX Global Hackathon

**Visibility:** Public. **Audience:** Not made for kids. **Category:** Science & Technology.

**Description:**

> CAN bus has no sender authentication: any ECU can send a brake message. QGuard is a zero-trust gateway for QNX 8.0 where every ECU is a process, every CAN frame is a message, and the sender's identity comes from the microkernel instead of the packet.
>
> This demo runs on QNX 8.0 under QEMU. It attacks the gateway with a flood, spoofing, a rogue process, an ID scan, payload fuzzing and frame injection, then swaps the security policy at runtime.
>
> Code, build steps and the full demo log: https://github.com/natrajexplore/Qguard
>
> Built with QNX SDP 8.0 for the QNX Global Hackathon, Automotive & Mobility category.

**Tags:** QNX, QNX 8.0, CAN bus security, automotive cybersecurity, zero trust, embedded systems, RTOS, software-defined vehicle

---

## Before you press Submit

- [ ] Final video is under 3:00 and shows QNX 8.0 running
- [ ] YouTube link opens in a private browser window (it is Public, not Private)
- [ ] Demo video field has the real link in place of `<id>`
- [ ] Category is Automotive & Mobility
- [ ] The project shows as **Submitted**, not Draft
