<div align="center">

# QGuard

### A zero-trust in-vehicle network gateway for QNX 8.0

[![ci](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![QNX 8.0](https://img.shields.io/badge/QNX-8.0-red)
![C11](https://img.shields.io/badge/language-C11-informational)
![targets](https://img.shields.io/badge/targets-x86__64%20%7C%20aarch64le-lightgrey)
![security review](https://img.shields.io/badge/security%20review-18%2F18%20fixed-brightgreen)

**Every ECU is a QNX process. Every CAN frame is a message to the gateway.<br>Identity comes from the microkernel, never from the packet.**

[Why](#why-this-problem) ·
[How it works](#how-it-works) ·
[Quick start](#quick-start) ·
[Policy](#policy-language) ·
[Operations](#operating-the-gateway) ·
[SOC export](#soc-forwarder-toolsqg_soc_forwardpy) ·
[Security](#hardening-the-gateway-itself) ·
[Results](#verified-results) ·
[Roadmap](#roadmap)

</div>

---

QGuard is a real-time security gateway for software-defined vehicles. Each frame passes through **eight checks in a constant-time pipeline** before it reaches the rest of the car. Two of them are possible only because the gateway runs on QNX:

1. **Kernel-attested identity.** An infotainment process cannot claim to be the brake ECU, because the gateway reads the sender's uid from the kernel (`ConnectClientInfo`), not from the frame.
2. **Producer binding.** A second process cannot quietly start producing an identifier that another process owns, because every message arrives with the kernel-reported pid of its sender.

On a real CAN bus neither is possible: any node can transmit any identifier, and nobody can tell who sent it.

<table>
<tr>
<td align="center"><b>8</b><br>checks per frame</td>
<td align="center"><b>0</b><br>false positives in 22,437 normal frames</td>
<td align="center"><b>7 / 7</b><br>attack classes detected</td>
<td align="center"><b>3,861</b><br>unit checks</td>
<td align="center"><b>~10 ns</b><br>decision cost per frame (host)</td>
</tr>
</table>

| | |
|---|---|
| **Category** | Automotive & Mobility · also entering *Best Use of QNX-specific Technologies* |
| **Runs on** | QNX 8.0 (QNX Everywhere) on QEMU x86_64; builds for aarch64le (Raspberry Pi 4) |
| **Language** | C11, no dynamic allocation on the hot path |
| **License** | [MIT](LICENSE) |

### For jury members: a 5-minute review path

1. **See it pass.** The [CI badge](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml) at the top runs every test, sanitizer, fuzzer and analyzer on each push.
2. **Read the core idea in code.** [`qnx/qguardd.c`](qnx/qguardd.c) `handle_frame()`: the kernel's `ConnectClientInfo` answer, not the frame, decides who the sender is.
3. **Read the decision.** [`core/qg_engine.c`](core/qg_engine.c) `qg_engine_inspect()`: the eight checks, in order, in under 100 lines.
4. **Check the evidence.** [Verified results](#verified-results) below, reproducible with `make host-test` on any Linux machine.
5. **Check how it defends itself.** [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md): 18 findings, each with a CWE, a fix and a regression test.

---

## Contents

- [For jury members: a 5-minute review path](#for-jury-members-a-5-minute-review-path)
- [Why this problem](#why-this-problem) · [How QGuard compares](#how-qguard-compares)
- [How it works](#how-it-works) · [Data flow](#end-to-end-data-flow) · [Design decisions](#design-decisions)
- [Quick start](#quick-start)
- [Policy language](#policy-language)
- [Operating the gateway](#operating-the-gateway) · [SOC forwarder](#soc-forwarder-toolsqg_soc_forwardpy)
- [Threat model (STRIDE)](#threat-model-stride)
- [Hardening the gateway itself](#hardening-the-gateway-itself)
- [Where QNX is used](#where-qnx-is-used-for-reviewers)
- [Demo walkthrough](#demo-walkthrough-scriptsdemosh)
- [Verified results](#verified-results)
- [Quality and assurance](#quality-and-assurance)
- [Standards alignment](#standards-alignment)
- [Repository layout](#repository-layout)
- [Limitations](#limitations-stated-plainly)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [Glossary](#glossary)
- [Contributing and security](#contributing-and-security)

---

## Why this problem

- **CAN has no sender authentication.** The bus that still carries brake, steering and powertrain traffic trusts every node. Compromise one connected ECU (often the head unit) and you can inject frames that safety ECUs will obey. This class of attack has been shown on production vehicles.
- **Regulation now requires a response.** Since **July 2024, UN R155 has required a certified cybersecurity management system for every new vehicle sold in the EU** and other UNECE markets. OEMs need ways to detect and respond to in-vehicle attacks, and to keep evidence of them.
- **The architecture has changed.** Software-defined vehicles consolidate ECUs as processes on shared compute, and QNX runs that compute in many cars. Once two "ECUs" are two processes, the microkernel can answer the questions the bus never could: *who sent this, and is it theirs to send?*

QGuard applies the zero-trust segmentation model from enterprise networks (security groups, an explicit allow-list matrix, identity bound to the endpoint) inside the vehicle. It does so on a real-time foundation, so the security layer never costs the brake ECU its deadline.

### How QGuard compares

| Approach | Where it acts | Tells senders apart? | Blocks inline? | Needs keys? |
|---|---|---|---|---|
| CAN intrusion detection (IDS) | listens on the bus | no: any node can send any id | usually alert-only | no |
| ID-filtering gateway ECU | between bus segments | per segment, not per node | yes | no |
| AUTOSAR SecOC (frame MACs) | in every ECU | by key: a node without the key cannot forge; a compromised ECU can send whatever its keys cover | receiver rejects | yes, provisioned per ECU |
| **QGuard** | between ECU processes on shared compute | **yes: per process, attested by the kernel** | **yes, in bounded time** | **no** |

These approaches complement each other. QGuard's precondition is that ECU functions run as processes on QNX, which is where software-defined vehicles are heading. Legacy ECUs on a physical bus are reached through a bridge (see [Roadmap](#roadmap)).

## How it works

### Architecture

```
 brake_ecu (prio 40, uid 2002) ──MsgSend──┐
 engine_ecu (prio 30, uid 1001) ─MsgSend──┤      ┌───────────── qguardd ──────────────┐
 door_ecu  (prio 15, uid 3003) ──MsgSend──┼────▶ │ MsgReceive (priority-ordered)       │
 head_unit (prio 12, uid 4004) ──MsgSend──┤      │  └ ConnectClientInfo → uid, pid     │
 attacker  (prio 10, uid 4004) ──MsgSend──┘      │  └ qg_engine_inspect()  ~O(1)       │
                                                 │  └ MsgReply(verdict)                │
                                                 │ resmgr thread (prio 8)              │
                                                 │  /dev/qguard/stats                  │
                                                 │  /dev/qguard/events  (+ .json)      │
                                                 │  /dev/qguard/control                │
                                                 └─────────────────────────────────────┘
```

- **Synchronous message passing** replaces the shared bus. A sender blocks until the gateway replies, so back-pressure is natural and there is no medium to flood.
- **Priority-ordered receive with priority inheritance.** The brake ECU's frames (prio 40) are served ahead of a prio-10 flood, and the gateway runs at the sender's priority while it handles them.
- **Telemetry and control are plain files**, served by a low-priority resource-manager thread that can never delay the decision path.

### End-to-end data flow

```mermaid
sequenceDiagram
    autonumber
    participant ECU as ECU process (e.g. brake_ecu)
    participant K as QNX microkernel
    participant G as qguardd (decision thread)
    participant R as resmgr thread (/dev/qguard)
    participant F as qg_soc_forward.py
    participant S as Vehicle SOC
    ECU->>K: MsgSend(frame)
    K->>G: MsgReceive (highest priority first)
    G->>K: ConnectClientInfo()
    K-->>G: uid, pid (cannot be forged by the sender)
    G->>G: qg_engine_inspect(): 8 checks, fixed tables
    G-->>ECU: MsgReply(FWD / ALERT / DROP)
    Note over G,R: events and counters kept in fixed-size memory
    F->>R: read events.json (every 2 s)
    R-->>F: JSON Lines snapshot
    F->>S: HTTPS batch / syslog (signed, deduplicated)
```

The decision path (steps 1 to 6) never waits on telemetry or the network: the resource manager runs at a lower priority, and the forwarder is a separate process that only reads a file.

### The decision pipeline

```mermaid
flowchart LR
    F([frame + kernel uid/pid]) --> C1{unknown_ecu}
    C1 -->|ok| C2{identity}
    C2 -->|ok| C3{policy}
    C3 -->|ok| C4{malformed}
    C4 -->|ok| C5{rate}
    C5 -->|ok| C6{dup_producer}
    C6 -->|ok| C7{timing}
    C7 -->|ok| C8{payload}
    C8 -->|ok| FWD([FORWARD])
    C1 & C2 & C3 & C4 & C5 & C6 -->|fail| DROP([DROP])
    C7 & C8 -->|fail| AD([DROP in enforce<br/>ALERT in monitor])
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

Checks 1–6 are deterministic policy. Checks 7–8 come from a model learned in a configurable window after start-up. All eight run in bounded time over fixed tables, with no allocation on the hot path. The order matters: `rate` runs before `dup_producer`, so a flood can never take ownership of an identifier.

### The timing detector

A naive "interval too short" rule false-positives whenever a late frame is followed by an on-time one, which is normal under load. QGuard instead locks a **schedule grid** to each periodic identifier:

- **Phase.** Scheduling delay only ever makes frames late, so the earliest frames anchor the grid.
- **Period.** A least-squares fit of arrival time against slot index, with exponential forgetting.
- **Detection.** Each slot may hold one frame. An extra frame in an occupied slot is an injection, while late frames and catch-up stay within their own slots.
- **Self-healing.** If an attack nudges the grid, it re-locks automatically.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and the iterations it took to get there.

### Design decisions

| Decision | Why |
|---|---|
| Message passing instead of a shared bus | The kernel attaches the sender's identity to every message, and a synchronous send gives back-pressure for free. |
| Deterministic checks before statistical ones | Identity, policy and producer violations are certain, so they always drop. Only learned checks can be set to alert. |
| Fixed tables, no allocation on the hot path | Every frame costs the same bounded time, so the gateway cannot be slowed by crafted input. |
| Rate limiting before producer binding | A flood can never take ownership of an identifier. |
| Per-ECU budget before the group budget | A compromised ECU spends its own budget, never its neighbours'. |
| Schedule grid instead of an interval rule | Late-then-on-time frames are normal under load; only an extra frame in an occupied slot is an injection. |
| Fail closed | A policy with any error is rejected whole, and the default is deny. |
| Telemetry through a low-priority resource manager | Operators use `cat` and `echo`, and reading stats can never delay a brake frame. |
| Portable C11 core, thin QNX layer | The decision logic is tested on any host, under sanitizers and fuzzers, in CI. |

## Quick start

**No QNX needed:** the decision engine is portable C11, so you can run the full test suite and attack replay on any Linux or macOS machine with gcc or clang.

```sh
git clone https://github.com/natrajexplore/Qguard.git && cd Qguard
make host-test     # 3,861 unit checks + full attack scenario replay
```

**On QNX 8.0** (free non-commercial licence via [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)):

```sh
source ~/qnx800/qnxsdp-env.sh
make                                    # build/x86_64/{qguardd,ecu_sim,qg_attack}
make deploy TARGET=<target-ip>          # copies binaries, policies and scripts to /tmp/qguard
ssh root@<target-ip> 'cd /tmp/qguard && sh demo.sh'
```

<details>
<summary><b>Full build and run guide</b></summary>

**Tested configuration:** QNX SDP 8.0, Ubuntu 22.04/24.04 host, QEMU x86_64 target created by `mkqnximage`, toolchain `qcc -Vgcc_ntox86_64`.

#### 1. Host tests

```sh
make host-test     # 3,861 unit checks + full attack scenario replay
make soak          # the scenario under 300 random jitter seeds
make check         # host-test + ASan/UBSan on every test + 200k-case fuzz run
make analyze       # gcc -fanalyzer + cppcheck
make fuzz-libfuzzer && ./build/fuzz/qg_fuzz -max_total_time=60   # needs clang
```

#### 2. Build for QNX

```sh
source ~/qnx800/qnxsdp-env.sh
make                      # x86_64  -> build/x86_64/{qguardd,ecu_sim,qg_attack}
make ARCH=aarch64le       # Raspberry Pi 4 and other aarch64 boards
make HARDEN= HARDEN_LD=   # only if your toolchain rejects the hardening flags
```

In VS Code with the [QNX Toolkit](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html), the same targets are available as tasks (`.vscode/tasks.json`).

#### 3. Start a QEMU target

```sh
mkdir -p ~/qnx-vm && cd ~/qnx-vm
mkqnximage --type=qemu --arch=x86_64 --build
mkqnximage --run          # the console prints the target's IP address
```

#### 4. Deploy and run the demo

```sh
make deploy TARGET=<target-ip>
ssh root@<target-ip>
cd /tmp/qguard && sh demo.sh            # ~90 s, fully scripted
```

In a second ssh session, `sh /tmp/qguard/qgtop.sh` shows a live dashboard.

</details>

## Policy language

A policy reads like a TrustSec matrix: ECUs are placed in security groups, each group may only originate the identifiers listed for it, and everything else is denied.

```
group   <name> <tag> [rate=<hz>] [timing=drop|alert]
ecu     <id> <group> <name> [uid=<uid>|uid=any] [rate=<hz>]
allow   <group> <id>[-<id>]
default deny|allow
```

An excerpt from the reference policy, [`policy/vehicle.policy`](policy/vehicle.policy):

```
group     chassis       20
group     infotainment  40     rate=60

ecu    2     chassis        brake_ecu    uid=2002
ecu    4     infotainment   head_unit    uid=4004   rate=30

allow   chassis       0x080-0x0FF     # brake pressure, wheel speed, ESC
allow   infotainment  0x500-0x5FF     # media, navigation, HMI

default deny
```

- **Identity binding.** `uid=` ties an ECU to the uid its QNX process runs as. The gateway checks it against the kernel's answer, never the frame.
- **Per-ECU budgets** (`rate=` on an `ecu`) are checked before the group's. A compromised, flooding ECU exhausts its own bucket, never its group-mates' share.
- **`timing=alert`** on a group makes timing anomalies alert-only for that domain (for example, ECUs with heavy scheduling jitter). Hard checks and payload checks still drop.
- **Strict grammar.** Numbers are decimal or `0x` hex (no ambiguous octal). Options may come in any order, and each may appear only once. A file with any error is rejected as a whole and nothing from it is enforced.
- **Two policies ship:** `vehicle.policy` for normal driving and `vehicle-lockdown.policy` for a hot-swap during an incident.

## Operating the gateway

### `qguardd` options

| Option | Meaning | Default |
|---|---|---|
| `-p <file>` | policy file (required; must not be writable by non-root users) | — |
| `-l <s>` | learning window in seconds, 0..3600 (0 = no learning) | 10 |
| `-m enforce\|monitor` | whether statistical anomalies drop or only alert | enforce |
| `-P <prio>` | gateway thread base priority (inherits sender priority) | 10 |
| `-R <prio>` | resource manager thread priority | 8 |
| `-H <sha256>` | refuse to start unless the policy file has this SHA-256 | off |
| `-U <uid>[:<gid>]` | after attaching names, run as this unprivileged user | off |
| `-g <gid>` | group allowed to read stats and events | 0 |
| `-Q` | opaque verdicts: do not tell senders why a frame was dropped | off |
| `-v` | log every non-OK verdict to stderr | off |

### Files under `/dev/qguard`

| File | Mode | Contents |
|---|---|---|
| `stats` | 0440 | mode, policy SHA-256, per-reason counters, per-group latency histograms, decision cost |
| `events` | 0440 | recent security events (identical repeats coalesced) plus the first event of every reason |
| `events.json` | 0440 | the same events as JSON Lines (schema `qguard.event.v1`) for a vehicle SOC |
| `control` | 0600 | write a command; read it back for the result |

### What `stats` looks like

Genuine output of the engine's renderer after a short replay (normal traffic, then a flood, a spoof and an injection):

```
QGuard zero-trust CAN gateway   uptime 20.0s   mode ENFORCE
phase   PROTECTING (4 ids profiled, 4 periodic)
policy  vehicle.policy  (5 groups, 5 ecus, default deny)
sha256  94455f68ae5882d8aea193dfde182f44555778b61635e89965bd23bc1664066f
frames  7725   forwarded 6607   alerted 0   dropped 1118

BLOCKED BY
  unknown_ecu            0
  identity              40
  policy                40
  malformed              0
  rate                 988
  dup_producer          50
  timing                 0
  payload                0
```

On the target, `stats` also shows the decision cost (`decide p50/p99/max`, timed with `ClockCycles()`) and per-group latency histograms. Those are measured only by the QNX build, so they are left out of this host sample.

### Control commands

```sh
echo "mode monitor"                                > /dev/qguard/control
echo "mode enforce"                                > /dev/qguard/control
echo "learn 15"                                    > /dev/qguard/control   # re-learn for 15 s
echo "reload vehicle-lockdown.policy"              > /dev/qguard/control   # same directory only
echo "reload vehicle-lockdown.policy sha256=<hex>" > /dev/qguard/control   # pinned reload
echo "reset"                                       > /dev/qguard/control   # clear counters
cat /dev/qguard/control                            # result of the last command
```

Every command is audited with the kernel-attested pid and uid of whoever issued it.

### SOC export

Each line of `/dev/qguard/events.json` is one self-contained record:

```json
{"schema":"qguard.event.v1","kind":"recent","ts_s":0.500000,"last_s":0.500000,"repeat":1,"action":"DROP","reason":"identity","severity":"high","ecu":2,"can_id":160,"pid":900,"uid":4004,"policy_sha256":"94455f68…"}
```

Every string value is a fixed token, so the output cannot be injected into, and a record is never emitted truncated. `severity` is `high` for identity, policy and producer violations, `medium` for rate, timing and payload, and `low` otherwise.


### SOC forwarder (`tools/qg_soc_forward.py`)

A Python companion (standard library only, Python 3.8+) that ships these records off the vehicle. It only reads the telemetry file and never sits in the frame path, so a slow or unreachable SOC cannot delay a single CAN frame.

```sh
export QG_SOC_TOKEN=...        # secrets come from the environment, never the command line
export QG_SOC_HMAC_KEY=...     # optional: HMAC-SHA256 signature on every batch
python3 qg_soc_forward.py --vehicle-id VIN-DEMO-001 --state /var/qguard/soc.state \
    --sink https://soc.example.com/ingest \
    --sink syslog+tcp://siem.example.com:6514 \
    --sink file:/var/log/qguard-soc.jsonl
```

| Feature | Detail |
|---|---|
| Sinks | `stdout`, `file:` (mode 0600, size rotation), `https://` (NDJSON batches), `syslog+udp://` / `syslog+tcp://` (RFC 5424, RFC 6587 framing) |
| No duplicates | Events are deduplicated across polls and restarts (`--state`); growth of a coalesced event is sent as an `update` with `repeat_delta` |
| Envelope | schema `qguard.soc.v1`: sequence number, vehicle id, forwarder host, UTC receive time, severity, original event |
| Resilience | Per-sink bounded queues, exponential backoff with jitter, overflow counted, final flush on SIGTERM |
| Input safety | Every record validated against the exact schema (key set, types, ranges, fixed tokens); anything else is counted and dropped |
| Transport safety | HTTPS with certificate verification (TLS 1.2+, optional `--ca-file`); plain http refused unless `--allow-insecure-http`; redirects never followed, so the token cannot leak |

`python3 qg_soc_forward.py --source events.json --once` processes a single snapshot, which is handy for testing on the host. `make py-test` runs its 29 unit tests, including real HTTP, syslog and file round trips.

### Running the parts by hand

```sh
./qguardd -p vehicle.policy -l 12 -m enforce &
./ecu_sim -n brake_ecu -e 2 -i 0x0A0 -t 5 -p 40 -u 2002 &
./qg_attack -m spoof -s 5                # modes: flood, spoof, inject, scan
cat /dev/qguard/stats
```

### Production-style start

See [`SECURITY.md`](SECURITY.md) for the reasoning behind each flag.

```sh
sha256sum vehicle.policy                 # on the build host
./qguardd -p /etc/qguard/vehicle.policy -H <sha256> -U 900:900 -g 950 -Q &
```

## Threat model (STRIDE)

| STRIDE | Threat in the vehicle | QGuard defence | Evidence |
|---|---|---|---|
| **S**poofing | Head unit claims to be the brake ECU | `identity`: kernel uid must match the ECU's bound uid | scenario: 400 / 400 identity drops |
| **S**poofing | ECU sends an identifier outside its role | `policy`: group allow-list, default deny | scenario: 400 / 400 policy drops |
| **T**ampering | Extra frames injected into a periodic stream | `timing` (schedule grid), `dup_producer` | scenario: 1,199 / 1,200 and 2,000 / 2,000 drops |
| **T**ampering | Fuzzed or out-of-range payloads | `payload` (learned envelope), `malformed` | scenario: 40 / 40 drops |
| **T**ampering | Swapped or edited policy file | ownership checks, SHA-256 pin (`-H`, `sha256=`), fail-closed parse | `test_secure_load`, `test_strict_numbers` |
| **R**epudiation | Attacker denies sending, or erases the trail | events carry kernel pid/uid; first occurrence kept; control commands audited; SOC envelopes sequenced and HMAC-signed | `test_event_integrity`, `test_soc_forward.py` |
| **I**nformation disclosure | Attacker learns which detector fired and adapts | telemetry mode 0440, opaque verdicts (`-Q`) | [`SECURITY.md`](SECURITY.md) |
| **I**nformation disclosure | `reload /etc/shadow` style file reads | reload confined to the policy directory | demo step: refused reload |
| **D**enial of service | Flooding the gateway | per-ECU then per-group token buckets; priority-ordered receive | scenario: 9,851 frames rate-limited, `test_per_ecu_rate` |
| **D**enial of service | Exhausting connections to lock out a restarting ECU | per-uid connection quotas | [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md) F-02 |
| **E**levation of privilege | Code execution inside the gateway | abilities permanently dropped, optional `-U`, hardened build | [`SECURITY.md`](SECURITY.md) |

## Hardening the gateway itself

A security gateway is itself an attack target, so QGuard defends its own surface too. Full details are in [`SECURITY.md`](SECURITY.md). The independent code and security review is in [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md): **18 findings, all fixed**, mapped to CWE, CERT C and MISRA C.

| Threat to the gateway | Control |
|---|---|
| Attacker floods to push evidence out of the event log | Identical events coalesce with a repeat count. The first event of every reason is kept outside the ring. |
| Process opens hundreds of connections to lock out a restarting brake ECU | Per-uid connection quota (8), plus a shared quota for uids not in the policy (16) |
| Compromised ECU floods and starves its own group | Per-ECU token bucket checked before the group bucket |
| Spoofer poisons the brake group's latency figures with a forged timestamp | Latency is recorded only after identity is proven, and only if plausible |
| Tampered or swapped policy file | Ownership and permission checks on the descriptor actually read. SHA-256 shown in `stats`, pinnable with `-H` / `sha256=`, audited on reload. |
| `reload /etc/shadow` style file reads | Reload is confined to the policy directory (after `realpath`) |
| Typo `uid=0100` silently binding uid 64 (octal) | Strict number grammar: decimal or `0x` only |
| Half-valid policy file leaves half a rule set in force | A failed parse leaves an empty policy (fail closed) |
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
| Evidence | Events read as text and as JSON Lines | first-occurrence records survive the flood |
| Lockdown | Policy swapped at runtime via `/dev/qguard/control` | `ok: policy reloaded`, no restart |
| Refusal | `reload /etc/passwd` | refused: outside the policy directory |

## Verified results

### Host (reproducible with `make host-test` and `make soak`)

The full demo is replayed through the engine using the real `vehicle.policy` and the exact payload generator `ecu_sim` uses. The jitter is deliberately harsh: every frame is up to 30% of its period late, and 5% of frames are up to 80% late.

| Attack | Expected detection | Result |
|---|---|---|
| Normal traffic (first 68 s, 4 ECUs) | none | **0 false positives** in 22,437 frames |
| Flood (2 kHz from the head unit) | `rate` | 9,851 frames rate-limited; only frames within the infotainment budget pass |
| Spoof | `policy` + `identity` | 400 + 400 dropped |
| Inject (second process, same uid) | `dup_producer` | 2,000 / 2,000 dropped |
| Burst (compromised engine firmware) | `timing` | 1,199 / 1,200 dropped |
| Fuzz (compromised door firmware) | `payload` | 40 / 40 dropped |
| Soak: 300 jitter seeds, ~10 M legitimate frames | — | **1 false positive** (a frame more than ~85% of a period late, which no slot-based detector can tell from an injection) |

**Decision cost:** about 8–16 ns per frame on x86_64 hosts (gcc `-O2`, worst-case path). On the target, `cat /dev/qguard/stats` reports the measured QNX figure (`decide p50/p99/max`), timed with `ClockCycles()`.

### On QNX 8.0 (QEMU x86_64)

Measured by the gateway itself in a full run of `sh demo.sh` (about 47 s, 109,244 frames). The SDP 8.0 `mkqnximage` QEMU image ran with 2 vCPUs and 1 GB RAM, under **software CPU emulation (QEMU TCG, no KVM)**, nested inside an Ubuntu VM. That makes these numbers a pessimistic upper bound; real hardware is much faster.

| Metric | Value |
|---|---|
| brake_ecu RTT p50 / p99 / max, whole run | 87 µs / 255 µs / 1.57 ms (5 ms period) |
| chassis (brake) latency p99 during the 83,000-frame flood | 159 µs (p50 39 µs) |
| brake_ecu deadline misses (5 ms) | **0 of 9,057** frames, and no brake frame was dropped |
| decision cost p50 / p99 | 1.7 µs / 9.2 µs (emulated CPU) |
| frames blocked per attack class | rate 84,014 · policy 5,732 · dup_producer 2,500 · timing 1,503 · identity 500 · payload 50 |
| drops of legitimate traffic | brake, engine, door: 0 outside their own compromise windows. head_unit: 97 rate drops during the flood, because the attacker shares its group budget (by design) |
| audit trail | both control commands logged with kernel-attested pid/uid; reload of `/etc/passwd` refused |

## Quality and assurance

Every push runs the same checks in [GitHub Actions](.github/workflows/ci.yml), with both gcc and clang:

| Layer | Tooling | Status |
|---|---|---|
| Unit tests | `tests/test_core.c`: 3,861 checks, including a regression test for every review finding | 0 failures |
| End-to-end | `tests/test_scenario.c`: the full attack replay above | passed |
| Memory and UB safety | AddressSanitizer + UndefinedBehaviorSanitizer on every test | clean |
| Robustness | `tests/test_fuzz.c`: 200k randomized policy/frame cases per run, invariants checked after every frame | all invariants held |
| Coverage-guided fuzzing | libFuzzer target from the same harness (300k+ executions per CI run) | 0 crashes |
| Static analysis | `gcc -fanalyzer`, cppcheck (exhaustive) | 0 findings |
| SOC forwarder | `tests/test_soc_forward.py`: 29 tests (validation, dedupe, HTTP/syslog/file round trips), pyflakes | passed |
| Stability | 300-seed soak | 299 / 300 (1 documented physical limit) |
| Build hardening | `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`, `-Wall -Wextra -Wformat=2 -Wshadow -Wvla -Werror` | enforced |

The fuzz invariants include: hard checks (unknown sender, identity mismatch, policy violation, malformed frame) are **never** bypassed in any mode; counters always add up; renderers never write past their buffer; a failed parse always leaves an empty policy. The harness found one real bug during the review (a failed parse could leave a partial rule set), which is now fixed and covered by a regression test.

## Standards alignment

| Standard | How QGuard relates |
|---|---|
| **UN R155** (vehicle CSMS) | Detection of attacks on in-vehicle networks, retained evidence (first-occurrence records, policy digest in every record), and delivery to a SOC (`tools/qg_soc_forward.py`) |
| **ISO/SAE 21434** | Threat-driven design (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), documented residual risks, verification evidence in [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md) |
| **CWE** | Every review finding mapped to its CWE (e.g. CWE-22, CWE-273, CWE-367, CWE-400, CWE-770) |
| **SEI CERT C** | Strict conversions instead of `atoi`/`atof` (ERR34-C), privilege drop order (POS36-C/POS37-C), TOCTOU-safe file checks (FIO45-C) |
| **MISRA C:2012** | No `atoi`/`atof`/`strcpy`/`sprintf`/`gets` in the code base (Rule 21.7 and related) |

QGuard is a hackathon project, not a certified product. The table shows where the design follows these standards, not a claim of compliance.

## Repository layout

```
core/              portable C11 decision engine (no QNX headers; unit-tested on the host)
  qg_policy.[ch]     TrustSec-style policy parser, O(1) lookups, secure file loader
  qg_sha256.[ch]     SHA-256 for policy attestation and pinning
  qg_engine.[ch]     8-check pipeline, learning, schedule grid, snapshots, text/JSON renderers
  qg_hist.h          constant-memory latency histogram
  qg_payload.h       ECU payload layout shared by ecu_sim and the host scenario test
include/
  qguard_proto.h     message-passing wire protocol
qnx/               QNX 8.0 programs
  qguardd.c          the gateway
  qg_resmgr.c        /dev/qguard resource manager
  ecu_sim.c          a simulated ECU process (with firmware-compromise modes)
  qg_attack.c        adversary processes: flood, spoof, inject, scan
  qg_client.h        shared client helpers
policy/            vehicle.policy, vehicle-lockdown.policy
scripts/           demo.sh (end-to-end demo), qgtop.sh (live dashboard)
tools/             qg_soc_forward.py (Python SOC forwarder: HTTPS, syslog, file)
tests/             test_core.c (unit), test_scenario.c (attack replay), test_fuzz.c (fuzz harness),
                   test_soc_forward.py (forwarder tests), fixtures/ (real renderer output)
examples/codelab/  tickstats.c, companion code for docs/CODELAB.md
docs/              ARCHITECTURE, CODE_REVIEW, CODELAB, DEVPOST_SUBMISSION, VIDEO_SCRIPT,
                   SUBMISSION_CHECKLIST
.github/           CI: tests, sanitizers, fuzzing, static analysis, soak
SECURITY.md        trust boundaries, hardening, residual risks, vulnerability reporting
```

## Limitations (stated plainly)

- **The bus is simulated over message passing.** On QEMU there is no CAN controller, so ECUs talk to the gateway as processes, which is the software-defined-vehicle case. Bridging to physical CAN through a QNX CAN driver is the next step (see roadmap).
- **11-bit standard identifiers only.** No 29-bit extended IDs or CAN FD yet.
- **Learning must be clean** and should cover at least ~100 periods of the slowest periodic ECU (12 s in the demo for a 100 ms ECU). IDs with too few samples still get policy, identity, rate and payload protection, but not timing.
- **A compromised ECU injecting from its own process, timed to land exactly where its next real frame belongs, is ambiguous** to any timing detector. QGuard alerts on it, and separate processes are always caught by `dup_producer`. After a compromise ends, the schedule grid re-locks within a few periods (at most one dropped frame in testing).
- **The first process to send an identifier owns it.** A rogue process that shares an ECU's uid and starts first could claim it; QNX secpol type labels are the planned fix.
- **ECU processes must start as root** to drop to their own uid. That is the demo's stand-in for a production launcher.

## Roadmap

- [ ] Physical CAN bridge: forward `FWD` verdicts to a QNX CAN driver on a Raspberry Pi 4 with a CAN HAT.
- [ ] QNX security policies (secpol) to label ECU process types, so identity rests on type labels as well as uids.
- [ ] Signed policy files, plus an audit log on a separate resource manager.
- [ ] CAN FD and 29-bit identifiers; SOME/IP service-level policy for Ethernet backbones.
- [x] Per-ECU rate limits (`ecu ... rate=`).
- [x] Per-group alert-only timing (`group ... timing=alert`).
- [x] JSON Lines security-event export (`/dev/qguard/events.json`).
- [x] SOC forwarder to HTTPS, syslog and file sinks (`tools/qg_soc_forward.py`).
- [x] Independent code and security review, all 18 findings fixed.

## FAQ

<details>
<summary><b>Why not just use CAN message authentication (AUTOSAR SecOC)?</b></summary>

SecOC authenticates frames with keys held by each ECU. That protects the bus, but a compromised ECU still holds valid keys and can send whatever its keys allow. QGuard works at a different layer: when ECUs are processes on shared compute, the kernel already knows exactly who sent each message, so identity needs no keys at all, and a compromised process cannot borrow another's identity. The two approaches complement each other.
</details>

<details>
<summary><b>Does the gateway add latency to safety traffic?</b></summary>

The decision itself costs tens of nanoseconds and runs at the sender's priority thanks to priority inheritance, so a low-priority flood cannot delay the brake ECU. The demo measures the brake ECU's round-trip time and deadline misses during the flood so you can see this on the target.
</details>

<details>
<summary><b>What happens if an attack happens during the learning window?</b></summary>

The learned checks (timing and payload) would treat that traffic as normal. The six deterministic checks are active from the first frame regardless. Learning traffic is trusted by design and listed as a residual risk in <a href="SECURITY.md">SECURITY.md</a>; in production the learned model would be produced in a controlled environment and shipped with the policy.
</details>

<details>
<summary><b>Can I try it without a QNX licence?</b></summary>

Yes: `make host-test` runs the full engine, the unit tests and the attack replay on Linux or macOS. Running the gateway itself needs QNX 8.0, which is free for non-commercial use through QNX Everywhere.
</details>

## Glossary

| Term | Meaning |
|---|---|
| **CAN** | Controller Area Network, the bus most in-vehicle control traffic uses. Frames carry an identifier but no sender identity. |
| **ECU** | Electronic Control Unit: the computer behind one vehicle function (brakes, engine, doors, head unit). |
| **SDV** | Software-defined vehicle: functions run as software on shared compute instead of one box each. |
| **SOC** | Security Operations Centre: the team and systems that collect and respond to security events. |
| **UN R155** | UNECE regulation requiring a certified cybersecurity management system for new vehicles. |
| **ISO/SAE 21434** | The automotive cybersecurity engineering standard. |
| **Security group / tag** | A set of ECUs that share permissions, as in enterprise TrustSec segmentation. |
| **Token bucket** | A rate limiter: each frame spends a token, and tokens refill at the allowed rate. |
| **Priority inheritance** | A QNX server temporarily runs at its client's priority, so a high-priority request is never stuck behind low-priority work. |
| **Resource manager** | A QNX process that serves a path such as `/dev/qguard`, so ordinary file tools can read and control it. |
| **Pulse** | A small, non-blocking QNX message, used here for timers and client disconnects. |

## Contributing and security

- **Bugs and ideas:** open a GitHub issue. Please include the policy you used and, if possible, a failing test in `tests/test_core.c` or an input for `tests/test_fuzz.c`.
- **Before sending a change:** run `make check` and `make analyze`; CI runs the same checks on every push.
- **Security vulnerabilities:** please **do not** open a public issue. Use GitHub's private advisory ("Security" tab → "Report a vulnerability"), as described in [`SECURITY.md`](SECURITY.md).

## Development history

QGuard was created from scratch for the QNX Global Hackathon, between November 2 and December 15, 2026.

## License

Released under the [MIT License](LICENSE).
