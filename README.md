<div align="center">

# QGuard

### A zero-trust in-vehicle network gateway for QNX 8.0

[![ci](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![QNX 8.0](https://img.shields.io/badge/QNX-8.0-red)
![C11](https://img.shields.io/badge/language-C11-informational)
![targets](https://img.shields.io/badge/targets-x86__64%20%7C%20aarch64le-lightgrey)
![security review](https://img.shields.io/badge/security%20review-18%2F18%20fixed-brightgreen)
[![verified on QNX 8.0](https://img.shields.io/badge/verified%20on-QNX%208.0%20target-success)](docs/demo-qnx800-qemu.log)

**Every ECU is a QNX process. Every CAN frame is a message to the gateway.<br>Identity comes from the microkernel, never from the packet.**

**[▶ Watch the demo video (2:49)](https://youtu.be/e1cHzIn6Uxc)**

[Why](#why-this-problem) ·
[How it works](#how-it-works) ·
[Quick start](#quick-start) ·
[Policy](#policy-language) ·
[Integrate an ECU](#connect-your-own-ecu) ·
[Operations](#operating-the-gateway) ·
[SOC export](#soc-forwarder-toolsqg_soc_forwardpy) ·
[Security](#hardening-the-gateway-itself) ·
[Results](#verified-results) ·
[Run on QNX](#running-on-qnx-80-step-by-step) ·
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
<td align="center"><b>0 / 9,057</b><br>brake deadlines missed on QNX 8.0, in a run with an 83k-frame flood</td>
<td align="center"><b>94,299</b><br>attack frames blocked in one on-target run</td>
<td align="center"><b>0</b><br>false positives in 22,437 normal frames (host replay)</td>
<td align="center"><b>7 / 7</b><br>attack classes detected</td>
<td align="center"><b>3,863</b><br>unit checks</td>
</tr>
</table>

| | |
|---|---|
| **Category** | Automotive & Mobility · also entering *Best Use of QNX-specific Technologies* |
| **Runs on** | QNX 8.0 (QNX Everywhere), verified on the SDP 8.0 QEMU x86_64 target ([run log](docs/demo-qnx800-qemu.log)) |
| **Builds with** | SDP 8.0 `qcc` (gcc 12.2.0) for x86_64 and aarch64le (Raspberry Pi 4), 0 warnings with hardening flags on |
| **Language** | C11, no dynamic allocation on the hot path |
| **License** | [MIT](LICENSE) |

### For jury members: a 6-step, 5-minute review path

1. **See it pass.** The [CI badge](https://github.com/natrajexplore/Qguard/actions/workflows/ci.yml) at the top runs every test, sanitizer, fuzzer and analyzer on each push.
2. **Read the core idea in code.** [`qnx/qguardd.c`](qnx/qguardd.c) `handle_frame()`: the kernel's `ConnectClientInfo` answer, not the frame, decides who the sender is.
3. **Read the decision.** [`core/qg_engine.c`](core/qg_engine.c) `qg_engine_inspect()`: the eight checks, in order, in under 100 lines.
4. **See it run on QNX.** [`docs/demo-qnx800-qemu.log`](docs/demo-qnx800-qemu.log) is the unedited output of `demo.sh` on a QNX 8.0 target: six attacks blocked, brake ECU 0 deadline misses.
5. **Check the evidence.** [Verified results](#verified-results) below; the host half is reproducible with `make host-test` on any Linux machine.
6. **Check how it defends itself.** [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md): 18 findings, each with a CWE, a fix and a regression test.

---

## Contents

- [For jury members: a 6-step review path](#for-jury-members-a-6-step-5-minute-review-path)
- [Why this problem](#why-this-problem) · [How QGuard compares](#how-qguard-compares)
- [How it works](#how-it-works) · [Data flow](#end-to-end-data-flow) · [One attack, step by step](#one-attack-step-by-step) · [Design decisions](#design-decisions)
- [Quick start](#quick-start) · [Make targets](#make-targets) · [Running on QNX 8.0, step by step](#running-on-qnx-80-step-by-step)
- [Policy language](#policy-language) · [Fixed limits](#fixed-limits)
- [Connect your own ECU](#connect-your-own-ecu)
- [Operating the gateway](#operating-the-gateway) · [Responding to an event](#responding-to-an-event) · [SOC forwarder](#soc-forwarder-toolsqg_soc_forwardpy)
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
- [Development history](#development-history)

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
- **Telemetry and control are plain files**, served by a low-priority resource-manager thread. It holds the engine lock only long enough to copy a snapshot, then formats the text outside it. The lock uses priority inheritance, so medium-priority work cannot prolong that copy while a brake frame waits.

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
    G->>K: ConnectClientInfo() (first frame on a connection, then cached)
    K-->>G: uid, pid (cannot be forged by the sender)
    G->>G: qg_engine_inspect(): 8 checks, fixed tables
    G-->>ECU: MsgReply(FWD / ALERT / DROP)
    Note over G,R: events and counters kept in fixed-size memory
    F->>R: read events.json (every 2 s)
    R-->>F: JSON Lines snapshot
    F->>S: HTTPS batch / syslog (signed, deduplicated)
```

The decision path (steps 1 to 6) never waits on text formatting, file I/O or the network. The only thing it shares with telemetry is one short lock for the snapshot copy, and the forwarder is a separate process that only reads a file.

### The decision pipeline

```mermaid
flowchart LR
    F([frame + kernel uid/pid]) --> C1{unknown_ecu}
    C1 -->|ok| C2{identity}
    C2 -->|ok| C3{malformed}
    C3 -->|ok| C4{policy}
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
| 3 | `malformed` | dlc > 8, id > 0x7FF | always drop |
| 4 | `policy` | CAN id outside the sender group's allow-list (spoofing) | always drop |
| 5 | `rate` | ECU or group token bucket exhausted (DoS / flooding) | always drop |
| 6 | `dup_producer` | a second process producing an id another process owns | always drop |
| 7 | `timing` | an extra frame inside a periodic id's schedule slot (injection) | drop (enforce) / alert (monitor, or a group with `timing=alert`) |
| 8 | `payload` | dlc or bytes outside the learned envelope (fuzzing) | drop (enforce) / alert (monitor) |

Checks 1–6 are deterministic policy. Checks 7–8 come from a model learned in a configurable window after start-up. All eight run in bounded time over fixed tables, with no allocation on the hot path. The order matters: `rate` runs before `dup_producer`, so a flood can never take ownership of an identifier.

### One attack, step by step

The head unit is compromised and tries to send a brake frame. What happens depends on how it lies:

| The attacker... | What the kernel tells the gateway | Verdict |
|---|---|---|
| sends brake id `0x0A0` as itself (ECU 4) | uid 4004, which matches ECU 4 | `policy`: infotainment may only send `0x500-0x5FF` |
| claims to *be* the brake ECU (ECU 2) | uid 4004, but ECU 2 is bound to uid 2002 | `identity` |
| gets code running under uid 2002 and sends `0x0A0` | uid 2002, but a different pid from the process that owns `0x0A0` | `dup_producer` |
| takes over the brake process itself and adds extra frames | the right uid and the right pid | `timing`: a second frame in an occupied slot |
| takes over the brake process and changes the data | the right uid and the right pid | `payload`, if the bytes leave the learned envelope |

Each step needs a deeper compromise than the one before. The first three are decided by kernel facts and policy alone. Only the last two rely on learned behaviour, and those have the limits listed [below](#limitations-stated-plainly).

### Gateway phases

```mermaid
stateDiagram-v2
    [*] --> LEARNING: start with a learning window
    [*] --> PROTECTING: start with -l 0, no learned checks
    LEARNING --> PROTECTING: window ends
    PROTECTING --> LEARNING: learn command
    PROTECTING --> PROTECTING: reload swaps policy, keeps learned models
```

Checks 1–6 are active in **both** phases. Checks 7–8 start when learning ends. `learn` discards every learned model and trusts the traffic it sees, so run it on a clean bench rather than in response to an incident.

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
| Telemetry through a low-priority resource manager | Operators use `cat` and `echo`. Formatting happens outside the engine lock, so a brake frame waits for at most one snapshot copy. |
| Portable C11 core, thin QNX layer | The decision logic is tested on any host, under sanitizers and fuzzers, in CI. |

## Quick start

**No QNX needed:** the decision engine is portable C11, so you can run the full test suite and attack replay on any Linux or macOS machine with gcc or clang.

```sh
git clone https://github.com/natrajexplore/Qguard.git && cd Qguard
make host-test     # 3,863 unit checks + full attack scenario replay
```

**On QNX 8.0** (free non-commercial licence via [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)):

```sh
source ~/qnx800/qnxsdp-env.sh
make                                    # build/x86_64/{qguardd,ecu_sim,qg_attack}
make deploy TARGET=<target-ip>          # copies binaries, policies and scripts to /tmp/qguard
ssh root@<target-ip> 'cd /tmp/qguard && sh demo.sh'   # about a minute, fully scripted
```

New to QNX, or no target yet? [Running on QNX 8.0, step by step](#running-on-qnx-80-step-by-step) goes from a blank Ubuntu machine to the demo, including the pitfalls we hit.

### Make targets

| Command | What it does | Needs |
|---|---|---|
| `make host-test` | 3,863 unit checks + full attack scenario replay | gcc or clang |
| `make check` | `host-test` + ASan/UBSan on every test + 200k-case fuzz run | gcc or clang |
| `make soak` | the scenario under 300 random jitter seeds | gcc or clang |
| `make analyze` | `gcc -fanalyzer`, plus cppcheck if installed | gcc |
| `make fuzz-libfuzzer` | builds the coverage-guided fuzzer; run it with `./build/fuzz/qg_fuzz -max_total_time=60` | clang |
| `make py-test` | 29 SOC forwarder tests | Python 3.8+ |
| `make` | x86_64 binaries in `build/x86_64/` | SDP 8.0 |
| `make ARCH=aarch64le` | Raspberry Pi 4 and other aarch64 boards | SDP 8.0 |
| `make deploy TARGET=<ip>` | builds, then copies binaries, policies and scripts to `/tmp/qguard` | SDP 8.0, ssh access |
| `make HARDEN= HARDEN_LD=` | builds without the hardening flags, only if a toolchain rejects them | SDP 8.0 |

**Tested configuration:** QNX SDP 8.0 (Software Center 2.0.4, `qcc` gcc 12.2.0), Ubuntu 26.04 host in VMware Workstation, QEMU 10.2 x86_64 target created by `mkqnximage`. In VS Code with the [QNX Toolkit](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html), the same targets are available as tasks (`.vscode/tasks.json`).

## Running on QNX 8.0, step by step

This is the exact path used to produce the [on-target results](#on-qnx-80-qemu-x86_64), from a fresh Ubuntu machine (a VM is fine).

<details>
<summary><b>1. Install the SDP 8.0 (once)</b></summary>

1. Claim the free non-commercial licence through [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere) with your myQNX account.
2. Download **QNX Software Center for Linux** (`qnx-setup-*.run`) and install it: `chmod +x qnx-setup-*.run && ./qnx-setup-*.run`.
3. Install SDP 8.0 with the GUI, or headless with the command-line tool:

```sh
CLT=~/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt
$CLT -myqnx.user <email> -myqnx.password <password> -addLicenseKey <your-key>   # activates it on this machine
$CLT -myqnx.user <email> -myqnx.password <password> -mirrorBaseline com.qnx.qnx800
$CLT -myqnx.user <email> -myqnx.password <password> -destination ~/qnx800 -installBaseline com.qnx.qnx800
```

`-syncLicenseKeys` alone lists the key but does not activate it; if the install says *License key is not activated*, run `-addLicenseKey`.
</details>

<details>
<summary><b>2. Build QGuard and the target image</b></summary>

```sh
sudo apt install -y qemu-system-x86 qemu-utils     # QEMU for the target
source ~/qnx800/qnxsdp-env.sh
git clone https://github.com/natrajexplore/Qguard.git && cd Qguard
make && make ARCH=aarch64le                        # both should finish with no warnings

mkdir -p ~/qnx-vm && cd ~/qnx-vm
test -f ~/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=$HOME/.ssh/id_ed25519.pub --python=yes --build
```

`--ssh-ident` enables key-based root login on the target; `--python=yes` lets the SOC forwarder run on it.
</details>

<details>
<summary><b>3. Boot the target</b></summary>

If your Linux machine has working KVM, `mkqnximage --run` is all you need (run `check-net` once if it asks).

If Linux itself runs in a VM, start QNX without KVM instead. This needs no root and no bridge setup:

```sh
cd ~/qnx-vm
qemu-system-x86_64 -accel tcg,thread=multi -cpu max -smp 2 -m 1G \
  -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -serial file:output/qemu.out -display none -daemonize -pidfile output/qemu.pid
```

Then give the target a name, so `make deploy` and `ssh` reach it through the forwarded port. Add this to `~/.ssh/config`:

```
Host qnx-target
    HostName 127.0.0.1
    Port 2222
    User root
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
```

The target is up when `ssh qnx-target uname -sr` prints `QNX 8.0.0` (about 30 s). Stop it with `kill $(cat output/qemu.pid)`.
</details>

<details>
<summary><b>4. Deploy and run</b></summary>

```sh
cd ~/Qguard
make deploy TARGET=qnx-target
ssh qnx-target 'cd /tmp/qguard && sh demo.sh' | tee demo.log
ssh -t qnx-target 'sh /tmp/qguard/qgtop.sh'       # live dashboard, in a second terminal
```
</details>

<details>
<summary><b>Troubleshooting</b></summary>

| Symptom | Cause | Fix |
|---|---|---|
| The Linux VM freezes when QEMU starts | Nested KVM: Linux runs in VMware on Windows with Hyper-V or Memory Integrity on | Boot without KVM (step 3). Results stay correct; only timing figures get slower. |
| `qemu-bridge-helper not setuid`, or `access denied by acl file` | QEMU bridge networking is not set up | Run `mkqnximage`'s `check-net` script with sudo, make sure `/etc/qemu/bridge.conf` contains `allow virbr0`, or use user-mode networking (step 3) |
| `License key is not activated` during the SDP install | The key was synced but not activated on this machine | `qnxsoftwarecenter_clt ... -addLicenseKey <key>` |
| `world-writable policy refused` or `group-writable policy refused` | The policy file can be modified by non-root users | `chmod 0644 *.policy` (`make deploy` does this) |
| `Permission denied (publickey)` to the target | Image built without your key | Rebuild with `--ssh-ident=$HOME/.ssh/id_ed25519.pub` |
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

### Fixed limits

All tables are sized at compile time, so memory use does not grow with traffic.

| Limit | Value | Defined in |
|---|---|---|
| Security groups / ECUs per policy | 16 / 64 | `core/qg_policy.h` |
| ECU ids / CAN ids | 0–255 / 0x000–0x7FF | `core/qg_policy.h` |
| Group and ECU names | 23 characters: letters, digits, `_`, `-` | `core/qg_policy.h` |
| Policy file size | 16 KiB | `core/qg_policy.h` |
| Rate burst | 100 ms of the configured rate, at least 1 frame | `core/qg_engine.c` |
| Event ring | 64 entries after coalescing, plus the first event of each reason | `core/qg_engine.h` |
| Client connections | 256 in total, 8 per uid, 16 shared by uids not in the policy | `qnx/qguardd.c` |
| Open telemetry handles | 32 | `qnx/qg_resmgr.c` |

A group or ECU without `rate=` is not rate-limited. In the reference policy that is deliberate for powertrain and chassis: a misconfigured budget must never drop a brake frame.

## Connect your own ECU

Adding an ECU takes one policy change and a few lines of C. This example adds a tyre-pressure ECU.

**1. Describe it in the policy.** Bind it to a uid no other process uses:

```
ecu    6     chassis        tpms_ecu     uid=2006   rate=20
```

The `chassis` group already allows `0x080-0x0FF`, so an id such as `0x0B0` needs no new `allow` line.

**2. Try it with the simulator** before writing any code. Copy the edited policy to the target, then run there, as root:

```sh
echo "reload vehicle.policy" > /dev/qguard/control && cat /dev/qguard/control
./ecu_sim -n tpms_ecu -e 6 -i 0x0B0 -t 100 -p 15 -u 2006 -s 10
```

**3. Send frames from your process.** [`qnx/qg_client.h`](qnx/qg_client.h) wraps the QNX calls:

```c
#include "qg_client.h"

int main(void)
{
    if (qgc_become(15, 2006) != 0)          /* priority, then an irreversible uid drop */
        return 1;
    int coid = qgc_connect();               /* name_open("qguard"), with retries */
    if (coid == -1)
        return 1;

    qg_client_stats_t st = { 0 };
    qg_msg_frame_t m = { .ecu_id = 6, .can_id = 0x0B0, .dlc = 8 };
    qg_msg_reply_t r;

    /* fill m.data, then send; the call returns once the gateway has decided */
    if (qgc_send(coid, &m, &r, &st, 0) == 0 && r.action == QG_ACT_DROP)
        fprintf(stderr, "dropped: %s\n", qg_reason_str(r.reason));

    name_close(coid);
    return 0;
}
```

Build it the way the `Makefile` builds `ecu_sim`. Start it as root, so it can set its priority and drop to its own uid.

**4. Teach the gateway its rhythm.** A new id has no learned model, so only the six deterministic checks apply to it. On a clean bench, with every ECU running, send `learn 15` to add timing and payload protection.

<details>
<summary><b>Wire protocol</b> (<code>include/qguard_proto.h</code>)</summary>

Each frame is one `MsgSend()` of a `qg_msg_frame_t`, answered by one `qg_msg_reply_t`.

| Request field | Type | Trusted? |
|---|---|---|
| `type`, `version` | `uint16_t` ×2 | checked: `QG_MSG_FRAME`, version 1 |
| `ecu_id` | `uint16_t` | no: a claim, checked against the kernel's uid |
| `can_id`, `dlc`, `data[8]` | `uint16_t`, `uint8_t`, bytes | no: validated by the pipeline |
| `seq` | `uint32_t` | no: not used for decisions |
| `tx_ns` | `uint64_t` | no: latency telemetry only, and only once identity is proven |

| Reply field | Meaning |
|---|---|
| `action` | 0 forward, 1 alert (forwarded but flagged), 2 drop |
| `reason` | index of the check that fired, 0 = ok; -1 for any drop when the gateway runs with `-Q` |
| `gw_ns` | time from send to verdict, in nanoseconds |

`MsgSend()` itself fails with `EINVAL` if the size or version is wrong, and with `EAGAIN` if the connection was refused by a quota.
</details>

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

Unedited output from the QNX 8.0 target at the end of `demo.sh`, after six attacks and a live policy swap:

```
QGuard zero-trust CAN gateway   uptime 46.4s   mode ENFORCE
phase   PROTECTING (4 ids profiled, 4 periodic)
policy  vehicle-lockdown.policy  (5 groups, 5 ecus, default deny)
sha256  7b0cda33bb31cb377b9e7ad7d1c3a1d3189a84528a91b3673d27cde6a0026f96
frames  109244   forwarded 14945   alerted 0   dropped 94299
decide  p50 1663 ns   p99 9215 ns   max 805542 ns   (cost of one decision)

BLOCKED BY
  unknown_ecu            0
  identity             500
  policy              5732
  malformed              0
  rate               84014
  dup_producer        2500
  timing              1503
  payload               50

GROUP              PASSED    DROPPED   LAT p50   LAT p99   LAT max
powertrain           4529       1503      35us     143us     682us
chassis              9057       3000      39us     159us     656us
body                  403         50      47us     207us     235us
infotainment          956      89746      17us     103us     509us
diagnostics             0          0       0us       0us       0us
```

How to read it:

- **`sha256`** is the digest of the policy actually being enforced. It changed mid-run because the demo hot-swapped to the lockdown policy.
- **`decide`** is the cost of one decision, timed with `ClockCycles()`. This run used an emulated CPU (see [results](#on-qnx-80-qemu-x86_64)), so real hardware is faster.
- **`chassis` PASSED 9057 / DROPPED 3000**: every genuine brake frame went through. The 3,000 drops are attackers posing as the brake ECU: 500 caught by `identity`, 2,500 by `dup_producer`.
- **`infotainment` DROPPED 89746**: the head unit's flood, ID scan and spoofed brake IDs, stopped by its group's allow-list and its own rate budget (`rate=30` on the `ecu` line).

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

### Responding to an event

| Reason in `events` | What it usually means | First thing to do |
|---|---|---|
| `unknown_ecu` | a process claims an ECU id that is not in the policy | identify the `pid` and `uid`; if the ECU is legitimate, add it to the policy |
| `identity` | one process is posing as another ECU | treat the process with that `pid` as compromised; the frames are already blocked |
| `policy` | an ECU sent an id outside its role, or is scanning | one id repeated suggests a policy gap; many ids in a row suggest a scan |
| `malformed` | an invalid dlc or id | check the sender's software version |
| `rate` | a flood, or a budget set too low | check the repeat count and which ECU owns the budget |
| `dup_producer` | a second process is producing an owned id | look for two processes with the same uid; also check for an old instance that never exited |
| `timing` | extra frames inside a periodic stream | suspect the ECU's own firmware; if its schedule was changed on purpose, re-learn on a bench |
| `payload` | data outside the learned range | suspect the ECU's firmware, or a signal range that never appeared during learning |

To contain an incident, swap to the lockdown policy. It disables diagnostics and cuts the infotainment budget without a restart:

```sh
echo "reload vehicle-lockdown.policy" > /dev/qguard/control && cat /dev/qguard/control
```

### SOC export

Each line of `/dev/qguard/events.json` is one self-contained record (digest shortened here):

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
    --sink syslog+tcp://siem.example.com:601 \
    --sink file:/var/log/qguard-soc.jsonl
```

| Feature | Detail |
|---|---|
| Sinks | `stdout`, `file:` (mode 0600, size rotation), `https://` (NDJSON batches), `syslog+udp://` / `syslog+tcp://` (RFC 5424, RFC 6587 framing) |
| No duplicates | Events are deduplicated across polls and restarts (`--state`); growth of a coalesced event is sent as an `update` with `repeat_delta` |
| Envelope | schema `qguard.soc.v1`: sequence number, vehicle id, forwarder host, UTC receive time, severity, original event |
| Resilience | Per-sink bounded queues, exponential backoff with jitter, overflow counted, final flush on SIGTERM |
| Input safety | Every record validated against the exact schema (key set, types, ranges, fixed tokens); anything else is counted and dropped |
| Transport safety | HTTPS with certificate verification (TLS 1.2+, optional `--ca-file`); plain http refused unless `--allow-insecure-http`; redirects never followed, so the token cannot leak. The syslog sinks are **not encrypted**: use them only on a trusted network or through a TLS relay. |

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

The right-hand column is what the gateway reported on the QNX 8.0 target ([full log](docs/demo-qnx800-qemu.log)).

| Step | What happens | What QGuard should show | Measured on QNX 8.0 |
|---|---|---|---|
| Learn | 4 ECUs at 5/10/100/50 ms, priorities 40/30/15/12 | `PROTECTING (4 ids profiled, 4 periodic)` | after 15 s: 4,630 frames, 0 drops |
| Flood | Head unit floods at max rate, prio 10 | `rate` drops; brake p99 latency barely moves | 83,165 of 83,296 dropped; chassis p99 143 → 159 µs |
| Spoof | Head unit sends the brake id, then claims to *be* the brake ECU | `policy` + `identity` drops | 1,000 / 1,000 dropped (500 + 500) |
| Inject | Second process with the brake ECU's uid sends brake frames | `dup_producer` drops | 2,500 / 2,500 dropped |
| Scan | Head unit sweeps all 2,048 identifiers | `policy` + `rate` drops | 5,984 of 6,000 dropped; the rest were head-unit ids within budget |
| Fuzz | Door ECU firmware "compromised" (SIGUSR1): random payloads | `payload` drops | 50 dropped |
| Burst | Engine ECU firmware injects 3 extra frames per period | `timing` drops | 1,503 dropped |
| Evidence | Events read as text and as JSON Lines | first-occurrence records survive the flood | events carry kernel pid/uid and the policy SHA-256 |
| Lockdown | Policy swapped at runtime via `/dev/qguard/control` | `ok: policy reloaded`, no restart | reloaded, new SHA-256 shown, command audited |
| Refusal | `reload /etc/passwd` | refused: outside the policy directory | refused and audited; previous policy kept |

An excerpt of the run, as it appears on the target console:

```
qguardd: dropped spawn/fork/pathspace/setuid/setgid/io/irq/physmem abilities
brake_ecu: pid 831511 uid 2002 prio 40 -> id 0x0A0 every 5.0 ms (deadline 5.0 ms)
== atk-flood   sent=83296   fwd=131     drop=83165   ...  blocked: rate=83165
== atk-spoof   sent=1000    fwd=0       drop=1000    ...  blocked: identity=500 policy=500
== atk-inject  sent=2500    fwd=0       drop=2500    ...  blocked: dup_producer=2500
qguardd: audit: pid=1159189 uid=0 cmd="reload /etc/passwd" -> error: reload rejected, previous policy kept: outside the policy directory
== brake_ecu   sent=9057    fwd=9057    drop=0       alert=0     rtt p50=87us p99=255us max=1570us miss=0
```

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
| chassis (brake) latency p99, from start-up to the end of the 83,000-frame flood | 159 µs (p50 39 µs) |
| brake_ecu deadline misses (5 ms) | **0 of 9,057** frames, and no brake frame was dropped |
| decision cost p50 / p99 | 1.7 µs / 9.2 µs (emulated CPU) |
| frames blocked per attack class | rate 84,014 · policy 5,732 · dup_producer 2,500 · timing 1,503 · identity 500 · payload 50 |
| drops of legitimate traffic | brake, engine, door: 0 outside their own compromise windows. head_unit: 97 rate drops, because the attacker runs as the head unit and spends the same per-ECU budget (by design) |
| audit trail | both control commands logged with kernel-attested pid/uid; reload of `/etc/passwd` refused |

**Brake latency as the run progresses.** The `chassis` row at each point where the demo prints it. The figures are cumulative since start-up, so they show drift, not the latency of each phase on its own.

| Point in the run | Brake frames passed | p50 | p99 | max |
|---|---|---|---|---|
| Baseline, normal traffic only | 2,805 | 39 µs | 143 µs | 395 µs |
| After the 83,296-frame flood | 3,813 | 39 µs | 159 µs | 656 µs |
| End of run, after all six attacks | 9,057 | 39 µs | 159 µs | 656 µs |

> **Results vary between runs.** In one later run on the same emulated target, the timing check wrongly dropped **2 of 9,051 genuine brake frames**, still with 0 missed deadlines. The cause has not been found yet. Where a wrong drop is worse than a missed injection, set `timing=alert` on that group: timing anomalies are then reported but forwarded, and every other check still drops.

## Quality and assurance

Every push runs the same checks in [GitHub Actions](.github/workflows/ci.yml), with both gcc and clang:

| Layer | Tooling | Status |
|---|---|---|
| Unit tests | `tests/test_core.c`: 3,863 checks, including a regression test for every review finding | 0 failures |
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
                   SUBMISSION_CHECKLIST, demo-qnx800-qemu.log (unedited on-target run)
.github/           CI: tests, sanitizers, fuzzing, static analysis, soak
SECURITY.md        trust boundaries, hardening, residual risks, vulnerability reporting
```

## Limitations (stated plainly)

- **The bus is simulated over message passing.** On QEMU there is no CAN controller, so ECUs talk to the gateway as processes, which is the software-defined-vehicle case. Bridging to physical CAN through a QNX CAN driver is the next step (see roadmap).
- **The timing check can drop a genuine frame.** It happened once in ~10 M frames in the host soak, and to 2 of 9,051 brake frames in one run on the emulated QNX target (cause not yet found). `timing=alert` makes the check alert-only for a group.
- **Performance is measured only under emulation.** The aarch64le build compiles cleanly but has not yet been run on a board.
- **11-bit standard identifiers only.** No 29-bit extended IDs or CAN FD yet.
- **Learning must be clean** and should cover at least ~100 periods of the slowest periodic ECU (12 s in the demo for a 100 ms ECU). IDs with too few samples still get policy, identity, rate and payload protection, but not timing. An allowed ID that never appeared during learning gets the six deterministic checks only.
- **A compromised ECU injecting from its own process, timed to land exactly where its next real frame belongs, is ambiguous** to any timing detector. The injected frame can take the slot, and the genuine frame that follows is then the one flagged. An injector in a separate process is caught by `dup_producer` instead. After a compromise ends, the schedule grid re-locks within a few periods (at most one dropped frame in testing).
- **The first process to send an identifier owns it.** A rogue process that shares an ECU's uid and starts first could claim it; QNX secpol type labels are the planned fix.
- **ECU processes must start as root** to drop to their own uid. That is the demo's stand-in for a production launcher.

## Roadmap

- [ ] Find the cause of the 2 wrongly dropped brake frames seen in one emulated run, and repeat the measurements on real hardware.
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

Very little. A decision costs about 10 ns on a modern host CPU and runs at the sender's priority thanks to priority inheritance, so a low-priority flood cannot delay the brake ECU. On the QNX 8.0 target, even on an emulated CPU, the brake ECU's round trip stayed at 87 µs median and 255 µs p99 against its 5 ms period. After an 83,000-frame flood, the gateway latency p99 for the brake ECU's group stood at 159 µs, up from 143 µs before it, and the run had 0 deadline misses in 9,057 brake frames.
</details>

<details>
<summary><b>What happens if an attack happens during the learning window?</b></summary>

The learned checks (timing and payload) would treat that traffic as normal. The six deterministic checks are active from the first frame regardless. Learning traffic is trusted by design and listed as a residual risk in <a href="SECURITY.md">SECURITY.md</a>; in production the learned model would be produced in a controlled environment and shipped with the policy.
</details>

<details>
<summary><b>Can I try it without a QNX licence?</b></summary>

Yes: `make host-test` runs the full engine, the unit tests and the attack replay on Linux or macOS. Running the gateway itself needs QNX 8.0, which is free for non-commercial use through QNX Everywhere.
</details>

<details>
<summary><b>Has this actually run on QNX, or only on Linux?</b></summary>

Both. The portable engine is tested on Linux in CI. The QNX programs are built with the SDP 8.0 `qcc` for x86_64 and aarch64le, and the full demo has been run on a QNX 8.0 target: see the [on-target results](#on-qnx-80-qemu-x86_64) and the unedited [run log](docs/demo-qnx800-qemu.log). Running the QNX binaries is also what exposed the last bug fixed (a stray character in audit records).
</details>

<details>
<summary><b>Why does the brake ECU's group show 3,000 drops if no brake frame was dropped?</b></summary>

Those frames came from attackers that claimed to be the brake ECU, so they are counted against its group: 500 from the head unit masquerading as it (dropped by `identity`) and 2,500 from a rogue process running under its uid (dropped by `dup_producer`). The brake ECU's own line shows `sent=9057 fwd=9057 drop=0`.
</details>

<details>
<summary><b>What happens if the gateway itself stops?</b></summary>

ECU processes send through the gateway, so frames stop being forwarded: their `MsgSend()` fails with an error instead of bypassing the checks. That is fail-closed for security, but a production vehicle would also need a supervisor to restart the gateway and a safe state for each ECU. Neither is part of this project.
</details>

<details>
<summary><b>Does swapping the policy lose what the gateway has learned?</b></summary>

No. A reload replaces the policy, refills the rate budgets and keeps the learned models and identifier ownership. If the new file has any error, the old policy stays in force.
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

| Milestone | What it added |
|---|---|
| Core gateway | Portable 8-check engine, policy language, schedule-grid timing detector, QNX gateway, resource manager, ECU and attacker simulators |
| Independent review | 18 code and security findings, all fixed, each with a regression test ([`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md)) |
| SOC integration | JSON Lines event export and the Python SOC forwarder |
| On-target verification | Built with the real SDP 8.0 toolchain (0 warnings), full demo run on a QNX 8.0 target, measured results published |

## License

Released under the [MIT License](LICENSE).
