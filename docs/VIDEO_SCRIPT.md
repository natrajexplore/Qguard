# Demo video script — target 2:45 (hard limit 3:00)

**Rules to respect:** under 3 minutes; show the project **running on QNX 8.0**; upload publicly to YouTube; no copyrighted music and no third-party logos or trademarks (say "a passenger car", not a brand).

**Recording setup:** terminal 1 runs `sh demo.sh` over ssh to the QEMU target. Terminal 2 runs `sh qgtop.sh`. Use a large font (18 pt+) and a dark theme. Record each section separately and cut together. Voice-over can be your own voice, or narration recorded afterwards.

| Time | Screen | Narration (≈ 380 words total) |
|---|---|---|
| 0:00–0:12 | Title card: **QGuard — zero-trust in-vehicle networking on QNX 8.0** | "Inside every car, the brake controller believes any message that shows up with the right ID. QGuard fixes that, on QNX." |
| 0:12–0:35 | Simple diagram: ECUs on a CAN bus, one red "compromised head unit" | "CAN has no sender authentication. Compromise one connected ECU, often the infotainment unit, and you can send brake frames. UN R155 now requires carmakers to manage exactly this risk. In a software-defined vehicle, ECUs become processes on shared QNX compute, and that changes everything." |
| 0:35–1:00 | README architecture diagram, then the QNX table | "In QGuard every ECU is a QNX process and every frame is a synchronous message to the gateway. The microkernel tells the gateway who sent it, by uid and pid, so identity can't be forged from the packet. Receive is priority-ordered and the gateway inherits the sender's priority, so the brake ECU is never stuck behind a flood. Eight checks run in constant time on every frame." |
| 1:00–1:12 | Terminal: `uname -a` (QNX 8.0), then `sh demo.sh` starting; `ls /dev/qguard` | "This is QNX 8.0 on QEMU. The gateway starts, drops its privileges permanently, and publishes its telemetry as files." |
| 1:12–1:25 | Learned baseline; `qgtop` shows PROTECTING, 4 periodic | "Four ECUs, from a 5-millisecond brake controller to a 100-millisecond door module. QGuard learns their schedules and payloads in twelve seconds." |
| 1:25–1:45 | Flood attack; zoom into the chassis latency row | "Attack one: the head unit floods the network at full speed. It hits its group's budget and is dropped. Look at the brake row: latency unchanged, zero missed deadlines." |
| 1:45–2:05 | Spoof, then inject; zoom into BLOCKED BY | "Attack two: the head unit sends the brake ID, then claims to be the brake ECU. Policy and identity checks stop both, because the kernel says who it really is. Attack three: a rogue process with the brake ECU's own uid. Blocked, because a different process already owns that ID." |
| 2:05–2:25 | Fuzz and burst; then `head /dev/qguard/events` | "Now the scary ones: compromised firmware inside a legitimate ECU. Random payloads are outside the learned envelope. Extra frames slipped between real ones land in an occupied schedule slot. Every event is logged with the kernel's pid and uid." |
| 2:25–2:35 | `echo reload ... > /dev/qguard/control`; `cat /dev/qguard/control` | "Policies swap atomically at runtime, here a driving lockdown, with plain file I/O." |
| 2:35–2:45 | Final results screen: brake line `miss=0`; test results card: "300 seeds · ~10 M frames · 1 false positive" | "Brake deadline record: perfect. Every decision is timed on the target. QGuard: zero trust, real time, built on QNX." |

## Shot checklist

- [ ] `uname -a` visibly shows QNX 8.0 on the target
- [ ] `ls -l /dev/qguard/ /dev/name/local/qguard`
- [ ] Each attack's `== atk-...` summary line is readable
- [ ] `BLOCKED BY` section after the attacks
- [ ] brake_ecu final line with `miss=0` and its p99
- [ ] `decide p50/p99` line (decision cost on QNX)
- [ ] Runtime policy reload result
- [ ] End card with the repo URL
