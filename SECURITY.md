# Security policy

QGuard is a security component: a gateway that decides whether a frame may
reach safety-critical ECUs. This file states what it defends, what it does
not, and how its own attack surface is hardened.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository ("Security"
tab → "Report a vulnerability") rather than a public issue. Include the
commit, the policy used and a reproducer (a frame sequence or `test_fuzz`
input is ideal). Expect an acknowledgement within 72 hours.

## Trust boundaries

| Input | Trusted? | Handling |
|---|---|---|
| Sender uid / pid | **Yes** — from the kernel (`ConnectClientInfo`, `_msg_info`) | Used for identity and producer binding |
| Frame fields (`ecu_id`, `can_id`, `dlc`, data, `tx_ns`) | **No** — attacker-controlled | Validated; `ecu_id` is only a claim; `tx_ns` only feeds telemetry after identity is proven |
| Message length / type | **No** | Exact-size check; unknown types get `ENOSYS` |
| Policy file | Trusted **only** if root- (or gateway-) owned and not writable by others | Refused otherwise; SHA-256 recorded and optionally pinned |
| `/dev/qguard/control` | Root only (0600) | Every command audited with kernel-attested pid/uid |
| `/dev/qguard/stats`, `events` | Root + telemetry group (0440) | Not world-readable: detection feedback helps attackers |

## Hardening in place

**Input validation**
- Policy numbers: decimal or `0x` hex only; signs, overflow and ambiguous leading-zero (octal) values are rejected.
- Policy files: regular files only, at most 16 KiB, no NUL bytes; checked with `fstat` on the descriptor that is read (no TOCTOU); `O_NONBLOCK` so a FIFO cannot hang the gateway.
- A failed parse leaves an empty policy (fail closed), never a partial rule set.
- Frames: exact message size; `dlc > 8` and `id > 0x7FF` dropped as `malformed`.
- Command-line and control-file numbers parsed strictly with range checks (no `atoi`/`atof`); learning windows clamped to 1 h (no undefined float-to-integer casts).

**Availability**
- Per-uid connection quota (8) and a quota for uids not bound in the policy (16), so a compromised process cannot exhaust the client table and lock out a restarting safety ECU.
- Per-ECU token buckets checked before per-group ones, so a compromised ECU cannot starve its group-mates; plus QNX priority-ordered receive.
- At most 32 concurrent telemetry handles (bounded memory).

**Integrity of evidence and telemetry**
- Identical consecutive events are coalesced with a repeat count, and the first event of every reason is kept outside the ring, so a flood or scan cannot erase how an attack began.
- Gateway latency is recorded only for senders whose identity is proven, and only if plausible, so a spoofer cannot poison the brake group's p99.
- `stats` reports the SHA-256 of the enforced policy and warns loudly on `default allow`.
- `/dev/qguard/events.json` exports events as JSON Lines (`qguard.event.v1`, with a severity and the policy digest) for a vehicle SOC. Every string value is a fixed token, so the output cannot be injected into, and records are never emitted truncated.
- Each open telemetry file has its own snapshot buffer, so concurrent readers never get torn pages.

**SOC forwarder (`tools/qg_soc_forward.py`)**
- Runs outside the frame path and only reads `events.json`; run it as a dedicated user in the telemetry group (`qguardd -g`), not as root.
- Re-validates every record against the exact schema before forwarding (defence in depth against a corrupted or spoofed source file); the source is opened `O_NONBLOCK` and reads are size-bounded.
- Secrets come only from the environment (`QG_SOC_TOKEN`, `QG_SOC_HMAC_KEY`) and are never logged; credentials in URLs are refused.
- HTTPS with certificate verification and TLS 1.2 minimum; plain http needs an explicit flag; HTTP redirects are never followed.
- Bounded per-sink queues (overflow counted); state and log files are created 0600, state is written atomically, and the file sink refuses to follow a symlink (`O_NOFOLLOW`).

**Least privilege**
- After start-up the gateway permanently drops spawn, fork, pathspace, setuid, setgid, io, interrupt and physical-memory abilities (`procmgr_ability` + `PROCMGR_AOP_LOCK`).
- Optional `-U uid[:gid]`: run as an unprivileged user once names are attached. Supplementary groups are cleared, and the drop is verified to be irreversible.
- ECU processes clear supplementary groups before `setgid`/`setuid` (CWE-273) and verify they cannot regain root.
- `reload` is confined to the startup policy's directory (after `realpath`), and reloaded files pass the same ownership checks.
- Optional `-Q`: opaque verdicts. Senders learn forward or drop, never which detector fired.

**Build and verification**
- `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`, plus `-Wformat=2 -Wshadow -Wvla` and more (`Makefile`).
- CI: unit tests, end-to-end attack scenario, ASan + UBSan, 200k-case randomized fuzzing, a libFuzzer target, `gcc -fanalyzer`, cppcheck, and a 300-seed soak.

## Out of scope / residual risks

- A compromised kernel, gateway or launcher; physical access to a real CAN bus.
- Attacks during the learning window (learning traffic is trusted by design).
- **Producer-binding race:** the first process to send an id owns it. A rogue process that shares an ECU's uid and starts before it can claim the id. Mitigation on the roadmap: QNX secpol type labels so identity is not uid-only.
- **Service-name squatting:** clients locate the gateway by `name_open("qguard")`. Registering that name needs the path-space ability, so only privileged processes can squat it. Production clients should also verify the server (e.g. by secpol type).
- A compromised ECU injecting from its own process exactly on its schedule is ambiguous to any timing detector (see README, Limitations).
- Policy files are integrity-checked by ownership and an optional SHA-256 pin, not by signature. Signed policies are on the roadmap.
