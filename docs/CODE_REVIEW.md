# QGuard — Independent Code & Security Review

**Project:** QGuard, a zero-trust in-vehicle network gateway for QNX 8.0
**Review type:** Secure code review + quality assurance, with remediation
**Date:** 2026-12-05 · **Scope:** the whole repository (4,209 lines of C in `core/`, `qnx/`, `include/`, `tests/`)
**Reference standards:** SEI CERT C, MITRE CWE (Top 25, 2024), MISRA C:2012 (spot check), ISO/SAE 21434 and UN R155 (alignment only, not certification)

---

## 1. Executive summary

QGuard is unusually strong for a hackathon entry. The architecture is sound: identity comes from the microkernel rather than the packet, the hot path is constant-time over fixed tables with no allocation, the decision engine is portable and unit-tested on the host, and the timing detector was evolved test-first, with its iterations documented.

The review found **18 issues: 2 high, 7 medium, 5 low and 4 informational.** None let a frame bypass the eight enforcement checks. The serious ones targeted **the gateway itself**: wiping its evidence, locking out ECUs, poisoning its telemetry, or abusing its control plane. **All 18 are fixed**, each with a regression test or an enforced build check where it can be tested on a host. Seven residual risks are documented below as recommendations.

| | Before review | After remediation |
|---|---|---|
| Unit checks | 3,762 | **3,861** (+73 security regression checks, +26 for the follow-up enhancements) |
| Test programs | 2 | **3** (+ randomized/libFuzzer robustness harness) |
| Sanitizers (ASan + UBSan) | manual, 2 programs | **every test, gcc and clang, in CI** |
| Fuzzing | none | **200k cases per run; 340k+ libFuzzer executions with 0 crashes** |
| Static analysis | none | **gcc `-fanalyzer` + cppcheck (exhaustive): 0 findings** |
| Build hardening | none | stack protector, `_FORTIFY_SOURCE=2`, PIE, full RELRO, `-Wformat=2` and more |
| CI | none | GitHub Actions: tests, sanitizers, fuzz, analysis, soak |
| Decision cost (host, worst case) | 6.6 ns/frame | 8.3 ns/frame (still O(1); far below a 5 ms period) |

**Verdict: ready to submit,** with one action outstanding: the QNX layer must be built once with the real `qcc` (see §7).

---

## 2. Scope and method

| Activity | How |
|---|---|
| Manual line-by-line review | Every source file, the scripts, the policies and the docs |
| Threat modelling | STRIDE over each trust boundary: ECU→gateway messages, policy files, `/dev/qguard/*`, the process launcher |
| Dynamic testing | Existing unit and scenario tests; new regression tests; ASan + UBSan; 300-seed soak |
| Fuzzing | New harness `tests/test_fuzz.c`: mutated policies plus hostile frame streams, with invariants checked after every frame; also builds as a libFuzzer target |
| Static analysis | gcc 14 `-fanalyzer`, cppcheck 2.17 (`--check-level=exhaustive`), clang `-Wformat-nonliteral` |
| QNX layer | Originally compile-checked against stub headers mirroring the SDP 8.0 API (§7). Since then built with the real SDP 8.0 `qcc` (gcc 12.2.0) for x86_64 and aarch64le with 0 warnings, and the full demo was run on a QNX 8.0 QEMU target (log: `docs/demo-qnx800-qemu.log`). |

Severity follows the CVSS v3.1 qualitative scale, judged for the in-vehicle deployment described in the README.

---

## 3. Strengths (keep these)

1. **Kernel-attested identity** (`ConnectClientInfo`): the claimed `ecu_id` is never trusted on its own. This is the project's central idea, and it is implemented correctly.
2. **Deterministic real-time design.** No allocation on the hot path, O(1) lookups (bitmaps and index tables), `mlockall`, priority-inheriting mutex, priority-ordered receive.
3. **Defense-in-depth ordering.** Cheap, deterministic checks run first; `rate` runs before `dup_producer`, so a flood never takes ownership of an id.
4. **Least privilege.** `procmgr_ability(... PROCMGR_AOP_LOCK)` drops abilities permanently. This is the right QNX primitive, used correctly.
5. **Testability.** The portable core is separated from the QNX glue, so the security logic is verified on any host.
6. **Engineering honesty.** The limitations, the false-positive rate and the iterations of the timing detector are documented, not hidden.
7. **Safe string handling throughout** (`snprintf`, a bounded string builder, `strtok_r`).

---

## 4. Findings and remediation

| ID | Sev. | CWE | Finding | Location | Fix | Verified by |
|---|---|---|---|---|---|---|
| F-01 | **High** | CWE-778, CWE-223 | **Evidence wiping.** The 64-entry event ring had no coalescing. A flood, or a scan of any 64 frames, evicted the record of how an attack began (e.g. the identity masquerade). | `qg_engine.c` `log_event` | Consecutive identical events coalesce with a repeat count. The first event of every reason is kept outside the ring until reset. | `test_event_integrity`: a 5,000-frame flood leaves 2 entries; the first identity event survives a 128-id scan |
| F-02 | **High** | CWE-770 | **Connection-table exhaustion (DoS).** Any process could open 128 connections and send one frame each. A restarting brake ECU then received `EAGAIN` and was locked out. | `qguardd.c` `client_lookup` | Per-uid quota (8) and a quota for uids not bound in the policy (16); table enlarged to 256; refusals counted | Code review, stub compile. Needs a target test (§7). |
| F-03 | Medium | CWE-22, CWE-209 | **Arbitrary file read via `reload <path>`.** Any file was parsed, and the first token was echoed in the error (e.g. `reload /etc/shadow`). | `qg_resmgr.c` `run_command` | Reload is confined to the startup policy's directory after `realpath` (symlinks and `..` resolved). Reloaded files pass the secure loader. | Code review; demo step 12 |
| F-04 | Medium | CWE-732, CWE-353 | **Untrusted policy files accepted.** There was no ownership or permission check and no integrity evidence, so a world-writable policy could silently disable enforcement. | `qg_policy.c` loader | `fstat` on the descriptor that is read: refuse world-writable files, files group-writable by a non-root group, and files owned by anyone but root or the gateway's uid. SHA-256 is recorded, shown in `stats`, audited, and can be pinned (`-H`, `reload … sha256=`). | `test_secure_load`, `test_sha256` (FIPS vectors) |
| F-05 | Medium | CWE-345 | **Telemetry poisoning.** The sender-supplied `tx_ns` was recorded in the claimed group's latency histogram even when identity failed. A spoofer could distort the brake ECU's p99. | `qguardd.c` `handle_frame` | Latency is recorded only after identity is proven, and only when `0 < latency ≤ 10 s` | Code review |
| F-06 | Medium | **CWE-1389** | **Radix ambiguity.** `strtoul(…, 0)` read `uid=0100` as octal 64, binding the wrong process. Signs and overflow were also accepted on 32-bit `long`. | `qg_policy.c` `parse_u32` | Strict grammar: decimal, or `0x` hex; no leading zeros, signs or whitespace; overflow-checked | `test_strict_numbers` (10 negative and 4 positive cases) |
| F-07 | Medium | CWE-636 | **Not failing closed.** A parse error on line N left lines 1 to N−1 in the struct, despite the documented "fully initialised" contract. **Found by the new fuzzer.** | `qg_policy.c` `qg_policy_parse` | The policy is zeroed on any error | `test_fuzz` invariant; regression check in `test_strict_numbers` |
| F-08 | Medium | CWE-273 (CERT POS36-C, POS37-C) | **Incomplete privilege drop.** ECU processes ran `setgid`/`setuid` without `setgroups`, so they kept root's supplementary groups. Success of the drop was not verified. | `qg_client.h` `qgc_become` | `setgroups(0,NULL)` → `setgid` → `setuid`, then verify that `setuid(0)` fails. The same sequence is used for the new `qguardd -U`. | Code review, stub compile |
| F-09 | Medium | CWE-203, CWE-200 | **Detection oracle.** Stats and events were world-readable, and every reply carried the reason code, so a compromised ECU could learn which detector fired and adapt. | `qg_resmgr.c`, `qguardd.c` | Telemetry is now 0440 (root plus the `-g` group). The new `-Q` makes verdicts opaque: forward or drop only, and ALERT is masked too. | Code review |
| F-10 | Low | CWE-681, CWE-20 (CERT ERR34-C, FLP34-C; MISRA 21.7) | **Unchecked numeric conversion.** `atoi`/`atof` were used everywhere. `learn inf` or `-l 1e300` caused an undefined float-to-integer cast, and priorities were not range-checked. | `qguardd.c`, `qg_resmgr.c`, `ecu_sim.c`, `qg_attack.c`, `qg_engine.c` | Strict `strtol`/`strtod` with range checks. The engine also clamps learning to (0, 3600] s and treats NaN or ∞ as 0. **No `atoi`/`atof` calls remain.** | `test_learn_clamp` |
| F-11 | Low | CWE-451 | **Misleading security telemetry.** The stats header always printed "default deny", even for a `default allow` policy. | `qg_engine.c` `qg_render_stats` | The real value is shown, with a loud warning; a warning is also printed at startup | `test_default_allow_reported` |
| F-12 | Low | CWE-362 | **Torn reads.** One render cache per file was shared by all readers, so two concurrent readers (qgtop + cat) corrupted each other's output, despite a comment saying otherwise. | `qg_resmgr.c` | Extended OCB with a per-open snapshot buffer; concurrent handles capped at 32 | Code review, stub compile |
| F-13 | Low | CWE-130, CWE-908 | **Short message accepted.** The type was read before the length was checked, and frames only had to be "at least" the struct size, so stale bytes from a previous message could be judged. | `qguardd.c` receive loop | `msglen ≥ 2` before reading the type; frames must be exactly `sizeof(qg_msg_frame_t)` (both `msglen` and `srcmsglen`) | Code review |
| F-14 | Low | CWE-367, CWE-400 | **Loader TOCTOU and hang.** `fopen`/`fread` had no file-type check: a FIFO or device blocked the resmgr thread, and embedded NUL bytes silently truncated the policy. | `qg_policy.c` | `open(O_NONBLOCK)` + `fstat` (`S_ISREG`) + bounded `read` on the same descriptor; NUL bytes rejected | `test_secure_load` (directory, NUL, oversize, missing) |
| F-15 | Info | CWE-134 (latent) | **Format-string hygiene.** Three helpers passed non-literal format strings (`result`, `set_err`, `sb_printf`). | resmgr, policy, engine | `__attribute__((format(printf…)))` on every variadic helper, so the compiler now type-checks every call site | `-Wformat=2 -Werror` (gcc + clang) |
| F-16 | Info | CWE-117 | **Control-plane accountability.** Commands were not logged, and echoed command names could carry control characters. | `qg_resmgr.c` | Each command is audited to stderr with the kernel-attested pid and uid; control characters are neutralised | Code review |
| F-17 | Info | CERT ERR33-C | **Unchecked return values** from `ConnectAttach`, `timer_create`/`timer_settime` and `pthread_setschedparam` | `qguardd.c` | Checked and reported (non-fatal where the engine has a fallback) | Stub compile |
| F-18 | Info | — | **No exploit mitigations** in the build | `Makefile` | `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now`; override with `HARDEN=` | Build |

Also improved:
- The demo now cleans up on `EXIT`, so a failed run leaves no ECU processes behind.
- The resmgr thread's priority is set at creation (`PTHREAD_EXPLICIT_SCHED`), so it no longer depends on timing relative to the ability drop.
- `deploy` sets the policy files to 0644.

---

## 5. Residual risks and recommendations (not changed)

| ID | Risk | Rating | Recommendation |
|---|---|---|---|
| R-1 | **QNX layer not built with `qcc`.** The extended OCB in particular is checked only against stubs. | High (process) | Build on the SDP, run `demo.sh`, and fill in the README results table **before submitting** |
| R-2 | **Producer-binding race.** A rogue process that shares an ECU's uid and starts first owns that ECU's ids. | Medium | QNX secpol type labels (already on the roadmap); optionally an `owner=` launcher attestation in the policy |
| R-3 | **Learning-window poisoning.** Traffic during learning is trusted. | Medium | Ship learned models as a signed artifact from a clean bench run; use `learn` only on the bench |
| R-4 | ~~Per-group token bucket: a compromised head unit exhausts its whole group's budget~~ | Closed | **Implemented** after the review: `ecu ... rate=<hz>` is checked before the group bucket (`test_per_ecu_rate`); the reference policy gives the head unit `rate=30` |
| R-5 | **Service-name trust.** Clients find the gateway with `name_open("qguard")`. Squatting it needs the path-space ability. | Low | Verify the server's type or label on connect (secpol) |
| R-6 | **Integrity by ownership plus a hash pin**, not by signature | Low | Ed25519-signed policies (roadmap item 3); the SHA-256 plumbing is in place |
| R-7 | 1 timing false positive in ~10 M frames (seed 1813464; identical on the original code) | Low (mitigated) | Documented physical limit for frames more than about 85% of a period late. **Implemented:** `group ... timing=alert` makes timing alert-only per domain (`test_timing_alert_group`) |

---

## 6. Standards alignment

**SEI CERT C** — rules exercised by this code base:

| Rule | Status |
|---|---|
| STR31-C / STR32-C (bounded strings, termination) | ✅ `snprintf`/bounded builder throughout; renderer truncation tested |
| INT30-C / INT31-C (wrap, conversion) | ✅ overflow-checked parsing; `uint64_t` time arithmetic |
| FLP34-C (float→integer range) | ✅ fixed (F-10) |
| ERR33-C (check return values) | ✅ fixed (F-17) |
| ERR34-C (detect conversion errors) | ✅ fixed (F-10) |
| FIO45-C (TOCTOU on files) | ✅ fixed (F-14) |
| POS36-C (privilege revocation order) | ✅ fixed (F-08) |
| POS37-C (verify privilege relinquishment) | ✅ fixed (F-08) |
| MEM30-C / MEM31-C (use-after-free, leaks) | ✅ ASan clean; policy swap frees the old policy only after the pointer swap under the lock |
| FIO47-C (valid format strings) | ✅ enforced by compiler attributes (F-15) |

**MISRA C:2012** (spot check; this is not a MISRA-compliant code base, and needs no such claim for a hackathon):
- ✅ Rule 21.7 (`atoi`/`atof`/`atol` shall not be used) is now met.
- ✅ Dir 4.1 (minimise run-time failures) is backed by sanitizers and fuzzing.
- Deviations to document if the project is productised:
  - Rule 21.3: `malloc`, used only at start-up and on reload, never on the hot path.
  - Rule 17.1: `<stdarg.h>`, used only in the renderers.
  - Rule 21.6: `<stdio.h>`.
  - Rule 15.5: single exit point is not followed.
  - Use of `double` in the timing model.

**ISO/SAE 21434 / UN R155:**
- The threat table in `docs/ARCHITECTURE.md`, plus `SECURITY.md`, forms a TARA-style threat-to-control mapping (cf. ISO/SAE 21434 clause 15).
- The detection and response features address UN R155 Annex 5 threat categories:
  - spoofing of messages (identity, policy)
  - denial of service (rate, quotas)
  - manipulation of vehicle data and code (payload, timing)
  - loss of evidence (event integrity)
- Policy SHA-256 attestation and audited control commands support the R155 requirement for monitoring and forensic capability.

---

## 7. Verification evidence (reproducible)

All runs: gcc 14.2 and clang (Debian), in Docker, from a clean `build/`.

| Command | Result |
|---|---|
| `make host-test` | `3861 checks, 0 failures`; scenario: **0 false positives** in 22,437 normal-phase frames; every attack class detected |
| `make sanitize` (ASan + UBSan, `-fno-sanitize-recover`) | all three programs clean |
| `make fuzz` | `200000 cases, all invariants held` |
| `make fuzz-libfuzzer`, 45 s | 341,768 executions, 922 coverage edges, **0 crashes** |
| `make analyze` | `gcc -fanalyzer: clean`, `cppcheck: clean` |
| `make soak` (300 seeds) | 299 pass, 1 documented false positive (R-7; identical on the pre-review code) |
| `CC=clang make check` | identical results |
| QNX sources vs SDP-8.0 stub headers, gcc + clang, `-Wall -Wextra -Wformat=2 -Werror` (+ `-fanalyzer` on the daemon) | clean |
| QNX sources with real SDP 8.0 `qcc`, x86_64 + aarch64le, hardening flags on | clean (0 warnings) |
| `demo.sh` on QNX 8.0 (QEMU x86_64) | all attack classes blocked, brake_ecu 0 deadline misses |
| Decision-cost micro-benchmark, original vs hardened | 6.4–6.8 → 8.0–8.6 ns/frame on the worst case (every other frame a logged drop) |

**Important limit of this review:** the stub check proves the QNX code is consistent with the documented API signatures. It does not prove it builds against the real SDP headers or behaves correctly on target. That is R-1.

---

## 8. Change inventory

| File | Change |
|---|---|
| `core/qg_sha256.[ch]` | **new**: FIPS 180-4 SHA-256, hex parse/format, constant-time compare |
| `core/qg_policy.[ch]` | strict numbers; secure loader `qg_policy_load_file_ex` (fstat, permissions, size, NUL, pin); fail-closed parse; digest recorded |
| `core/qg_engine.[ch]` | coalesced events with repeat counts; first-event-per-reason; learn clamp; attestation and default-allow in snapshots and stats; format attributes |
| `qnx/qguardd.c` | strict CLI; `-H` / `-U` / `-g` / `-Q`; connection quotas; exact-length frames; latency-poisoning fix; checked returns; verified privilege drop |
| `qnx/qg_resmgr.c` | extended OCB (per-open snapshots, 32-handle cap); 0440 telemetry; confined and pinned reload; strict `learn`; audit log; log-safe echo; explicit thread priority |
| `qnx/qg_client.h`, `ecu_sim.c`, `qg_attack.c` | `setgroups` before `setuid`, verified; strict option parsing |
| `tests/test_core.c` | +6 security test groups (+73 checks) |
| `tests/test_fuzz.c` | **new**: standalone + libFuzzer robustness harness |
| `Makefile` | hardening flags, extra warnings, `sanitize` / `fuzz` / `fuzz-libfuzzer` / `analyze` / `check` targets, secure deploy |
| `.github/workflows/ci.yml` | **new**: gcc + clang tests, sanitizers, fuzz, analysis, soak, libFuzzer |
| `SECURITY.md` | **new**: trust boundaries, hardening, residual risks, disclosure |
| `scripts/demo.sh` | EXIT cleanup; live hardening step (refused reload); SHA-256 in the closing checklist |
| `README.md`, `docs/*` | updated numbers, a hardening section, new options, review links |
