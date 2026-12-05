# Submission checklist (QNX Global Hackathon official rules)

Deadline: **December 15, 2026, 2:00 pm ET** (12:30 am IST, December 16). Submit a day early.

## Done in this repository

| Rule | Status |
|---|---|
| Working software that runs on QNX 8.0 (application on QEMU) | `qnx/` programs, `Makefile` (qcc, x86_64 and aarch64le) |
| Repository proves it genuinely builds for QNX 8.0, not just names it | QNX-only APIs throughout `qnx/`; `qcc -Vgcc_nto*` build; `/dev/qguard` resource manager |
| Open-source license, detectable by GitHub | `LICENSE` (MIT, standard text) |
| Build and run instructions with QNX version, target and toolchain | README, "Build and run" |
| Text description of features and functionality | `docs/DEVPOST_SUBMISSION.md` |
| Evidence of QNX use, with files and functions identified | README table "Where QNX is used"; the same table in the Devpost text |
| One category selected | Automotive & Mobility |
| English | yes |
| Original work, solely owned by you | written for you during the submission period; copyright line in `LICENSE` |
| Third-party integrations authorized | none used, beyond QNX SDP under its own licence |
| Optional: Best Codelab/Tutorial authored during the period | `docs/CODELAB.md` + `examples/codelab/tickstats.c` |

## You still need to do

1. [ ] Create a **new public GitHub repo** (e.g. `natrajexplore/qguard`), push these files, and confirm **MIT** shows in the About sidebar. Commit dates must fall within Nov 2 – Dec 15, 2026.
2. [ ] On your Ubuntu host: `source qnxsdp-env.sh && make && make check`. Fix anything `qcc` reports. The QNX layer was written against the SDP 8.0 documentation and syntax-checked against stub headers, but it has not yet been compiled with the real `qcc`. Watch especially the extended OCB in `qnx/qg_resmgr.c` and the hardening flags (`make HARDEN= HARDEN_LD=` disables them if the toolchain objects).
2a. [ ] After pushing, confirm the GitHub Actions **ci** workflow is green (tests, sanitizers, fuzzing, static analysis, soak).
2b. [ ] `qguard.zip` in the folder is a stale snapshot from before the security hardening. Regenerate it from the current tree or delete it (it is now git-ignored).
3. [ ] `mkqnximage --type=qemu --arch=x86_64 --build && mkqnximage --run`, then `make deploy TARGET=<ip>` and `sh demo.sh` on the target.
4. [ ] Fill in the "Results on QNX 8.0" table in the README with your measured numbers.
5. [ ] Record the video with `docs/VIDEO_SCRIPT.md` (under 3 min, shows QNX running, no copyrighted music) and upload it to YouTube as **Public**.
6. [ ] Optional bonus: publish `docs/CODELAB.md` (GitHub page, dev.to or Medium) and paste the URL in the codelab field.
7. [ ] Paste the Devpost text, pick the category, and add the repo and video URLs. **Submit** (don't just save a draft).
8. [ ] Join the QNX Discord early in case the SDP install or `qcc` needs help.
