# Final scientific assessment (2026-12-15, Claude)

Basis: in-project evidence, three in-project AI reviews and a fresh-context AI replay. None of these is human
peer review or independent human replication.

## What the lead paper contributes now
Title: *What Must a Runtime Security Monitor Capture?* Every number below is regenerated from raw records by
`journal/check_claims.py`.

1. **Theory, corrected and machine-checked (Theorem 2).**
   - Sufficiency: if every writer is captured and the handlers are correct, the mirror is exact.
   - Necessity is now stated with explicit witnesses, in two notions:
     - information-theoretic: no estimator can recover the field;
     - event-sourcing: a monitor that changes state only on captured events goes wrong.
   - The machine check (`exp/thm2`) finds:
     - missing `close`, `execve` or close-on-exec changes never yields a wrong name at a successful read;
     - a lone missing creator yields only *unknown*;
     - wrong names need an overwriting writer or two omissions.
     This explains the `repair` stale names, and it is new as far as we found.
2. **Method and tool, with an audited map.**
   - The requirement map is written from kernel semantics and audited against a call graph of Linux 6.18
     (`exp/kmap`).
   - The audit finds writers the map omits (io_uring, `ioctl`, `getsockopt`, fanotify read, the mount API,
     `pivot_root`, `setns`); the guarantee is stated relative to the map.
   - Map v2 turns them into handler or instrumentation gaps.
   - Ruleset sensitivity is reported: 66–78 calls for realistic rulesets.
3. **Validation against kernel ground truth and against capture-everything (pre-registered W5, GS, W6).**
   - With 67 calls the synthesized configuration gave the same reports as a 435-call capture at every open and
     every close in two runs.
   - There were two exceptions: the SCM_RIGHTS `/proc` race (which hits capture-everything too) and one UDP
     socket whose bind event lacks the assigned port. Both violate the handler premise and cannot be fixed by
     capture.
   - In 73,995 calls of 16 programs, the only out-of-map writer was `ioctl(FIOCLEX)`, 3 times, which is
     harmless by the model check.
   - **Container session (W7, runc, three sessions).** The session exercised `unshare`, `setns` (`runc exec`) and
     `pivot_root`.
     - All 2,615 opens agreed across E1, ES and ALL.
     - Close differences (0–4 per session) were confined to one new thread's first closes of inherited
       descriptors, and their direction varied: ALL was sometimes the wrong one.
     - This fits an initialization race, not capture. The committed exact-equality predictions are reported as
       refuted.
4. **Baselines.**
   - The Falco default has three capture gaps; the grid exercises only `unshare`.
   - `repair` lost every pipe.
   - The hand-fixed list's gaps are disclosed as known before `net` was written.
   - eAudit's list misses 2.0% of the descriptor writes in the traces, filtered to the map's calls. This is
     reported only as a list comparison, made symmetric.
5. **Cost.** COST3 used UDP, disclosed as chosen to stress `recvfrom`. COST4 has no UDP and nanosecond timing,
   with ALL as an upper reference. Result: ES costs what the default costs (533 vs 525 ms median Falco CPU, ±2%); capture-everything costs 44% more; zero drops. Correctness therefore comes at the default's price.
6. **Over time.** The tool runs on 11 releases and finds a persistent handler gap (`setpgid`).

## Honest size of the contribution
- **Kind of paper.** A method paper with a modest but now correct theory, an auditable map, and a validation that
  includes the decisive capture-everything comparison. The strongest new scientific content is the
  estimator-dependent necessity result and the evidence that a derived 67-call set is report-equivalent to full
  capture on these programs.
- **Residual weaknesses, stated in the paper:**
  - Live validation covers one monitor, one sandbox kernel, 16 author-chosen programs and one runc container setup.
  - The map's completeness rests on a lexical audit.
  - The naming model check is bounded at three steps.
  - No detection-rule effect was shown (excluded by the ethics boundary before disclosure).
  - Protocols are time-stamped locally and self-asserted.
  - The pipeline is AI-assisted.
  - One protocol deviation (the W6 join key) is recorded.

## Verification status
- The claim checker covers the earlier results and the new W6, census, ruleset and Theorem 2 claims.
- A fresh-context AI replay (not human) reproduced the earlier results and found one off-by-one, which is fixed.
- `verify.sh` passes with the pinned requirements.

## Venue and outlook
- **Venues.** IEEE TDSC or ACM TOPS are reasonable targets; Computers & Security is the safer fit.
- **Outcome.** A major revision is the most likely first decision. The most likely remaining requests are a
  second monitor and a container workload. Acceptance cannot be guaranteed or quantified honestly.

## Remaining actions only the author can take
- Disclosure clearance (D1/D2 and the configuration findings); then `\submissiontrue`.
- Byline and declarations; venue and fee confirmation.
- A human expert read and, ideally, a human replay.
- Optional: a KVM rerun of W6/W7 on a second kernel, and a second state-rebuilding monitor.
