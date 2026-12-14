# PREREG-E8 — minimal descriptor remedy for the realistic repair configuration (before any E8 run)

Date: 2026-12-14. After PREREG-W and PREREG-W2.

## Basis
- A descriptive attribution (attribute.py, not pre-registered) was run on PREREG-W r1 under E4, which is
  `repair` with the shipped default rules.
- 205 of 206 non-correct closes trace back to uncaptured `fcntl` duplication:
  - 149 directly: F_DUPFD in bash's descriptor saving, and F_DUPFD_CLOEXEC in fts/coreutils;
  - 24 through a captured `dup2` whose source came from `fcntl`;
  - 32 through `openat` relative to a directory fd that came from `fcntl`.
- The remaining 1 comes from `creat`.

## Configuration
E8 = E4 + `base_syscalls.custom_set = [fcntl, creat]` (options in remedy_E8_opts.txt). The dry run
(dry/dry_E8.log) selects 40 syscalls: E4's 38 plus exactly fcntl and creat (capture_E8.json).

## Prediction (fdsim_v2 on the committed dry traces; PREDICTIONS_E8.json)
- 0 non-correct confirmatory closes in all 11 workloads (PREREG-W's 6 and PREREG-W2's 5); per-close
  agreement 100%.
- Two runs, each with all 11 workloads, under the same runner, probe, scorer (FDSIM=v2) and validity
  rule.
- Not addressed by E8 (stated in advance): identity after setreuid/setregid and capabilities after
  `unshare`, which need further syscalls (the census lists them); cost is not measured here.
