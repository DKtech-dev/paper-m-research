# PREREG-W2 — out-of-sample test of the extended descriptor model (committed before any W2 run under Falco)

Date: 2026-12-14. Follows PREREG-W (c1b0824).

## Why
- In PREREG-W the committed model (fdsim.py) agreed with Falco on 100% of closes in 20 of 24 cells.
- H1 failed in 4 cells (git and archive under E3 and E4; agreement 0.939–0.987). All 32 disagreements per
  run had one cause: `openat(dirfd, name)` where the engine had no entry for `dirfd`, because `dirfd` came
  from `fcntl(F_DUPFD_CLOEXEC)`, which `repair` does not capture. Falco then printed `<UNKNOWN>name`.
- The post-hoc extension fdsim_v2.py models this and reproduces all 13,836 confirmatory closes of both
  PREREG-W runs. Because it was written after seeing those data, this test applies it, unchanged, to five
  new ordinary workloads it was not developed on.

## Design
- As PREREG-W: the same Falco build, configurations E0/E3/E4/E6, probe rule, launcher, scorer and
  validity rule.
- The scorer uses fdsim_v2 when `FDSIM=v2`.
- New workloads (`workloads2.sh`), written after the PREREG-W runs and not run under Falco before this
  commit:
  - fileops: cp -r, mv, ln -s, install, diff -r, du, find -exec, cmp;
  - perl: file I/O, system() and backticks with redirection, and a pipe open;
  - edit: sed -i, sort -o, tee, xargs, split, diff -u and patch;
  - makerec: a recursive make whose recipes redirect;
  - zip: zip, unzip, file and m4 with a here-string.
- Each workload directory exists before the first configuration: one untraced warm-up run before the Falco
  runs, so every configuration sees the same setup step.
- Two runs: r1 in order E0, E3, E4, E6; r2 in reverse order.

## Predictions (PREDICTIONS_REALWL2.json; from Falco-free dry traces in dry_traces2/; identical across two dry traces)
Non-correct closes of filesystem paths (stale + unknown) / confirmatory closes:

| Workload | E0 | E3 | E4 | E6 |
|---|---|---|---|---|
| fileops | 0/238 | 70/238 | 45/238 | 0/238 |
| perl | 0/81 | 19/81 | 10/81 | 0/81 |
| edit | 0/189 | 40/189 | 9/189 | 0/189 |
| makerec | 0/106 | 30/106 | 22/106 | 0/106 |
| zip | 0/134 | 33/134 | 14/134 | 0/134 |

## Hypotheses
- **H1′ (primary).** In every cell, fdsim_v2's per-close category equals Falco's observed category for at
  least 99% of confirmatory closes. We also report whether agreement is exact.
- **H2′.** Observed non-correct counts equal the table within ±3 or ±5% of confirmatory closes, whichever
  is larger.
- **H3′.** In every workload E3 and E4 exceed E0 in non-correct closes; E6 equals E0.
- **H4′ (comparison).** The pre-registered model fdsim.py (v1) has lower agreement than v2 exactly in the
  cells where the dirfd mechanism acts (fileops, makerec and zip under E3/E4), and equal agreement
  elsewhere.
