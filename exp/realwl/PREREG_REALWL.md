# PREREG-W — descriptor names on ordinary real workloads (committed before any workload ran under Falco)

Date: 2026-12-14. Defensive telemetry correctness only: benign, offline workloads that change only their own
descriptors. No detection or evasion measurement.

## Question
The synthetic descriptor classes (F1–F5) and the shell test (R0–R2) showed that documented configurations
change Falco's `fd.name`. Does this occur in ordinary programs, how often, and can it be predicted for
every descriptor from the program's own kernel trace?

## Design
- Falco 0.45.2 / libs 0.26.1, modern eBPF, kernel 6.18.44 (cloud sandbox, memlock shim as before).
- Configurations E0, E3, E4 and E6, exactly as in PREREG-C. A probe rule (`close_rule.yaml`) names only
  `close`, which all four already capture. Dry runs (`dry/`) confirm that the selected sets equal
  `capture_E*.json`.
- Workloads (`workloads.sh`), fixed before any measurement, all ordinary and offline:
  - build: make + gcc -pipe on six C files;
  - git: init, add, commit, branch, diff, log, status;
  - shell: an administrator-style bash script with `while read … < file` loops, a grouped command, a
    here-document, a pipeline, a subshell and `exec 3<`;
  - archive: tar, gzip, sha256sum, extract and verify;
  - python: file I/O, `subprocess.run(stdout=file)`, a temporary file with rename, and `sh -c` with
    redirection;
  - text: awk/grep/sed/paste/sort/cut/tr with `<` and `>` redirection.
- Each workload runs as `setsid strace -f -y … launch <log> bash workloads.sh <dir> <name>`.
  - `launch` (launch.c) closes every inherited descriptor with close() and reopens 0/1/2 with open(). Both
    calls are captured in all configurations, so no engine entry predates the workload.
  - strace's `-y` decoration gives the kernel's path for every descriptor at every close (ground truth).
- Probe: Falco's `fd.name` at every successful `close` in the strace session.
  - Join key: (thread id, fd, k-th close of that fd in that thread).
- Runs: two per configuration (r1 in order E0, E3, E4, E6; r2 in reverse order).

## Model (fdsim.py, committed here)
- fdsim.py replays the run's own strace trace through a model of libsinsp 0.26.1's descriptor table.
- Only syscalls in the configuration's capture set are applied. The handler semantics are cited in the
  file header.
- For every close it predicts one category:
  - `correct`: the entry names the closed object;
  - `stale`: an entry naming another object;
  - `unknown`: no entry.

## Hypotheses
- **H1 (per-close mechanism, primary).** In every configuration × workload cell (24 per run), the observed
  category equals the predicted category for at least 99% of confirmatory closes.
  - Confirmatory closes: the kernel object is a filesystem path, excluding the launcher's bookkeeping.
  - Normalization rule: in score_realwl.py.
- **H2 (counts from Falco-free traces).** The numbers of non-correct closes in each cell equal those
  predicted from Falco-free dry traces (PREDICTIONS_REALWL.json; dry traces in dry_traces/), within ±3 or
  ±5% of the cell's confirmatory closes, whichever is larger. Non-correct closes of filesystem paths:

| Workload | E0 | E3 | E4 | E6 | confirmatory |
|---|---|---|---|---|---|
| build | 0 | 36 | 28 | 0 | 541 |
| git | 0 | 61 | 50 | 0 | 488 |
| shell | 0 | 86 | 67 | 0 | 205 |
| archive | 0 | 47 | 12 | 0 | 224 |
| python | 0 | 18 | 9 | 0 | 170 |
| text | 0 | 31 | 8 | 0 | 109 |

- **H3 (direction).** In every workload, E3 and E4 have more non-correct closes than E0. E6 has the same
  number as E0.

## Validity
- A configuration run is valid only if Falco's shutdown summary reports 0 drops and every successful strace
  close is joined to a probe alert.
- An invalid run is repeated once with `PAUSE=10`; every attempt is kept.

## Analysis
- Reported per cell: the confusion matrix (predicted → observed), agreement rate, non-correct counts, and
  exact agreement of stale names with the predicted stale object (secondary).
- Disagreements are listed individually and explained if possible. No model change after seeing outcomes
  is used for confirmatory claims.

## Disclosed before running
- The plumbing pilot ran under E0 on a trivial command (`cat /etc/hostname` variants), not on the workloads:
  26/26 closes joined, 23/23 agreed. After the pilot the rule's output gained `proc.pid`, for /proc/self
  normalization, and the pilot was repeated.
- fdsim.py was developed against Falco-free strace traces of these workloads.
  - Two simulator bugs were fixed before this commit: inherited-descriptor handling (solved by the
    launcher) and children that run before the parent's clone return.
  - No Falco output for any workload has been seen.
