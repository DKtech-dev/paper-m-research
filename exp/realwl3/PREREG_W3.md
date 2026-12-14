# PREREG-W3 — clean, same-run-paired replication of the real-program study (committed before any W3 run)

Date: 2026-12-14. Motivation: an in-project AI review (not peer review) found that the PREREG-W/W2 numbers
include each workload's setup step (`rm -rf` of the previous tree, run inside the traced session). In this
sandbox `rm` also resolves to a bash wrapper belonging to the AI tooling. The setup step accounts for 56% of E4
and 38% of E3 errors there. W3 removes both and strengthens the design. The earlier results are kept and
reported as such.

## Design changes
- **Setup outside the measurement.** Every program has an untraced `prepare` step (workloads3.sh). Only `run` is
  traced and probed. The run uses a clean environment (`env -i`, PATH=/usr/local/bin:/usr/bin:/bin), so no
  tooling wrapper is involved.
- **Same-run pairing.** Four Falco 0.45.2 instances observe the same executions concurrently:
  - E1 (shipped default rules, default base set), the realistic default;
  - E3 (`repair`);
  - E4 (shipped rules + `repair`), the realistic repair deployment;
  - E8 (E4 + fcntl, creat).
  A plumbing pilot on a trivial command (runs/pilot) had 0 drops in all four.
- **Opens as well as closes.** A second probe reports `fd.name` at every open/openat/openat2, the events on
  which shipped rules read `fd.name`. Both probes name only calls already captured in all four configurations
  (dry runs in dry/; E1 selects 73 syscalls, E3 23, E4 38, E8 40).
- **Programs.**
  - Programs 1–11: the PREREG-W/W2 programs with their setup moved out.
  - Programs 12–15 exercise third-party code paths through standard commands: `python -m venv` (ensurepip),
    `python -m zipapp`, `python -m compileall` over a copy of pip's sources, and git local
    clone/gc/fsck/archive.
  - Before any run, pip wheel was replaced by zipapp because this host's setuptools cannot build wheels.
- **Model.** fdsim3 = fdsim_v2's rules (unchanged since PREREG-W2) plus an open-name prediction: `malformed`
  for directory-relative opens whose dirfd the engine does not know.
- **Baselines.** A: always correct. B: correct iff the call that last bound the descriptor was captured.
- **Counterfactual.** The ABSTAIN variant models a parser fix suggested by Theorem 1, reporting unknown instead
  of a stale or malformed name. It is descriptive and cannot be measured without patching libsinsp.
- **Runs.** Two runs (r1, r2) over all 15 programs.

## Predictions (PREDICTIONS_W3.json; Falco-free dry traces in dry_traces_gz/, rep 1)
Closes are given as stale+unknown. Opens are the number of malformed names at open, E1/E3/E4/E8.

| Program | confirmatory closes | E1 | E3 | E4 | E8 | malformed opens |
|---|---|---|---|---|---|---|
| build | 468 | 0+0 | 0+4 | 0+0 | 0+0 | 0/0/0/0 |
| git | 343 | 0+0 | 3+9 | 2+1 | 0+0 | 0/0/0/0 |
| shell | 157 | 0+0 | 3+65 | 0+59 | 0+0 | 0/0/0/0 |
| archive | 98 | 0+0 | 2+6 | 0+1 | 0+0 | 0/0/0/0 |
| python | 134 | 0+0 | 1+3 | 0+1 | 0+0 | 0/0/0/0 |
| text | 73 | 0+0 | 8+9 | 0+0 | 0+0 | 0/0/0/0 |
| fileops | 148 | 0+0 | 10+22 | 6+14 | 0+0 | 0/6/6/0 |
| perl | 45 | 0+0 | 0+5 | 0+2 | 0+0 | 0/0/0/0 |
| edit | 141 | 0+0 | 7+15 | 0+1 | 0+0 | 0/0/0/0 |
| makerec | 56 | 0+0 | 0+11 | 0+5 | 0+0 | 0/0/0/0 |
| zip | 66 | 0+0 | 1+5 | 0+0 | 0+0 | 0/0/0/0 |
| venv | 2809 | 0+0 | 6+13 | 0+11 | 0+0 | 0/0/0/0 |
| zipapp | 181 | 0+0 | 0+2 | 0+0 | 0+0 | 0/0/0/0 |
| compileall | 1175 | 0+0 | 0+1 | 0+0 | 0+0 | 0/0/0/0 |
| gitlocal | 800 | 0+0 | 1+4 | 0+0 | 0+0 | 0/0/0/0 |

git and gitlocal differ slightly between the two dry repetitions. The rest are identical.

## Hypotheses
- **H1.** Per program and configuration, fdsim3's close category equals Falco's for at least 99% of
  confirmatory closes, and its open prediction matches for at least 99% of filesystem opens. Exactness is
  also reported.
- **H2.** E1 and E8 misname no confirmatory close and no open in any program.
- **H3.** Non-correct counts per cell equal the table within ±3 or ±5% of confirmatory closes, whichever is
  larger. For git and gitlocal, the ±3 tolerance applies to each repetition.
- **H4.** fdsim3 agrees with Falco at least as often as baselines A and B in every E3/E4 cell, and strictly
  more often in at least one E4 cell.

## Validity
Each instance must report 0 drops, and every traced close must be joined in every configuration. An invalid
run is repeated once with PAUSE=10; every attempt is kept.

## Reporting
- Stale and unknown are reported separately, per program, along with pooled rates.
- The E1-vs-E4 pairing is reported per close.
- PREREG-W/W2 numbers are kept but labelled as including the setup step.
