# PREREG-W, PREREG-W2 and PREREG-E8 results — descriptor names on ordinary real workloads

Sandbox kernel 6.18.44, Falco 0.45.2 / libs 0.26.1, modern eBPF. Ground truth: strace -y at every close.
Probe: Falco's fd.name at every successful close in the workload session.
Confirmatory closes: those whose kernel object is a filesystem path. Every run had 0 drops, and every
successful strace close was joined to exactly one probe alert (scores: runs/*/*/score*.json).

## Non-correct fd.name at close (stale + unknown) / confirmatory closes

| Workload | E0 | E3 repair | E4 repair+default rules | E6 census | E8 E4+fcntl,creat |
|---|---|---|---|---|---|
| build | 0/538 | 37/541 | 29/541 | 0/541 | 0/541 |
| git | 0/431 | 89/462 | 78/488 | 0/488 | 0/486 |
| shell | 0/203 | 86/205 | 67/205 | 0/205 | 0/205 |
| archive | 0/216 | 50/224 | 15/224 | 0/224 | 0/224 |
| python | 0/168 | 18/170 | 9/170 | 0/170 | 0/170 |
| text | 0/107 | 31/109 | 8/109 | 0/109 | 0/109 |
| fileops (W2) | 0/238 | 70/238 | 45/238 | 0/238 | 0/238 |
| perl (W2) | 0/81 | 19/81 | 10/81 | 0/81 | 0/81 |
| edit (W2) | 0/189 | 40/189 | 9/189 | 0/189 | 0/189 |
| makerec (W2) | 0/106 | 30/106 | 22/106 | 0/106 | 0/106 |
| zip (W2) | 0/134 | 33/134 | 14/134 | 0/134 | 0/134 |

Run 1 is shown. Run 2, in reverse configuration order, gave identical non-correct counts in every cell.
The git workload's number of confirmatory closes varies slightly between runs.

## Hypotheses
- PREREG-W H1 (pre-registered model fdsim.py, at least 99% per-close agreement in every cell): MET in 20 of 24
  cells (100% agreement); FAILED in 4 cells, git and archive under E3/E4 (0.939–0.987).
  - All disagreements come from one unmodelled mechanism: openat(dirfd) where the dirfd came from an
    uncaptured fcntl(F_DUPFD_CLOEXEC); Falco prints `<UNKNOWN>name`.
  - All disagreements go in one direction: more errors than predicted.
- PREREG-W H2 (counts from Falco-free traces): MET in 20 cells; the same 4 cells exceed it by 3–28.
- PREREG-W H3 (E3 and E4 exceed E0; E6 equals E0): MET in all 6 workloads.
- PREREG-W2 (fdsim_v2, written after PREREG-W, on 5 new workloads):
  - H1′: MET, with exact agreement in all 40 cells (2 runs).
  - H2′: MET; counts equal the predictions exactly.
  - H3′: MET.
  - H4′: MET. v1 is lower exactly in fileops, makerec and zip under E3/E4 (226/238, 105/106, 131/134).
- PREREG-E8: MET. 0 non-correct closes in all 22 cells (11 workloads × 2 runs), as predicted.

## Attribution (descriptive; attribute.py), PREREG-W r1, six workloads
- E3: 112 fcntl(F_DUPFD) uncaptured; 96 dup2 uncaptured; 37 fcntl(F_DUPFD_CLOEXEC) uncaptured;
  33 stale after an uncaptured dup2; 32 openat relative to an unknown dirfd; 1 creat uncaptured.
- E4: 112 fcntl(F_DUPFD); 37 fcntl(F_DUPFD_CLOEXEC); 32 openat relative to an unknown dirfd;
  24 stale after a captured dup2 from an fcntl-created fd; 1 creat.
- Hence E8.

## Deviations
- The sandbox PATH contained an rm wrapper used by the session tooling; it appears in the traces in every
  configuration alike.
- In PREREG-W r1 the workload directories did not yet exist when E0 ran, so E0's git/archive/build runs
  had fewer setup closes. r2 and all W2 runs had existing directories.
- fdsim_v2 is post hoc for PREREG-W and pre-registered for W2 and E8.

## Correction (2026-12-14)
PREREG_REALWL2.md, background section, says the post-hoc fdsim_v2 reproduces "all 13,836 confirmatory closes" of both PREREG-W runs. The correct total, recomputed by journal/check_claims.py, is 13,796; it was a hand-summation error, and agreement is 13,796/13,796. Under PREREG-W H1, 20 of 24 cells meet the 99% threshold and 18 agree exactly: build under E3 and E4 has one disagreement each, from the same dirfd mechanism.
