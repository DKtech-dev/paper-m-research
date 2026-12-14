# PREREG-W3 results — clean, same-run-paired real-program study (runs r1, r2; sandbox kernel 6.18.44)

Pre-registration: PREREG_W3.md (a25a335), committed before any W3 run. Four Falco 0.45.2 instances (E1, E3, E4,
E8) observed the same executions. Every run was valid: 0 drops in every instance, and every traced close and
open was joined in every configuration (closes about 7,211 and opens about 8,735 per run). Scores are in
runs/r*/score3.json (`python3 -I score3.py runs/r1`).

## Misnamed descriptors (run 1; run 2 identical except git/gitlocal denominators)
Closes are given as stale+unknown over confirmatory closes; open is the number of malformed names at open.

| Program | E1 | E3 | E4 | E8 | open E3/E4 |
|---|---|---|---|---|---|
| build | 0/468 | 0+4 | 0 | 0 | 0/0 |
| git | 0/364 | 3+9 | 2+1 | 0 | 0/0 |
| shell | 0/157 | 3+65 | 0+59 | 0 | 0/0 |
| archive | 0/98 | 2+6 | 0+1 | 0 | 0/0 |
| python | 0/134 | 1+3 | 0+1 | 0 | 0/0 |
| text | 0/73 | 8+9 | 0 | 0 | 0/0 |
| fileops | 0/148 | 10+22 | 6+14 | 0 | 6/6 |
| perl | 0/45 | 0+5 | 0+2 | 0 | 0/0 |
| edit | 0/141 | 7+15 | 0+1 | 0 | 0/0 |
| makerec | 0/56 | 0+11 | 0+5 | 0 | 0/0 |
| zip | 0/66 | 1+5 | 0 | 0 | 0/0 |
| venv | 0/2,809 | 6+13 | 0+11 | 0 | 0/0 |
| zipapp | 0/181 | 0+2 | 0 | 0 | 0/0 |
| compileall | 0/1,175 | 0+1 | 0 | 0 | 0/0 |
| gitlocal | 0/806 | 1+4 | 0 | 0 | 0/0 |
| **total** | **0/6,721** | **42+174 = 216 (3.21%)** | **8+95 = 103 (1.53%)** | **0** | **6/6** |

## Hypotheses
- H1: MET.
  - fdsim3's close category equals Falco's in all 60 cells of each run (exact, 6,721/6,721 per configuration).
  - Its open prediction is exact in all cells.
- H2: MET. E1 and E8 misnamed no confirmatory close and no open.
- H3: MET. Every cell's count equals PREDICTIONS_W3.json.
- H4: MET. The model is never below either baseline in any E3/E4 cell, and strictly above both in 2 E4 cells
  (git, fileops).
  - Baseline B ("lost iff the descriptor was last bound by an uncaptured call") reaches 6,713/6,721 under E4
    and 6,677 under E3.
  - Most of the effect is therefore this simple rule; the model adds the stale-name and directory-relative
    cases.

## Pairing (per close, same execution)
E1|E4 over 6,721 closes:
- correct|correct 6,618;
- correct|stale 8;
- correct|unknown 95;
- no close was correct only under E4.

## Attribution under E4 (descriptive)
Of 103 errors:
- 94 come from uncaptured fcntl(F_DUPFD / F_DUPFD_CLOEXEC);
- 6 come from directory-relative opens on unknown directory fds (fts in find/du/cp);
- 2 are stale after a captured dup2 from an unknown source;
- 1 comes from creat.

Counterfactual replays (model): E4+fcntl leaves 0 stale, 1 unknown and 0 malformed opens; E4+creat leaves 102;
E4+fcntl+creat (= E8, also measured) leaves 0.

## Abstain counterfactual (model; parser fix suggested by Theorem 1)
- Reporting "unknown" whenever the engine lacks the source would turn every E4 stale or malformed name into
  an explicit unknown (stale 8 to 0).
- Under E3, 36 stale names would remain: there an uncaptured dup2 leaves no trace that the engine could act on.

## Relation to PREREG-W/W2
- Those runs traced each workload's setup step (`rm -rf` of the previous tree, through a tooling wrapper), which
  produced most of their errors under E4.
- W3 supersedes their rates. Their model findings (the directory-relative mechanism, discovered in W and
  confirmed in W2) stand and are confirmed again here.
