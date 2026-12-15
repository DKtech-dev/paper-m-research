# PREREG-W4 — all descriptor kinds, stdio type and a pipe-aware remedy (committed before any W4 run)

Date: 2026-12-14. A second in-project AI review (not peer review) of W3 found five problems, and this round
addresses each:

| Problem in W3 | Change in W4 |
|---|---|
| Only filesystem descriptors were scored, which hid the pipes that E3, E4 and E8 do not capture | Every descriptor is scored |
| The census missed pipe and pipe2: its helper-following ignored `add_pipe` | Corrected in census_long2.py |
| Many errors were copies of the harness's own stdout log and /dev/null | Each error is attributed to inherited stdio or to the program |
| `/usr/local/bin` held sandbox wrapper scripts for tar and unzip | PATH=/usr/bin:/bin |
| The pipe/pipe2 parser in fdsim split at the first ']' | Fixed in fdsim3.py; the fixed model still reproduces all 60 W3 cells exactly |

## Design
- **Programs and pairing.** As W3: the same 15 programs, setup untraced, a clean environment, and four
  concurrent Falco instances observing the same executions.
- **Configurations:**
  - E1: shipped rules, default base set;
  - E4: shipped rules + repair;
  - E8: E4 + fcntl, creat;
  - E9: E8 + memfd_create, pipe, pipe2 — the descriptor calls the corrected census lists as uncaptured under
    repair with the shipped rules (43 syscalls).
- **Probes.** As W3, plus %fd.type. Dry runs confirm that the selected sets are unchanged by the probes.
- **Stdio conditions** (launch2.c):
  - STDIO=file: 1 and 2 are a regular file opened with open(), as in W3;
  - STDIO=pipe: 1 and 2 are a pipe drained to the log by a bookkeeping process, as a container runtime would
    provide.
  One run per condition.
- **Scoring** (score4.py):
  - Every successful close, by kernel kind: file, pipe, socket, other.
  - Files are compared by name, as before; other kinds by Falco's fd.type.
  - Each error is attributed to its kernel origin: inherited stdio (descending from the launcher's 0/1/2) or
    program.
  - Opens are scored as in W3.

## Predictions (PREDICTIONS_W4.json; from Falco-free dry traces in dry_traces/)

| Condition | Config | File errors (program-origin) / files | Pipe errors / pipes | Socket | Other | Malformed opens |
|---|---|---|---|---|---|---|
| file | E1 | 0 / 6,718 | 0 / 397 | 0/38 | 0/4 | 0 |
| file | E4 | 103 (33) / 6,718 | 397 / 397 | 0/38 | 4/4 | 6 |
| file | E8 | 0 | 397 / 397 | 0/38 | 4/4 | 0 |
| file | E9 | 0 | 0 / 397 | 0/38 | 4/4 | 0 |
| pipe | E1 | 0 / 6,568 | 0 / 528 | 0/38 | 0/4 | 0 |
| pipe | E4 | 40 (33) / 6,568 | 528 / 528 | 0/38 | 4/4 | 6 |
| pipe | E8 | 0 | 528 / 528 | 0/38 | 4/4 | 0 |
| pipe | E9 | 0 | 0 / 528 | 0/38 | 4/4 | 0 |

## Hypotheses
- **H1.** For every program, configuration and condition, the kind-level category predicted by fdsim3 equals
  the observed one for at least 99% of scored closes. Exactness is reported.
- **H2.** File errors under E4 are the same 33 program-origin errors in both stdio conditions. The stdio-origin
  errors fall from 70 (file) to 7 (pipe).
- **H3.** E9 has no file or pipe errors; E8 loses every pipe; E1 has no errors of any kind.
- **H4.** Counts equal the table within ±3 or ±5%, whichever is larger. git and gitlocal vary slightly.

## Validity
As W3: 0 drops in every instance, and every close and open joined.
