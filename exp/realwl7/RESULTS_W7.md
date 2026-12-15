# RESULTS-W7 (protocol PREREG_W7.md, commit d448c3e, before the runs)

## Deviations
- w7a: the nested pivot_root step failed (`pivot_root` is in /usr/sbin, not on the container PATH); fixed for w7b.
- w7b: the step ran, but the non-recursive bind of / omitted the /usr and /work submounts, so the program
  under the new root did not run; fixed (`--rbind`) for w7c, where it ran.
- The protocol specified one session; three were run (w7a–w7c) because of these fixes. All are reported.

## Runs
Every session ran under runc 1.5.3: the six programs, `unshare -m -n` + text, `runc exec` (setns) + fileops, and
from w7c also the nested pivot_root + shell. Zero drops in all nine instances; equal probe counts within each run.
| run | joined closes | joined opens | ES≠ALL | E1≠ALL | E1≠ES | opens differing |
|---|---|---|---|---|---|---|
| w7a | 1,350 | 845 | 2 | 2 | 4 | 0 |
| w7b | 1,345 | 840 | 0 | 2 | 2 | 0 |
| w7c | 1,532 | 930 | 4 | 4 | 0 | 0 |

## P1, P2: refuted as stated (exact equality), with a consistent pattern
- Every difference, in every run and every pair, is at the first close of a descriptor that one container
  process inherited at creation. Each run involves one thread (w7a 19531, w7b 19956, w7c 20378).
- The direction varies:
  - in w7a, E1 named fd 1 `/work/text.log` while ALL reported a pipe;
  - in w7c, ALL named fd 1 `/work/unshare_text.log` while E1 and ES reported a pipe.
- ALL captures a superset of the other two sets, so a capture-induced error would make the smaller set wrong and
  ALL right. Here ALL is sometimes the wrong one. The pattern therefore fits a nondeterministic initialization of
  a new thread's descriptor table (lazy /proc reading, as for SCM_RIGHTS), not configuration. We did not trace
  the mechanism further.
- Every open (2,615) agreed across all three configurations in all runs.
- The calls on which ES and the default differ (unshare, setns) and pivot_root (no event in any configuration)
  were all exercised. Neither made E1 and ES differ systematically: E1 = ES on every record of w7c.
