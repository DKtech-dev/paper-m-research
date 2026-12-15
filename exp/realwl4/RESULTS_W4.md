# PREREG-W4 results (98e8ee7 committed before the runs; sandbox kernel 6.18.44; one run per stdio condition)

Every run was valid: 0 drops in all four concurrent instances, and every close and open joined. Scores are in
runs/{file,pipe}/score4.json.

## Scored closes, all kinds (errors = unknown + stale)

| Stdio | Config | Agreement (model vs Falco) | File errors (program / stdio) / files | Pipe errors (stale) / pipes | Socket | Other (epoll) | Malformed opens |
|---|---|---|---|---|---|---|---|
| file | E1 | 7,137/7,137 | 0 / 6,698 | 0 / 397 | 0/38 | 0/4 | 0 |
| file | E4 | 7,137/7,137 | 103 (33 / 70) | 397 (57) | 0 | 4 | 6 |
| file | E8 | 7,137/7,137 | 0 | 397 (57) | 0 | 4 | 0 |
| file | E9 | 7,137/7,137 | 0 | 0 | 0 | 4 | 0 |
| pipe | E1 | 7,147/7,147 | 0 / 6,577 | 0 / 528 | 0/38 | 0/4 | 0 |
| pipe | E4 | 7,147/7,147 | 40 (33 / 7) | 528 (36) | 0 | 4 | 6 |
| pipe | E8 | 7,147/7,147 | 0 | 528 (88) | 0 | 4 | 0 |
| pipe | E9 | 7,147/7,147 | 0 | 0 | 0 | 4 | 0 |

## Hypotheses
- H1: MET (exact in every program, configuration and condition).
- H2: MET. There are 33 program-origin file errors under E4 in both conditions. Stdio-origin errors fall from
  70 (file) to 7 (pipe): with pipe stdio, the shell's saved copies of stdout become pipe errors instead.
- H3: MET. E1 has no errors of any kind; E8 loses every pipe; E9 has no file or pipe errors.
- H4: MET. All counts equal PREDICTIONS_W4.json, and git/gitlocal vary within tolerance.

## Correction to the pre-registration
PREREG_W4.md describes E9 as "the descriptor calls the corrected census lists as uncaptured". That is
inaccurate. The corrected census also lists epoll_create/epoll_create1, eventfd*, signalfd*, timerfd_create,
inotify_init*, accept*, socketpair and others under repair with the shipped rules. E9 adds only fcntl, creat,
memfd_create, pipe and pipe2. The 4 remaining errors are epoll_create1 descriptors (python, venv). The principled
remedy is the whole census list, not a hand-picked subset.

## Reading
Under repair with the shipped rules (E4), the engine:
- loses every pipe (100%), some with stale file names;
- misnames 33 of about 6,600 program-created files (0.5%), concentrated in directory walkers (find/du) and
  saved descriptors;
- builds 6 malformed names at open;
- misreports inherited stdio whenever a shell saves and restores descriptors. How often this affects files
  depends on whether stdio is a file or a pipe.

E1 is correct for every descriptor kind.
