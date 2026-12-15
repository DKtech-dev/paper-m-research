# PREREG-COST4 (committed before any COST4 run)
Answers AI review 3, issue 8: COST3's workload was UDP-heavy, so ES's saving came from not capturing recvfrom.
- Conditions: none, E1, ES, ALL (capture everything, as in W6). Rules: shipped + harness rules.
- Workload: the COST2 workload (shell, text, build, archive and git programs, 20 repetitions, and 15,000 shell
  redirections); no UDP.
- Design: 8 rounds in two counterbalanced 4x4 Latin squares, one untimed warm-up, as COST3.
- Measure: Falco on-CPU time in nanoseconds (sum of /proc/<pid>/task/*/schedstat field 1 over Falco's threads,
  before and after the workload); workload user/system/wall time from rusage; drops.
- Predictions: (1) ES within ±10% of E1 in median Falco CPU (the calls ES drops are rare in this workload);
  (2) ALL above both E1 and ES in every round; (3) zero drops for E1 and ES. ALL may drop; drops are reported.
