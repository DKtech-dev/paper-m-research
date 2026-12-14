# PREREG-COST2 results (sandbox kernel 6.18, Falco 0.45.2; 8 rounds, two counterbalanced Latin squares)

Falco CPU (utime+stime, 10 ms ticks) during the workload; workload wall time in seconds (cost2.tsv).

| Condition | CPU ticks median (range) | Wall s median (range) |
|---|---|---|
| none | – | 6.64 (6.21–7.27) |
| E1 default rules, default base | 73.0 (70–78) | 7.04 (6.86–7.30) |
| E4 default rules + repair | 66.5 (61–73) | 6.81 (6.46–7.24) |
| E8 = E4 + fcntl, creat | 73.5 (66–79) | 7.12 (6.55–7.58) |

Paired per-round differences in CPU ticks:
- E8 − E4 = [18, 0, 1, 10, 3, 2, 4, 1], median 2.5;
- E1 − E8 = [−7, 5, 4, −7, 6, −1, 0, 12], median 2.0.

Reading (estimation only):
- On this event-heavy ordinary workload, `repair` saved about 9% of Falco's CPU relative to the default
  (median 66.5 vs 73 ticks).
- E8 costs about what the default costs.
- Wall-time differences are within the run-to-run range of the no-monitor condition.
- One VM, one workload mix, 8 rounds; not a deployment cost and no equivalence claim.
