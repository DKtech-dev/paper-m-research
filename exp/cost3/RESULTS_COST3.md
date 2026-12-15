# PREREG-COST3 results (472b42d committed before the runs; 8 rounds, two counterbalanced Latin squares; 0 drops in all 24 monitored runs)

| Condition | Falco CPU ticks, median (range) | Workload user s (median) | Workload sys s (median) | Wall s (median) |
|---|---|---|---|---|
| none | – | 1.28 | 0.46 | 1.64 |
| E1 default | 22 (18–25) | 1.28 | 0.56 | 1.71 |
| E4 repair+rules | 18.5 (17–22) | 1.26 | 0.53 | 1.65 |
| ES synthesized | 19 (17–20) | 1.27 | 0.49 | 1.65 |

Paired per-round differences:
- ES − E1: Falco ticks −2, −5, −3, −1, −4, −6, 0, −3 (median −3; lower in 7 of 8 rounds). Workload sys median −0.06 s.
- ES − E4: Falco ticks median +1. Workload sys median −0.035 s.
- E1 − E4: Falco ticks median +4.

Reading (estimation only):
- On this mixed, recvfrom-heavy workload the synthesized configuration costs about what repair costs.
- It costs less than the default, in both Falco's CPU and the workload's system time, which includes probe work
  charged to the traced processes.
- Its correctness equals or exceeds the default's (W5, GS).

Limits: a short workload (about 1.7 s), 10 ms timer resolution and one VM. Sub-tick differences cannot be
resolved, and there is no equivalence claim.
