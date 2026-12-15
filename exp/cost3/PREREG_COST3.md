# PREREG-COST3 — performance of the synthesized configuration (committed before any COST3 run)

- **Conditions:** no monitor; E1 (shipped rules, default base set); E4 (shipped rules + repair); ES (shipped rules +
  synthesized base set).
- **Workload** (workload.sh): five repetitions of the shell, build, git, text and fileops programs; 40,000 local
  UDP datagrams; 10,000 TCP messages; 10,000 shell redirections.
- **Design:** 8 rounds in two counterbalanced 4×4 Latin squares, after one untimed warm-up.
- **Measures:**
  - Falco utime+stime ticks during the workload (userspace monitor cost);
  - the workload's own user and system CPU from getrusage(RUSAGE_CHILDREN), which includes in-kernel probe work
    charged to the traced processes;
  - wall time;
  - Falco drop counts.
- **Expectations, stated for estimation, not as confirmatory tests:**
  - ES drops recvfrom and sendmmsg relative to E1, so on this recvfrom-heavy workload its Falco CPU should not
    exceed E1's;
  - E4 is cheapest.
- **Reporting:** medians, ranges and paired per-round differences, with no equivalence claim. One VM.
