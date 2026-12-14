# PREREG-COST2 — overhead of the minimal remedy (committed before any COST2 run)

- Question: the CPU cost of Falco under E8 (E4 + fcntl, creat) relative to E4 (repair + default rules) and
  E1 (default rules, default base set), and the workload wall time with no monitor.
- Design: event-heavy ordinary workload (workload.sh); 8 rounds in two counterbalanced 4×4 Latin squares
  over {none, E1, E4, E8}; one untimed warm-up. Measure: Falco utime+stime ticks (10 ms) during the
  workload, plus workload wall time.
- Analysis (estimation, no directional hypothesis): per-condition median and range of Falco CPU and wall
  time; paired per-round differences E8−E4 and E1−E8. No claim of equivalence. One kernel, one sandbox
  VM; these are not deployment costs.
