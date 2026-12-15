# RESULTS-COST4 (protocol PREREG_COST4.md, commit 7568eea, before the runs)
Eight rounds; zero drops in all 24 monitored cells (ALL included).
| condition | Falco on-CPU, median (ms) | workload system time, median (s) | wall, median (s) |
|---|---|---|---|
| none | – | 1.48 | 5.66 |
| E1 | 524.7 | 1.63 | 5.68 |
| ES | 533.2 | 1.65 | 5.73 |
| ALL | 757.2 | 1.81 | 6.04 |
- (1) holds: ES/E1 median ratio 1.016 (within ±10%); ES-E1 per round median −9.7 ms, ES lower in 5 of 8 rounds.
- (2) holds: ALL above E1 and above ES in all 8 rounds (+44% over E1 at the median).
- (3) holds: zero drops for E1 and ES (and ALL).
Conclusion: without UDP, the synthesized set costs the same as the default; COST3's saving came from the
recvfrom-heavy workload, as the protocol disclosed. Capturing everything costs about 44% more Falco CPU.
