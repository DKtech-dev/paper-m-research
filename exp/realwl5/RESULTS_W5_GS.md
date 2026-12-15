# PREREG-W5 / PREREG-GS results (cbd2b6f committed before the runs; sandbox kernel 6.18.44)

## W5 (16 programs; pipe stdio; E1, E4, E9, ES observing the same executions)
Valid: 0 drops in all instances, and every close and open joined.

| Config | Model agreement | Files | Pipes | Sockets | Other | Malformed opens |
|---|---|---|---|---|---|---|
| E1 default | 7,220/7,226 | 6/6,645 | 0/528 | 0/47 | 0/6 | 0 |
| E4 repair+rules | 7,226/7,226 | 60 | 528 | 3 | 6 | 6 |
| E9 hand-fixed | 7,226/7,226 | 20 | 0 | 3 | 6 | 0 |
| ES synthesized | 7,220/7,226 | 6 | 0 | 0 | 0 | 0 |

- H1 MET (≥99%). Agreement was not exact for E1 and ES: 6 disagreements each, all in `net`.
- H2 MET up to a measured handler race.
  - The 6 file errors under E1 and under ES are descriptors received through SCM_RIGHTS that Falco reported
    as unknown, although recvmsg was captured.
  - libsinsp resolves passed descriptors by reading /proc when it processes the event
    (process_recvmsg_ancillary_data_fds). The program had already closed them, so the outcome depends on timing.
  - Per close, E1 and ES differ on which ones: 5 only under E1, 5 only under ES, 1 under both.
  - This is a handler weakness that no capture configuration can fix.
- H3 MET for E4/E9 (exact). E1/ES differ from the prediction by 6 (within tolerance).
- E9, the hand-fixed set, misses recvmsg (all 20 passed descriptors lost), socketpair/accept (3 sockets) and
  epoll_create1 (6 other). ES captures them, as the synthesis requires.

## GS (identity grid under ES)
- All 8,964 per-view identity values equal the pre-registered E2 predictions.
- All 36 class totals match. Capabilities after unshare: 0/20 (E1: 20/20).
- 0 drops; 9,144 markers.
- As predicted, the −1 reconstruction defect remains (408/540).
