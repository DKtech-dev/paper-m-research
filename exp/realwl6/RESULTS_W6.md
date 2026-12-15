# RESULTS-W6 (protocol: PREREG_W6.md, commit 52c63c9, before the runs)

## Deviation
The protocol joined records by (evt.time, tid, fd). Each Falco instance timestamps events independently, so no
record joined. The analysis instead joins the k-th close (or open) of each (thread, descriptor) in time order
within each instance (compare6.py). With this key every record joined (0 unmatched in both runs).

## Runs
w6a and w6b: 16 programs, all rc=0; E1, ES and ALL each recorded 7,340 closes and 8,745 opens per run; zero
drops in all six instances (P4 holds). ALL captured 435 syscalls (dry_ALL.log).

## P1 and P2 (sufficiency against capture-everything)
| run | joined closes | E1 vs ALL differ | ES vs ALL differ | E1 vs ES differ | opens differing |
|---|---|---|---|---|---|
| w6a | 7,340 | 7 | 9 | 8 | 0 |
| w6b | 7,340 | 6 | 6 | 4 | 0 |
- All differences except one per run are on fd 5 of `net`, the descriptor received through SCM_RIGHTS. They go
  both ways: ALL also reports some of these as unknown. This is the /proc race in the handler, the pre-registered
  exception (at most 20 per run). **P1 and P2 hold.**
- So the 67-call synthesized set reported the same name and type as a 435-call capture at every other close and
  every open in both runs.

## P3 (exploratory): the UDP receiver socket
One close per run differs between ES and ALL: the UDP socket u2, bound to port 0 and used only with recvfrom.
- ES reports `127.0.0.1:0`: the port requested at bind, because the bind event does not carry the port the
  kernel assigned.
- ALL reports `127.0.0.1:<sender>-><assigned>`: the assigned port, learned from recvfrom, plus the last
  datagram's sender.
- The kernel's state is the assigned local port with no peer, so neither report equals it.

The written value (the assigned port) is not in the writer's event. This is a failure of Theorem 2's premise
that handlers are F-correct, not a capture gap. Capturing recvfrom only recovers the port indirectly.

## Out-of-map census (unfiltered strace, no Falco; census6.py)
- 73,995 successful calls of 102 distinct syscalls in the 16 programs.
- Writers outside map v1 (as found by exp/kmap): only `ioctl(FIOCLEX)`, 3 calls.
- None of io_uring, getsockopt peer pidfd, fanotify read, the mount API, pivot_root, mq_open, memfd_secret or
  landlock appeared.
- FIOCLEX sets close-on-exec, which the Theorem 2 machine check shows cannot cause a wrong name at a successful
  read.
- Symmetric list comparison: eAudit's list contains observed calls that are not state writers for these fields
  (read, write, mmap, mprotect, rename, mkdir, …: provenance events). Our map contains observed writers that
  eAudit's list lacks: fcntl (690 calls, all commands), close_range 11, epoll_create1 6, openat2 1.
