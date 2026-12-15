# PREREG-W6: sufficiency of the synthesized set against a capture-everything reference (committed before any W6 run)
Date: 2026-12-15. Answers AI review 3, issues 3 and 13: W5 compared ES with the kernel, but on the descriptors the
programs closed ES and the default coincide by design, and no capture-all reference was run.

## Configurations (same-run pairing: three Falco 0.45.2 instances observe the same executions)
- E1: default base set with shipped rules (73 calls).
- ES: synthesized set (67 calls; custom_set, no repair).
- ALL: every syscall event Falco knows (`base_syscalls.custom_set` = all 435 syscall event names from
  `falco --list-events`, plus `base_syscalls.all=true`); dry run in dry_ALL.log.
Rules and probes as in W5. Programs: the 16 W5 programs, stdio = pipe. Two runs: w6a, w6b.

## Join
Close-probe records are joined across instances by (evt.time, thread.tid, fd.num): evt.time is the kernel
timestamp of the same event. Compared value: (fd.name, fd.type), with fd.name compared as a full string,
including socket tuples. Records present in some instances only are reported as missing.

## Predictions
- P1 (sufficiency, the theorem's direct test): for every joined close, ES's (fd.name, fd.type) equals ALL's,
  except descriptors received through SCM_RIGHTS (the known /proc race in the handler). At most 20 such
  exceptions per run; any other disagreement refutes P1.
- P2: the same holds for E1 against ALL.
- P3 (exploratory, no prediction): socket names of unconnected UDP sockets, whose tuple libsinsp updates
  from recvfrom/sendto, which ES does not all capture. All disagreements are reported by socket kind.
- P4: zero drops in every instance. An instance with drops is reported, and its program results are excluded
  from P1 and P2.

## Out-of-map census (no Falco)
The same 16 programs run once under unfiltered `strace -f`. We count calls to writers that the kernel
call-graph audit (exp/kmap) found outside the map: ioctl (by command), getsockopt (by option), read on
fanotify descriptors, io_uring_*, the mount API, pivot_root, setns, mq_open, memfd_secret,
landlock_create_ruleset. No prediction; reported as found.
