# PREREG-W5 and PREREG-GS — validation of the synthesized capture set (committed before any W5/GS run)

Date: 2026-12-15.

## The method under test
capsynth.py (exp/synth) derives a capture set for a ruleset from three inputs:
1. the fields the rules read (conditions and outputs, after macro expansion);
2. a monitor-independent kernel requirement map: which syscalls can change the kernel state each field family
   mirrors;
3. the monitor's handler set.

For the shipped rules plus our probes, it yields S = 67 syscalls (synth/synth_shipped.json). Falco selects
exactly S under the configuration ES:
- `base_syscalls.custom_set` = the 57 required, handled writers;
- no repair;
- the dry run (dry/dry_ES.log) confirms the selection.

S compared with the default (E1):
- adds unshare, setns and bpf;
- drops getsockopt, mount, umount, umount2, prlimit, setrlimit, recvfrom, sendmmsg and shutdown.

The tool also reports gaps no configuration can fix:
- a handler gap for setpgid;
- instrumentation gaps for setfsuid, setfsgid, setgroups, perf_event_open and fanotify_init.

## W5: programs
The W4 design (same-run pairing, every descriptor kind, origins), with these differences:
- stdio is a pipe;
- the 15 W4 programs plus `net`: SCM_RIGHTS descriptor passing, a UDP exchange, TCP connect/accept with an
  epoll selector;
- recvmsg/recvmmsg are traced;
- configurations E1, E4, E9 and ES;
- one run.

The model is fdsim5: fdsim3 plus SCM_RIGHTS, following libsinsp's process_recvmsg_ancillary_data.

Predictions (PREDICTIONS_W5.json; Falco-free dry traces in dry_traces/):

| Config | File errors / files | Pipe | Socket | Other | Malformed opens |
|---|---|---|---|---|---|
| E1 | 0 / 6680 | 0 / 528 | 0 / 47 | 0 / 6 | 0 |
| E4 | 60 / 6680 | 528 / 528 | 3 / 47 | 6 / 6 | 6 |
| E9 | 20 / 6680 | 0 / 528 | 3 / 47 | 6 / 6 | 0 |
| ES | 0 / 6680 | 0 / 528 | 0 / 47 | 0 / 6 | 0 |

## GS: identity grid under ES
- Runner: run_grid_ES.sh, the PREREG-C harness with ES.
- Prediction: every per-view identity value equals the PREREG-C prediction for E2. E2 equals E1 on
  identity, and ES captures the same credential writers plus unshare.
- All 36 class totals equal E2's: N1 capabilities after unshare 0/20, versus 20/20 under E1.
- The −1 reconstruction defect remains: 408 uid and 540 gid post-call views. Capture cannot fix it.

## Hypotheses
- H1: per-close and per-open agreement of fdsim5 with Falco is at least 99% in every program × configuration
  cell; exactness is reported.
- H2: ES has zero errors of every kind in every program, as E1 does.
- H3: counts equal the table within ±3 or ±5%.
- H4 (GS): per-view identity values and class totals as stated.

## Validity
As W4 for W5. The grid uses the PREREG-C rule: 0 drops, and all markers present.
