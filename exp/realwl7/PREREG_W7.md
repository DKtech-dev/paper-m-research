# PREREG-W7: container session (committed before any W7 run)
Answers AI review 3, issues 3(ii), 9 and 16: no study exercised the calls on which ES and the default differ
(unshare, setns) or pivot_root, and none ran in a container.
- Session: a runc 1.5.3 container (pid, net, ipc, uts and mount namespaces; rootfs from read-only binds of /usr
  and /etc; runc performs pivot_root) runs the shell, text, fileops, python, edit and makerec programs.
  Then `unshare -m -n` runs text in new namespaces, and a nested `unshare -m` + `pivot_root` runs shell under a
  new root. From the host, `runc exec` (setns into all of the container's namespaces) runs fileops.
- Probes: as W5, selecting processes whose name or any ancestor's name is the container's init shell (w7bash).
- Configurations, same run: E1, ES, ALL. Join as in W6 (thread, descriptor, occurrence).
- P1: ES equals ALL in (fd.name, fd.type) at every joined open and close.
- P2: E1 equals ALL likewise. (Prediction rationale: setns and unshare are followed by execve, whose event
  carries the cwd, so the default's missing setns/unshare should not change names.)
- P3: zero drops; probe counts equal across instances.
- Exploratory: names after the nested pivot_root (no event exists for pivot_root, so every configuration may
  be wrong; compared with the kernel's view from /proc where possible).
