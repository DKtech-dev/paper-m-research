# Prospective benign workflow validation • private

Freeze before data collection. Two offline disposable overlays from the existing Ubuntu and Debian images. One scheduled execution per task, build and setting. Exclude readiness files. No vulnerability reproduction. Use four fixture inputs per setting with unique absolute paths. The designated operations consume real task inputs, not separate checkpoint writes.

- Compile a C program with a local header and verify its output. Development and a subprocess.
- Build a local Debian package and read the package metadata with dpkg-deb. Offline package administration.
- Run a transient systemd service as lab reading its configuration via cat. Service manager launch.
- Verify an archive using sha256sum under root. Administrative integrity check and second user control.

Use the lab account for the build and service and root for package inspection and digest. Start Linux Audit concurrently. Require successful task output and at least one independently recorded successful open with the expected account for each input. Match by full path and PID to Audit SYSCALL and PATH records. Multiple opens count once per task for the primary endpoint, and require agreement for every distinct joined process. Report unmatched and duplicate observations separately. Keep unsuccessful trials. Check Audit status and monitor counters. A failed reference is inconclusive. No population estimates.

Compare Falco measurement rule alone with the same rule plus shipped rules, and Tetragon file policy with process credentials off and on. Reverse order across guests. Predict all four tasks observable per setting, effective UID equal to Audit where provided, and Tetragon explicit process_credentials.euid available only when enabled. Test top-level uid separately as a descriptive comparison where real and effective agree. Do not infer a reconstruction defect from absence of an optional field. No assumed equivalence between these treatments or the original grid. Stable-identity workloads test coverage, schema availability and agreement under normal use. They cannot establish behavior under in-process identity transitions.
