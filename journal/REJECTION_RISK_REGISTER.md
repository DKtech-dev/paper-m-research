# Rejection-risk register — lead manuscript (telemetry-config.tex), 2026-12-14

Status vocabulary:
- RESOLVED: removed by research or analysis.
- MITIGATED: reduced and stated in the paper.
- RESIDUAL: cannot be removed with our resources; stated in the paper.
- EXTERNAL: needs the author or a third party.

Reviews: two in-project AI adversarial reviews in this session. These are not peer review.

| # | Risk (strongest form) | Status | Evidence or action |
|---|---|---|---|
| R1 | Real-program rates inflated by the harness (traced setup step, tooling `rm` wrapper) | RESOLVED | PREREG-W3: setup untraced, `env -i` clean PATH, same-run pairing. Rates recomputed (E4 1.53%, E3 3.21%, E1/E8 0); earlier rounds labelled superseded |
| R2 | "A bug report dressed as research" | MITIGATED | Design-level mechanism; per-descriptor prediction exact in 120 cells; one-call attribution confirmed by counterfactual and by measurement (E8); 11-release census; public use of `repair`; a theory-derived capture-free fix. Still a single-system finding |
| R3 | Model circular (it re-implements the handlers it predicts) | MITIGATED | Ground truth for rates is strace, independent of the model. The model is falsifiable (the first version failed). Baselines reported: a one-line rule explains 6,713/6,721; the model's added value (stale and malformed names) is stated honestly |
| R4 | Out-of-sample claim weak | MITIGATED | W3 predictions committed before the runs, on four third-party code paths and with setup excluded. Programs remain chosen by the authors; the paper says so |
| R5 | No demonstrated detection consequence | RESIDUAL (by choice) | Rule-verdict experiments would characterise detection bypass, which the project's ethics boundary excludes before disclosure. The paper measures telemetry at the events rules read (opens) and states the textual exposure (8/25 rules read `fd.name`) |
| R6 | Only one monitor shows the effect (n=1 generality) | RESIDUAL | Design-space table: Tetragon, Tracee and audit measured and not configuration-dependent; Datadog not measured. A second rule-driven, userspace-reconstructing monitor was not available offline |
| R7 | Theory decorative | MITIGATED | Theorem 1 now classifies the stale and malformed names as failures to abstain and yields a parser fix with no capture cost (model counterfactual: E4 stale 8→0). The other theorems stay modest and classical |
| R8 | Two papers merged (paired-reference analysis) | RESOLVED | Moved to the supplement; one paragraph remains in the main text |
| R9 | Remedy and cost overclaims | RESOLVED | E8 limits stated (identity, unshare, memfd). Cost covers userspace CPU only, 8 rounds; honest advice: keep the default unless the saving is needed |
| R10 | Census causal overclaim ("drift") | RESOLVED | Only setreuid/setregid are drift. fcntl was never listed; creat/memfd follow the ruleset change; the default base set's own gaps are reported |
| R11 | Pre-registration wording | MITIGATED | Called "locally time-stamped, self-asserted"; errors in the earlier protocol documents are corrected in the results files |
| R12 | Embargo blocks review and submission | EXTERNAL | Disclosure clearance needed; the `\submissiontrue` switch is prepared |
| R13 | Single kernel and sandbox for the real programs | RESIDUAL | The 3-kernel grid results are unaffected. A laptop KVM rerun of W3 is possible with the existing package |
| R14 | Prevalence of `repair` in deployments unknown | RESIDUAL | Public-configuration sample (7/78) reported with its bias stated |
| R15 | Verification depends on in-project scripts | MITIGATED | 150 claims recomputed from raw records. A human replay is EXTERNAL |
| R16 | Author byline, declarations, venue fees | EXTERNAL | AUTHOR_ACTIONS_CHECKLIST.md |

## Update after the second in-project AI review (2026-12-15)

| # | Risk | Status | Action |
|---|---|---|---|
| R17 | Pipes and other non-file descriptors unscored; E8 "removes every error" | RESOLVED | PREREG-W4 scores every kind. E4 and E8 lose every pipe; E9 fixes pipes; 4 epoll descriptors remain, stated |
| R18 | Census missed pipe/pipe2 (helper-following) | RESOLVED | census_long2: pipes are uncaptured in all 11 releases; E6's gap is stated |
| R19 | Harness stdio drives rates | RESOLVED | Errors split by kernel origin, stdio file vs pipe measured: 33 program-origin errors in both conditions; stdio errors 70 vs 7 |
| R20 | Sandbox wrapper scripts under /usr/local/bin | RESOLVED | PATH=/usr/bin:/bin in W4 |
| R21 | Normalization depended on the filesystem at scoring time | RESOLVED | Trace-recorded path map; live resolution only through the system /lib link (47 matches, checked) |
| R22 | "Predicted in advance" overstated; baseline B nearly as good | MITIGATED | Described as an emulation-fidelity test; the margin over baseline B is stated |
| R23 | Security significance: no shipped-detection effect shown | RESIDUAL (by ethics choice) | Static reachability: close-time errors cannot reach shipped rules; malformed open names and stale identity/capabilities at open can. A detection-flip test is not run (bypass characterisation before disclosure) |
| R24 | Theory section too large | RESOLVED | Shrunk to half a page; Theorem 1 yields the abstain fix (model counterfactual, not implemented) |
| R25 | Remedy/cost contradiction | RESOLVED | The default base set is recommended. E9's cost is not measured, which is stated |
| R26 | Protocol commits not in the user's repository | MITIGATED | The commits are in the evidence repository (history bundle in the package) |
| R27 | No containers or long-lived daemons | RESIDUAL | Stated in Threats |
