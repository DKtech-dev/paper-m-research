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
