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

## Update after the synthesis redirection (2026-12-15)

| # | Risk | Status | Action |
|---|---|---|---|
| R28 | "Falco-specific; no general method" | MITIGATED | Theorem 2 and a monitor-independent requirement map; capsynth needs only rule fields and a handler set. Live validation is still Falco-only (see R6) |
| R29 | "No proposed solution, or not validated" | RESOLVED | The synthesized configuration ES was deployed in Falco with no code change (`custom_set`); pre-registered W5 (16 programs) and GS (identity grid). No configuration-induced error; the default's unshare gap was closed (20/20 vs 0/20) |
| R30 | Weak baselines | MITIGATED | Default, `repair`, hand-fixed E9 and eAudit's curated list. The circularity of the trace-coverage count (ES's 0 is by construction) is stated; eAudit's different purpose is stated |
| R31 | No performance evaluation | MITIGATED | COST3: 8 counterbalanced rounds; ES ≤ default (7/8); workload system time reported. One VM, 10 ms timer resolution, short workload: stated |
| R32 | Requirement map incomplete | MITIGATED (pending review) | Map covers fd/cwd/cred/caps/proc writers. The tool reports instrumentation gaps where the driver has no event. Omissions such as io_uring-created descriptors are out of scope unless the monitor instruments them; to be confirmed by the third AI review |
| R33 | ES leaves 6 SCM_RIGHTS errors | MITIGATED | Correctly attributed to a handler race (/proc read), i.e. a violation of Theorem 2's handler-correctness premise; not fixable by configuration; reported in the abstract's wording ("configuration-induced") |
| R34 | Reproducibility depends on the authors' scripts | MITIGATED | A fresh-context AI agent replay from the git bundle with independent re-implementations; human replay EXTERNAL |

## Update after AI review 3 and the fresh-context replay (2026-12-15)
| # | Risk (review 3 issue) | Status | Action |
|---|---|---|---|
| R35 | Map not a sound over-approximation (1) | MITIGATED | exp/kmap: call-graph audit of Linux 6.18 choke points; omissions listed; guarantee stated relative to the map; map v2 option; in 73,995 calls of the 16 programs the only out-of-map writer was ioctl(FIOCLEX) ×3, harmless by the model check. Containers/io_uring not exercised (RESIDUAL) |
| R36 | Necessity proof invalid (2) | RESOLVED | Restated with explicit witnesses; two notions (information-theoretic, event-sourcing); machine check exp/thm2 (exact close-on-exec model; naming model bounded at 3 steps) |
| R37 | Validation cannot separate ES from default; no capture-all reference (3, 13) | RESOLVED | PREREG-W6: E1/ES/ALL(435 calls), two runs, 0 drops; ES = ALL on every open and every close except the SCM_RIGHTS race and one UDP socket whose bind event lacks the assigned port (premise failure, reported) |
| R38 | Baseline circular; trace filter undisclosed (4, 10) | MITIGATED | Filter and lower-bound nature disclosed; off-by-one fixed (14,969); symmetric list comparison on unfiltered traces; eAudit removed from the abstract |
| R39 | Synthesis ruleset-independent (5) | MITIGATED | ruleset_sensitivity.json: 66–78 across realistic rulesets; 51–57 for narrow subsets with conditions only; stated that realistic rulesets read every family; read-point-aware synthesis is future work |
| R40 | π_F undefined; "monitor-independent" (6) | MITIGATED | Field-to-family table named as a per-monitor input; hook-based monitors need translation; scoring conventions already in the supplement. A formal π_F per field is still prose-level (RESIDUAL) |
| R41 | libsinsp violates premises (7) | MITIGATED | Errors attributed by the capture-all reference rather than by assumption; bind-port and /proc race reported as premise failures |
| R42 | Cost result workload-driven (8) | see COST4 | UDP design disclosed; COST4 (no UDP, ns timing, ALL) pre-registered |
| R43 | Default's "failure" is namespace-relative caps (9) | RESOLVED (wording) | Reported as "agreed with the kernel's namespace-relative value"; GS called a regression check |
| R44 | E9 strawman; net written after gaps known (12) | RESOLVED (disclosure) | Stated in the text |
| R45 | Internal inconsistencies (14) | RESOLVED | seventeenth/sixteen, Table 1 caption (66 vs 67), "every descriptor" |
| R42 (update) | Cost workload-driven (8) | RESOLVED | COST4 (no UDP, ns timing): ES = E1 within 2%; ALL +44%; zero drops |
| R46 | No container / ES-vs-default calls not exercised (3ii, 9, 16) | MITIGATED | PREREG-W7 runc sessions with unshare, setns, pivot_root: opens all agree; ≤4 close differences per session, direction varying (race); exact predictions refuted and reported |
