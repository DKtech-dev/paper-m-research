# Novelty assessment for the lead manuscript (telemetry), 2026-12-14

Method: generic literature and web searches with no embargoed specifics, reading of the nearest works, and
an attempt to disprove each claim. Searches covered:
- userspace state reconstruction in runtime monitors and missed events;
- syscall-selection completeness in host IDS;
- academic evaluations of Falco, Tetragon and Tracee;
- differential testing of telemetry against kernel ground truth.

Not claimable as a first, but nothing here pre-empts the core finding: no located work (academic or
practitioner) measures or predicts reconstruction errors caused by the *configuration* of a rule-driven
monitor.

## Claims and the strongest counter-evidence found

| Claim | Nearest prior work | Verdict |
|---|---|---|
| Shadow state in userspace can drift from the kernel | Garfinkel, NDSS 2003; Datadog Workload Protection lessons (Fournier, Jan 2026): a missed exec can leave a PID-indexed cache with outdated metadata | **Not novel.** Cite both. Our cause differs: the configuration excludes events by design, with no loss or drop. |
| Documented capture configurations change the reported identity, capabilities and descriptor names of the same kernel behaviour | Falco issue #2433 ("which syscalls are truly needed … remains open"); Falco tuning docs claim `repair` "ensures … state engine integrity" | **Novel as a measured, predicted result.** The issue raises the question without answering it. Nothing located measures it. |
| Exact per-view and per-descriptor prediction from source semantics and the program's own trace | Provenance and EDR telemetry fidelity studies (Liu et al., NDSS PRISM 2026; Houssel et al., arXiv/ISC 2026; ProvMark 2019) evaluate expressiveness or precision, not field values per configuration | **Novel in this setting.** The method (trace replay through a handler-level model) is simple; its value is that it is checkable and was confirmed out of sample. |
| Ordinary programs are affected; final clean study PREREG-W3: 15 programs, same-run pairing, setup excluded | none located | **Novel evidence.** Under repair with default rules 1.5% of closed files are misnamed, 38% in a bash script; E1 and E8 misname none. Limits: one kernel, one sandbox, author-chosen programs, no deployment frequencies. |
| Exec-time credential snapshots in Tetragon | Tetragon docs; Goni (TTB manuscript, 2026) shows it live | **Not novel.** Our per-view quantification is confirmatory. |
| Tracee's context UID is the real UID | Tracee source | **Not novel as a fact.** Its consequence for cross-tool rule portability is a modest observation. |
| Observer-theoretic decomposition (observability-limited vs reconstruction defect), information monotonicity, non-monotonicity for fixed estimators | Özveren & Willsky 1990; Stoller et al. RV 2011; Cimatti et al. RV 2019; Kauffman et al. STTT 2021 | **Not novel mathematics.** Retained as a diagnostic framework, and the paper says so. |
| Static census of starved state handlers, and a remedy configuration | none located | **Novel as a tool and result.** It is a candidate generator, not a verified data-flow analysis. |
| Paired, reference-dependent comparison (net gain hides opposing changes; the ranking reverses under the real-ID reference) | negative flips (Yan et al., CVPR 2021); ranking-uncertainty literature | **Not novel as a principle.** It is a useful evaluation lesson in this domain, so it is kept short. |

## Would a leading reviewer call it "a bug report"?
That is the strongest attack. The answer the evidence now supports:
- **Design-level, not a single bug.** The phenomenon follows from a design (rule-driven capture plus userspace
  reconstruction) and from documented options.
- **Predictable, and the prediction was tested.** It is predictable from source per descriptor on real
  programs (exact in all 120 cells of the final study, with predictions committed beforehand); the earlier
  model failure was diagnosed, and the fix was confirmed.
- **Long-lived.** It persists across 3.5 years of releases (longitudinal census).
- **Used in practice.** About 9% of public configurations with an explicit `base_syscalls` block enable
  `repair`.

Residual risk: only one monitor shows configuration dependence. The design-space table explains why the
other studied architectures do not show it, which limits the claim's generality honestly.

## Added after review: a theory-derived contribution
Theorem 1 classifies stale and malformed names as failures to abstain: the reported field is not determined by
the observed history. This yields a parser fix with no capture cost, which is to report unknown. In the model
this removes all stale names under E4. We found no prior statement of this design rule for monitors. It is a
modest but genuine use of the theory.

## Re-assessment after the synthesis redirection (2026-12-15)
| Claim | Nearest prior work (verified) | Verdict |
|---|---|---|
| Capture sufficiency/necessity theorem for state-mirroring monitors | Observer theory (Özveren & Willsky 1990); provenance "completeness" goals (Hi-Fi, LPM, CamFlow) | **Modest novelty.** Elementary once stated, but we located no statement that ties rule-read fields to required capture with a necessity direction. Presented as a lemma-level theorem, not as deep mathematics. |
| Deriving a monitor's capture set from the fields its rules read | eAudit (Sekar et al., S&P 2024) fixes a curated list of 80 calls; Falco's adaptive selection unions rule events with a hand-maintained state list | **Novel as a method and tool, as far as we found.** It differs from curation (eAudit, Falco `repair`) and from rule-event selection (Falco default). |
| Dual of syscall-allowlist synthesis | sysfilter (RAID 2020) and temporal specialization (USENIX Sec 2020) derive the calls a program *may make*, in order to filter them | **Different problem.** We derive the calls a monitor *must see*. Cited, with the distinction stated. |
| Gap taxonomy (capture / handler / instrumentation) found automatically | none located | **Novel as reported.** It finds a persistent handler gap (setpgid) and driver gaps (setfsuid, setfsgid, setgroups, …). |
| Curated list misses descriptor-table writes | eAudit Table 1 omits fcntl, close_range, epoll_create1 and openat2 | **Measured: 2.0% of state-changing calls in our traces.** Caveats are stated: eAudit's purpose differs, its graphs were not measured, and "state-changing" is defined by our map. |

**Still not novel:** shadow-state drift (Garfinkel 2003; Datadog 2026), observer theory itself, and
monotonicity results.

**Strongest remaining attack.** "One monitor, so the generality is argued rather than shown." This is not
removable offline at ₹0: no second rule-driven userspace-reconstructing monitor is available offline. It is
stated in the paper.
