# When a runtime monitor changes its answer

## Configuration and field correctness in Linux security telemetry

Private research draft • Coordinated disclosure pending • 14 December 2026

### Abstract

A Linux runtime monitor may report a process identity reconstructed from earlier events. Does changing the monitoring configuration change the answer at a later, observed event? We paired monitor outputs with kernel-reported state at 8,964 workload views under six Falco configurations on three kernel builds. In each build, 6,658 views received more than one identity value across configurations. An offline predictor that knows the workload view but must give the same answer across configurations makes at least 7,630 errors in 53,784 comparisons, even with access to all outcomes. A configuration-aware model matched every reported identity in this design. Agreement with software output coexisted with substantial disagreement with kernel state. A separate finite-state analysis shows how to distinguish missing information from incorrect use of available information under explicit assumptions. Measurements of Linux Audit, Tetragon and Tracee illustrate why coverage, sampling time and field definition must be assessed separately. These findings concern a bounded deterministic workload and support configuration-specific regression testing.

### 1. Motivation

Consider an operator comparing two monitoring policies on the same machine. Both emit a record at the event of interest. Both expose an identity field. Counting the records would suggest that the policies provide equivalent evidence. That conclusion depends on how each field was obtained, what prior events reached the monitor and which instant the field describes.

We study the step between event selection and the value delivered to a rule. The unit of analysis is a field at a matched workload checkpoint. Keeping the checkpoint observable lets us distinguish a missing record from an incorrect value inside a present record. Recording kernel state alongside each workload also separates faithful prediction of the software from faithful reporting of the system.

Our questions concern three distinct comparisons. RQ1 asks how much information the configuration adds when predicting monitor output. RQ2 asks when wider capture improves or degrades agreement with the kernel on matched cases. RQ3 asks how much of a disagreement can be attributed to limited observations under a specified prior, and how interpretation changes across monitor interfaces.

---

## 2. What a comparison can establish

### Two targets for prediction

Let i denote a workload key, including the phase and identity family, and c a configuration. Let y(i,c) be the reported identity and x(i,c) the kernel reference. We first verify that the reference is stable across configurations for each i. We score prediction against y and coherence against x. Missing values stay outside the paired comparison and are reported against the planned denominator. Our primary grid has complete pairs.

A predictor blind to configuration must select one output for each i. Write n(i,v) for the number of configurations reporting v. For that key, no single prediction can match more than the largest n(i,v). Choosing a most frequent output attains the bound. Thus the minimum total mismatch count is the sum over i of the number of configurations minus the largest n(i,v). This hindsight comparator can memorize every key. It measures the effect of suppressing configuration in this fixed design. It gives no bound for predictors that see additional inputs correlated with configuration.

### Which information was available?

For a feasible observed history h ending at a shared marker, let E(h) contain the possible kernel states at that event. Initialize with the admissible prior. Before each observed step close the current set under every permitted hidden transition, then keep successors producing the observation. This recurrence follows by decomposing a compatible execution at its previous observed step. An empty result signals incompatible assumptions or data.

A report is possible when it belongs to the field projection of E. It is guaranteed correct when that projection contains just the reported value. If the projection has multiple values, no fixed answer can be guaranteed. A report outside that set is nevertheless impossible. A single measured agreement cannot distinguish certainty from a fortunate answer.

If every richer history projects to its poorer counterpart at the same marker, every execution compatible with the richer observation remains compatible with the poorer one. The richer estimate is therefore a subset. A guaranteed answer under the poorer history fixes the field under the richer history too. An implementation can still change its report. Observed gains and losses alone cannot establish that guarantee. Our experimental analysis uses actual agreements. The finite analysis below explicitly varies what is known.

---

## 3. Design and controls

### A common measurement point

A child process records its own real, effective and saved identifiers through kernel interfaces, reads capability masks from process status and emits a uniquely named file marker. We assume no intervening credential change. A separate kernel-only program measures the same transition grid including filesystem identifiers, result codes and errors. We join by phase and workload key and check both references. Each process is its own measurement subject. Shared OS semantics and similar workload construction can correlate reference errors.

Each identity family has 27 initial triples over three values and 84 argument combinations across three call arities. Excluding one invalid single-argument case per triple leaves 2,241 cases per family. The two phases around each tested transition yield 8,964 views. We retain unsuccessful operations and their outcomes. The reference table includes the excluded cases, for 4,536 transitions per build. We also check 140 capability and inheritance views, 40 namespace-related checkpoints and 80 descriptor cases per primary configuration. Repeated examples check stability.

### Configuration and environment

| ID | Rule content and state selection | Selected calls |
|---|---|---|
| E0 | Measurement rules, standard base | 66 |
| E1 | E0 plus shipped rules | 73 |
| E2 | E1 plus incubating rules | 86 |
| E3 | Measurement rules, repair option | 23 |
| E4 | E3 plus shipped rules | 38 |
| E5 | Measurement rules, minimal process set | 12 |

Falco 0.45.2 used the modern eBPF driver and container plugin on Linux 6.18.44, Ubuntu 6.8.0-147 and Debian 6.1.0-58. We matched dry-run sets across builds. A source-derived predictor combines the selected events, credential transition semantics and software update rules. Predictions and comparison thresholds were committed locally before the corresponding main runs. Earlier baseline observations informed the design. The hindsight bounds, additional nested contrasts and sensitivity analyses are retrospective.

For every primary run we require the full grid, unique marker joins, matched descriptor numbers and two probe records per descriptor case. We examine reported loss separately. Deliberately missing, duplicate, altered and drop-flagged inputs failed the independent recount.

---

## 4. Matched configuration results

### RQ1. How much does configuration matter?

Every build yielded the same 53,784 reported identity values at matched keys. The configuration-aware predictions matched all values. The 216 planned class totals also agreed. The table presents one design because the repetitions across builds test reproducibility. No significance test treats the cells as independent samples.

| Identity output predictor | Errors | Comparisons |
|---|---|---|
| Always report zero | 32,558 | 53,784 |
| Reuse the E0 value for each key | 7,630 | 53,784 |
| Best single value per key in hindsight | 7,630 | 53,784 |
| Configuration-aware prediction | 0 | 53,784 |

At 6,658 of 8,964 keys the reported value varied. E0, E1 and E2 gave identical grid identities, so their shared answer is always at least tied for the mode among six settings. This weighting favors the E0 comparator. The result concerns precisely this configuration family. A lookup table fitted separately to each configuration would also achieve perfect training agreement.

### RQ2. Which reports agree with kernel state?

| Comparison | Both agree | First only | Second only | Neither |
|---|---|---|---|---|
| E0 and E3 | 7,672 | 344 | 192 | 756 |
| E5 and E0 | 2,406 | 360 | 5,610 | 588 |
| E5 and E3 | 2,378 | 388 | 5,486 | 712 |

E0 and E3 disagree with the reference on 948 and 1,100 views respectively. The difference of 152 hides 536 changes of correctness. Their selected sets are incomparable. In contrast, E5 is a strict subset of both E0 and E3. Each expansion improves thousands of cases while losing hundreds. These are matched executions with equal measured reference values. Selection counts alone cannot establish nesting or causal isolation.

The E0, E1 and E2 identity tie also conceals a secondary difference. In one capability class E2 agrees on all 20 post views and E0 and E1 disagree on all 20. Within the repair settings, shipped rules restore two of three tested descriptor classes. Thus an identity-only regression check would miss changes in other fields.

---

## 5. Ambiguity and monitor interfaces

### RQ3. How much does the assumed prior matter?

We partitioned kernel-only UID rows by observed information. In the default mode, a snapshot contains the initial effective UID and both capability masks. Add the tested operation, arguments and result including errno. Among 565 resulting keys, 38 admit more than one final permitted mask. Their 190 rows cannot be certified individually from this observation. The best single answer per key misses 74 rows. The remaining 116 ambiguous rows can be answered correctly by the same predictor. Effective UID and effective capabilities are determined in this finite table.

| UID information supplied | Rows | Ambiguous permitted-mask rows | Minimum errors |
|---|---|---|---|
| Snapshot and operation, no result | 2,241 | 378 | 124 |
| Also supply the result | 2,241 | 190 | 74 |
| Also supply the initial triple | 2,241 | 0 | 0 |
| Same inputs, three modes pooled | 6,723 | 824 | 316 |

Pooling default, keep-capabilities and disabled UID fix-up modes while hiding the mode breaks the last single-mode conclusion. This analysis describes finite observations of kernel behavior. It does not establish which complete histories are indistinguishable to deployed software.

### Comparing interfaces on their own terms

Both laptop guests supplied 8,964 Tetragon v1.7.1 markers. All 16 aggregate predictions for snapshot behavior matched. For example, effective UID differed from current state on 1,716 of 2,241 post views. A single tracing policy cannot establish policy invariance. In separate Tracee v0.24.1 trials the reported user identifier matched real UID on all 4,482 UID views per guest. Interpreting it as effective UID would produce 1,494 mid and 1,300 post differences. The Debian trial used a private compatible Ubuntu runtime.

Linux Audit matched all three directly measured identifiers on every joined view. Debian supplied the full grid. Ubuntu initially supplied 5,329 views despite a zero lost counter. The daemon reported receive-buffer errors. Shutdown logs yielded 5,981 views. A slower separate collection with a longer drain yielded all 8,964. Since collection conditions changed together, the recovery cannot identify a single cause. These interfaces answer different questions, precluding a ranking of monitor accuracy.

---

## 6. Robustness and implications

### Negative results and remediation

On both laptop kernels, the prediction of zero post identity disagreements for Falco 0.40.0 failed. We observed 158 UID and 270 GID disagreements. Versions 0.43.0 and 0.44.1 matched the predicted 408 and 540. Each count has denominator 2,241. The older version result rules out the simple historical explanation as a complete account. The available builds do not locate a first affected release.

Two additional descriptor classes tested after the initial experiment matched all twelve predictions on the cloud build. One measured exact path agreement and the other presence of a name. A subsequent expanded repair setting, E6, reproduced E0 grid identities and restored the tested secondary descriptor and namespace capability outcomes. Relative to E3 it recovered 344 identity views and lost 192. This intervention demonstrates a bounded trade-off. It supplies no general correctness or overhead guarantee.

A practical regression test should record the selected event set with each policy revision, document which time and identity each field represents, and compare both record availability and paired field values. When a field differs, testing whether the available observations determine it helps separate changes to collection from changes to reconstruction. A review of static handler names alone cannot certify this distinction.

### Relation to previous evidence

Garfinkel identified the hazard of shadowing OS state [1]. Chen and colleagues modeled credential transitions through systematic exploration [2]. ProvMark benchmarks provenance expressiveness [3], and Houssel and colleagues compare capture layers and filtering [4]. Falco documents adaptive event selection [5]. These precedents establish the motivation, several methods and the existence of selection effects.

Goni's Detection-Trust Boundary study [6] connects delegated attributes to policy decisions and demonstrates stale snapshot semantics. Its indistinguishability argument fixes the attributes given to a policy. A reconstruction using earlier observations has a different input. Our contribution is to measure how that intermediate output varies at common checkpoints and to quantify the cost of ignoring configuration. Work on estimation across gaps [7], verdicts on unreliable channels [8] and assumption-based monitoring [9] motivates our distinction between observed agreement and guarantees. We claim no new observer theorem.

---

## 7. Limits, ethics and availability

Synthetic workloads weight uncommon and common cases equally. Multiple cases share initial states, repeated phases and outputs. The three kernel builds differ in more than version. The cloud environment used a resource-limit shim and reported probe attachment warnings. Laptop repetitions mitigate concern about that environment for the shared endpoints. Only Falco underwent the complete policy sweep. Neither live production prevalence, detection impact, performance under load nor correctness in arbitrary namespaces follows from these results.

The two original Tracee collections were unusable. One readiness probe ran outside its process filter and one executable required an unavailable library version. Subsequent trials are reported separately. No global Tracee loss estimate is available. Reproducibility depends on retaining failed trials, exact keys and configuration records. A local Git history provides evidence of ordering without independent timestamp attestation.

The workloads operated on their own processes in isolated environments. Sensitive implementation details and raw evidence remain private pending coordinated disclosure. The private supplement contains frozen predictions, raw joins, checksums, model corrections, scorer controls and the negative-result ledger. No release date or third-party review is asserted.

### Conclusion

An observed event and a matching record count are insufficient evidence that state fields retained their meaning across a configuration change. Matched checkpoint measurements reveal both improvements and regressions. Finite observation partitions quantify how strongly any claim of reconstructibility depends on the assumed prior.

### Acknowledgments and AI assistance

Anthropic Claude assisted with the initial model, software, experimental execution, analysis and drafting. OpenAI Codex assisted with the mathematical review, reanalysis software, guest collection tests, literature checks, tables and writing throughout this draft. These were in-project analyses. Human author verification and approval remain pending.

### References

[1] T. Garfinkel. Traps and Pitfalls. NDSS, 2003.
[2] H. Chen, D. Wagner and D. Dean. Setuid Demystified. USENIX Security, 2002.
[3] S. C. Chan et al. ProvMark. arXiv 1909.11187, 2019.
[4] P. R. B. Houssel et al. A Study of Kernel Telemetry Options for Security-Oriented Provenance. arXiv 2608.11418, 2026.
[5] Falco Project. Advanced Performance Tuning. Kernel event source documentation.
[6] O. Goni. The Observed-but-Not-Detected Gap. Public repository manuscript, accessed December 2026.
[7] S. D. Stoller et al. Runtime Verification with State Estimation. RV 2011.
[8] S. Kauffman, K. Havelund and S. Fischmeister. What Can We Monitor Over Unreliable Channels? Author manuscript.
[9] A. Cimatti, C. Tian and S. Tonetta. Assumption-Based Runtime Verification with Partial Observability and Resets. RV 2019.
