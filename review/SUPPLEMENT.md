# Confidential research supplement and submission record

## Traceability

| Draft claim | Input | Verification |
|---|---|---|
| §§1–3, common keys and field semantics | linux/credgrid.c, exp/fcx2/fcx2.c, per-build grid_kernel.tsv or linux/grid_run1.tsv, marker truth files | recount.py grid and truth functions. Marker state sampled immediately beforehand. No atomically simultaneous reading |
| §2 observer conditions | MODEL_v3.md with review/MATH.md taking precedence | model_check.py and evidence/z3_* for the restricted lemmas |
| §3 capture sizes | exp/config/dry_E0.log through dry_E5.log and both archive dry directories | out.txt set sizes and strict inclusions |
| §4 prediction | exp/config/PREREG_CONFIG.md, PREDICTIONS_CONFIG.json and PREDICTIONS_CONFIG_VIEWS.json.gz, cloud runs/r1, VM cfg_runs | recount.py score and batch functions. Exact grid y, 36 totals per setting and environment. Threshold 99% on grid values, exact class counts |
| §4 table and figure | Same per-key records and effective ID from truth | out.txt. For first error set A and second B, both correct = 8,964 − size of union, first only = size of B minus A, second only = size of A minus B, neither = intersection size. Constant-zero and E0 errors summed across settings. Figure labels denote changes from first to second |
| §5 sensitivity | linux/v1b/grid_m0.tsv.gz through grid_m2.tsv.gz | partition.py and partition.txt. Count ambiguous keys, their total row mass and sum of nonmodal counts. Exploratory only |
| §5 monitors | laptop/PREREG_XMON.md and PREDICTIONS_XMON.json, guest logs, rotated exports, review/evidence | RESULTS_XMON.md with deviations, review/out.txt. Original A shutdown data matched as a strict superset, fresh A separately filtered by time |
| §6 versions | Both guest v0.40.0, v0.43.0 and v0.44.1 directories | All grid fields recounted, no generalization to unobserved versions |
| §6 intervention | Two PREREG_CONFIG addenda, PREDICTIONS_E6.json, runs/a1, rm and rmfd | recount.py verifies all expected cells. E6 equals E0 on identity and differs on secondary capability outcomes |
| §6 literature | PRIOR_ART_MATRIX.md session 4 | Primary links and reading depth. DTB treated as a public manuscript |
| §7 provenance | DECISION_LOG.md, REPRODUCIBILITY.md, RESULTS_XMON.md | Classified exceptions and information still unavailable in EVIDENCE_LEDGER.md |

## Detailed primary comparisons

Counts below are disagreements with the relevant reference. All three builds have the same counts. Each identity phase has 2,241 views per family. Secondary classes have 20 trials per cell. The FD endpoint is per trial across its two records.

| Endpoint | E0 | E1 | E2 | E3 | E4 | E5 |
|---|---|---|---|---|---|---|
| UID mid | 0 | 0 | 0 | 0 | 0 | 1494 |
| UID post | 408 | 408 | 408 | 452 | 452 | 1716 |
| GID mid | 0 | 0 | 0 | 0 | 0 | 1494 |
| GID post | 540 | 540 | 540 | 648 | 648 | 1494 |
| Namespace capability post, each mask | 20 | 20 | 0 | 20 | 20 | 20 |
| F0 | 0 | 0 | 0 | 0 | 0 | 0 |
| F1 | 0 | 0 | 0 | 20 | 0 | 20 |
| F2 | 0 | 0 | 0 | 20 | 20 | 20 |
| F3 | 0 | 0 | 0 | 20 | 0 | 20 |

In every configuration the UID-grid effective capability mask disagrees 1,494 times at mid and 1,716 post, the permitted mask 664 and 980 respectively. E0 to E3 changes 536 identities. The 152 net increase understates the number of transitions between correct and incorrect. The same configuration pairing has 756 jointly incorrect cases. Equality of correctness flags in general need not imply equality of values.

## Publication handling

This is a private evidence map, not a distributable artifact. No author identities, conflict declarations, funding status, patent statements, licensing permissions or data-release commitments are inferred. The raw data contain sensitive fields, infrastructure metadata and timestamps. A shareable archive would require explicit clearance, redaction, third-party license review and another complete replay from that archive. Never share this Git history as the artifact.

### Provisional cover note, unsent

Dear Editors,

Please consider “When a runtime monitor changes its answer” for evaluation as a regular research article. The work examines the dependability of state fields used by Linux runtime security monitors. By pairing repeated observations with kernel-reported state, it measures how much variation a configuration-independent model must miss, including cases in which broader event selection improves some field values and degrades others. A separate finite-state analysis quantifies the effect of incomplete prior knowledge. Measurements from three other telemetry interfaces establish the limits of cross-monitor comparison.

The manuscript reports negative results and distinguishes direct measurements from model-dependent conclusions. It includes a description of AI assistance. Artifact availability and the handling of sensitive material remain subject to coordinated disclosure.

### Release decision

Unsent and incomplete. Finalize editor-facing text only after verifying authorship, disclosure scope, online-only and zero-cost terms, publication format, availability language, author approval and any required submission declarations. None of these actions is delegated to an external service.
