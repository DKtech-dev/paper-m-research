# Direction decision (2026-12-14, Claude; independent of earlier assessments)

## Question
Of the three manuscripts in this repository, which one should be the lead, and what research would give it
the strongest defensible contribution for a Q1 security journal?

The three candidates:
- joint-counts, the current lead;
- configuration-dependent telemetry;
- shared test order and ranking stability.

## Assessment

| Criterion | joint-counts | telemetry | shared-order |
|---|---|---|---|
| Core result | Range of a paired score over a transportation polytope with fixed marginals; count budgets; simultaneous prefix optimum for inspection with inclusion floors | Documented configurations change the process state a widely used monitor reports; mechanism predicted per view and per descriptor; census-derived remedy | Shared test order changes ranking stability |
| Mathematical novelty (self-assessed in each paper) | "We claim no new general theory of transport or information recovery"; Theorem 3 specializes Singh et al. (NeurIPS 2021) floors | Classical current-state observer stated for monitors; no new observer theory claimed | Low |
| Security relevance | Indirect: a hypothetical auditor requesting joint counts from a workload owner; web conformance (WPT, PrivacyTests) data | Direct: the integrity of fields that detection rules and incident timelines read, in the CNCF-graduated runtime monitor | Indirect |
| Evidence | Finite tables; one failed annual prediction | Pre-registered per-view predictions on 3 kernels; cross-architecture; versions; real programs | Public summaries |
| Main rejection risk | "Out of scope / incremental application of known LP and transport results" at a security journal; "who asks for joint counts?" | Single monitor; the theory is classical; embargo logistics | Superseded |

**Decision: telemetry is the lead.**
- It is the only manuscript whose central claim is a new, verified security finding rather than a careful
  application of established optimisation.
- Its biggest weakness was that every configuration result came from synthetic harness workloads, and that
  is addressable by experiment.

joint-counts and shared-order are preserved unchanged as separate drafts. joint-counts may suit a
measurement or operations-research venue on its own; its useful security-evaluation insight is retained in
the lead paper's paired-reference analysis. Paired reporting means: count both directions of changed
agreement, and declare the reference ID.

## Research executed to remove the lead paper's main weaknesses (this session)

1. **Real programs, not only a harness.**
   - PREREG-W: 6 ordinary workloads (build, git, shell, archive, python, text) under E0/E3/E4/E6.
   - Ground truth: strace -y. Predictions: replay of each program's own kernel trace through a model of
     libsinsp's descriptor table (fdsim.py), committed before any run.
2. **The model's one failure, investigated rather than explained away.**
   - The pre-registered model met its 99% criterion in 20 of 24 cells and was exact in 18.
   - The 4 failing cells share one unmodelled mechanism: `openat(dirfd)` with a dirfd unknown to the
     engine.
   - The extension (fdsim_v2.py) was pre-registered and tested out of sample on 5 new workloads (PREREG-W2).
3. **Persistence over time.** Longitudinal census across 11 releases (Falco 0.35.1–0.45.2, libs
   0.11.3–0.26.1).
4. **Real-world use of the configuration.** Public-configuration prevalence of `repair` and `custom_set`
   (GitHub code search; aggregate only).
5. **Novelty re-check against current work.**
   - New neighbours found and to be cited: Datadog's engineering account of stale process context after
     missed exec events (Fournier, 2026); Liu et al., NDSS PRISM 2026, on the precision of EDR telemetry for
     provenance.
   - Neither studies configuration-induced reconstruction errors.

See NOVELTY_ASSESSMENT.md and journal/REJECTION_RISK_REGISTER.md for the outcome.

## Update after the in-project adversarial reviews (same day)
- **What the first review found.** PREREG-W/W2 had traced each program's setup step, including a tooling `rm`
  wrapper, which inflated their rates.
- **What we did.** We designed and ran PREREG-W3: setup outside the trace, a clean environment, four
  configurations observing the same executions, an open-event probe, 15 programs (4 of them on third-party code
  paths), and naive baselines.
- **Clean results.**
  - E4 (repair + default rules) misnamed 1.5% of closed files, concentrated in shell scripts (38%) and
    directory-walking tools.
  - E3 misnamed 3.2%; E1 and E8 misnamed none.
  - Every prediction was exact.
- **Changes to the manuscript.** It was refocused on these results, and the paired-reference analysis was moved
  to the supplement.

The direction decision stands. The claimed effect is smaller and more precisely located than in the
first draft, and is now better supported.

## Second redirection (2026-12-15): from a measured failure to a method that prevents it
**Why.** The user's critique was that the paper was Falco-specific, offered no independently validated
solution, and lacked baselines, diverse workloads and a performance evaluation. That critique was correct.
A measurement of one monitor's configuration failure, however careful, is read as a bug report.

**What changed.** The contribution is now an answer to a question every state-reconstructing monitor faces:
*which events must it capture for the fields its rules read?*
1. **Theorem 2 (capture sufficiency and necessity).** If every kernel writer of a field family is observed
   and the handlers are correct for that family, the monitor's mirror equals the kernel state at every
   observed event. If a writer that the workload can invoke is not observed, the field is not determined,
   and no reconstruction can be correct.
2. **A monitor-independent requirement map.** It is written from kernel semantics, not from any monitor,
   and lists the writers for each field family: descriptor table, cwd, credentials, capabilities and process.
3. **A synthesis tool (capsynth.py).** It combines rule fields, the map and the monitor's handler table.
   - Output: the capture set.
   - Gap report: capture gaps (configuration), handler gaps (monitor code) and instrumentation gaps (driver).
4. **Validation of the synthesized configuration (ES).** Pre-registered (PREREG-W5/GS), against kernel ground
   truth:
   - 16 programs including descriptor passing, UDP, TCP and epoll;
   - the 4,482-sequence identity grid.
5. **Baselines:**
   - the Falco default;
   - `repair`;
   - a hand-fixed list (E9);
   - eAudit's expert-curated list (IEEE S&P 2024).
6. **Cost (COST3).** Counterbalanced, 8 rounds, with a network-heavy workload.
7. **Generality over time.** The tool runs on 11 releases unchanged.

**What is general and what is not.**
- **General:** the theorem, the requirement map and the method. The only monitor-specific input is the
  handler set, which any monitor with selectable events and a dispatch table has.
- **Measured:** live validation is on Falco only. "Beyond Falco" in the paper says what another monitor must
  expose and states that no other monitor was measured.
