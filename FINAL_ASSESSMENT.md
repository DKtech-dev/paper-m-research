# Final scientific assessment (2026-12-15, Claude; based on in-project evidence and two AI reviews, which are not peer review)

## What the lead paper now establishes (each item regenerated from raw records; 161/161 checks)
1. **Configuration changes reported state for the same kernel behaviour.**
   - Documented Falco configurations change the identity, capabilities and descriptors reported.
   - On a 4,482-sequence credential grid this was predicted exactly per view on three kernels.
2. **On fifteen ordinary programs observed by four configurations at once** (W4):
   - The default base set named every descriptor correctly.
   - `repair` with the shipped rules lost every pipe and misnamed 0.5% of program-created files, mostly in
     directory walkers. Six opens received malformed names.
   - It misreported inherited stdio whenever a shell saved and restored descriptors.
   - A model of libsinsp's handlers reproduced every outcome; the errors trace to uncaptured fcntl and
     pipe/pipe2.
3. **Remedies and cost.**
   - Capturing the missing calls removes the errors.
   - On one event-heavy workload, `repair` saved only about 9% of Falco CPU, and the fcntl+creat remedy cost as
     much as the default. We recommend the default base set.
   - Observer theory gives a capture-free parser rule (abstain instead of keeping a stale name).
4. **Persistence and use.**
   - In eleven releases (2023–2026), the separately maintained state lists never covered every state-changing
     call their parsers handle.
   - 7 of 78 public repositories with an explicit setting enable `repair`.

## Honest size of the contribution
- **A solid, carefully validated empirical security-measurement paper.** It is not a theoretical breakthrough;
  the theory is classical and is used diagnostically.
- **Strongest assets:**
  - same-run paired measurement with kernel ground truth for every descriptor;
  - protocols committed before each run;
  - failures and corrections reported openly;
  - a practical, testable recommendation.
- **Main residual weaknesses:**
  - Only one monitor shows the effect.
  - No demonstrated change of a shipped detection. This was deliberately not attempted before disclosure;
    static reachability shows which error classes could reach one.
  - One kernel for the real programs; author-chosen programs; no containers or daemons; local self-asserted
    timestamps; an AI-assisted pipeline.

## Venue
Computers & Security remains a good fit (applied security measurement with a defensive recommendation).
Expected outcome on submission: a major revision is the most likely first decision. Acceptance cannot be
guaranteed or quantified honestly.

## Remaining actions only the author can take
- Disclosure clearance; then `\submissiontrue`.
- Byline and declarations.
- Venue and fee confirmation.
- A human expert read.
- Optionally:
  - a laptop/KVM rerun of W4 on a second kernel;
  - a libsinsp patch implementing the abstain rule, for an upstream proposal after disclosure.

## Other manuscripts
joint-counts and shared-order are preserved unchanged. joint-counts is a careful application of transport and
LP results with indirect security content. A measurement or operations-research venue suits it better than a
security journal.
