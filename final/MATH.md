# Private verification of selection sensitivity

This note extends extension/FORMAL.md and review/MATH.md. It concerns fixed archived observations. The reported selections were computed after inspection. No smaller suite was executed.

## Units and sign

A row is a sequence in one family, with two measured endpoints. For E1 and E4 the initial field always agrees. Counting sequences with any disagreement therefore agrees with scoring post only. The 716 failed operations were checked separately and both settings agreed throughout. The successful analysis weights 3,766 sequences. Define d as the E4 error indicator minus E1's. The six-setting mode calculation still uses 53,784 views per build. Its denominator has no role in suite reduction.

The empirical split by effective change is defined by the references. It is not forced by the definition of d. Swapping two reports on a changed row can turn a loss into a gain without affecting the reference. For uniform conditional weighting the sign changes at (192/1942)/(344/1824 + 192/1942). Separate user and group roots are 1449/4121 and 21/62. Selecting by coincident final identifiers gives 87/227. No observed deployment mixture is implied.

## Proof and challenges

Partition rows into nonempty disjoint groups. Choose one member per group with no cross-group feasibility constraints. Assign each group fixed nonnegative mass w summing to one. Each selected d lies between its group's minimum and maximum. Multiplying by w and summing yields bounds attained by choosing minimizers or maximizers simultaneously. The full score is positive. Strict preservation for every selection is equivalent to a positive lower endpoint. A zero endpoint permits ties. A negative endpoint permits reversal. The span need not contain every intermediate value. A single group with d in {−1,+1} cannot yield zero. Coupled choices invalidate attainability. If two groups each permit −1 and +1 but only opposite signs may be chosen, independent minima are impossible.

For fixed underlying row masses, each subgroup range lies within its parent range and subgroup masses sum to the parent mass. Summing shows monotone narrowing. Reassigning equal mass to groups after refinement breaks this argument. For example a parent with three +1 rows and another with two −1 rows tie at equal group weights. Splitting only the latter into two groups gives −1/3. The same refinement does not change a fixed-row score. A group with both types of neutral row can change its agreement flags without changing d.

| Grouping | Weight per representative before normalization | Denominator | Extremes | First / last | Reversal fraction under uniform draws |
|---|---|---:|---|---|---:|
| Family and endpoint pair | one | 1,178 | −174 to 276 | 80 / 0 | 8.76 × 10⁻¹⁶ |
| Add operation | one | 1,766 | 102 to 252 | 126 / 252 | 0 |
| Family and endpoint pair | group size | 3,766 | −1,230 to 1,004 | −104 / 0 | 0.000643331 |
| Add operation | group size | 3,766 | −40 to 320 | 32 / 320 | 2.64 × 10⁻²⁷ |

With fixed parent weights and uniform rows within each parent, adding the operation instead yields +3.58684 to +8.45339 percentage points. These weights differ from both refined rows above.

For independent uniform selection, initialize a count at zero. Convolve with the group counts at signed scores multiplied by the representative weight. Induction over groups counts every selection once, including multiplicities of equivalent rows. The denominator is the product of group sizes. Under group-size weighting, taking expectations restores every row's weight of 1/3766. Uniformity within groups suffices for this mean. Independence across groups is needed for the product distribution used here. Rounded display follows exact integer arithmetic. No inferential confidence or operational risk is attached to these fractions.

## Independent checks and residual limitations

Run python3 -IB final/selection.py with just final/counts.csv beside the script. Each CSV row describes how many groups have the given gain, neutral and loss counts. The code checks both weightings against brute-force enumeration on a toy example and verifies total mass. It cannot authenticate data or recover order. The order comparison requires raw records. final/paired.py reads rendered reports and matches reference triples and return values across three builds. final/check.py independently groups structured fields via SQLite and checks archived E4 row order. Its inputs derive from the same monitor and harness. A shared clock, target or instrumentation error can survive.

The full predictor verification and earlier corrected finite observer proofs remain distinct from this calculation. The empty-set counterexample, hidden suffix, missing projection and invalid call-subset warnings remain in force. No new implication assumes selected calls imply refined observations. No selection guarantee transfers to workloads whose re-execution changes the measured history.

## Shared-order addendum

The earlier independence statement concerns the product distribution. No such product is assumed for shared orders. The separately frozen protocol at 4365c96 follows the original first-row result. It does not retrospectively preregister the whole study.

For each family give every operation-and-argument template a distinct uniform random rank and reuse that one permutation for every starting triple. There are 83 templates per family. The reader checks that a template occurs at most once in every group. Under the equivalent independent continuous priority construction, each candidate has the same chance in its group. Let centered score f_S(i) be the signed difference for template i in group S minus its uniform group mean. For two groups, condition on the first template in their union. A common first i contributes f_S(i)f_T(i). A first i unique to one group fixes its centered score but leaves the other group's order uniform, contributing zero conditionally. Thus covariance is the sum of centered products over common templates divided by union size. This includes identical template sets with different scores. Sum over all ordered pairs with products of group weights to obtain variance. For distinct families the orders are independent. For compressed repeated groups, the independent variance counts each copy once while the shared covariance includes every cross-copy pair.

Counterexamples to extrapolation follow from two groups with the same two templates and scores −1 and +1 in each. A shared order gives variance four for their sum, compared with two independently. Reverse the second group's scores and the shared sum is always zero. Matching marginal weights alone says nothing about direction of change in variance. A duplicate template inside one group would invalidate the uniform argument without a tie rule.

In final/overlap.py exact fractions compute moments. Brute permutations check toy overlaps. A separate integer calculation evaluates each independent count polynomial at a power of two strictly exceeding all coefficients, decodes the negative tail and checks the total multiplicity. The exact distributions agree at displayed precision. final/coupled.py compares template ranks on rendered rows. An independent implementation in overlap.py scans templates in shuffled order over structured rows. Both obtain 3,524 strict reversals and 34 ties with the same seed. The latter is a code check, not a new sample. Conditional Monte Carlo standard error is sqrt(p(1−p)/20000) using the measured fraction. It does not cover benchmark or model uncertainty.

| Scheme | Independent SD | Shared SD | Simulated reversal / tie counts | Monte Carlo SE of reversal in percentage points |
|---|---:|---:|---:|---:|
| Pairs, equal | 9.2310 | 32.7505 | 273 / 21 | 0.0820 |
| Pairs, size | 46.0000 | 163.6510 | 3,524 / 34 | 0.2694 |
| Add operation, equal | 6.0690 | 21.1771 | 0 / 0 | Strict positivity follows from the deterministic minimum |
| Add operation, size | 15.0997 | 50.6393 | 13 / 6 | 0.0180 |

SD units are net counts with the appropriate denominator. Template draws are simulated under a defined policy. In contrast, prioritizing the three operation blocks in each family while preserving internal order is exactly enumerable. Its 36 combinations do not represent all template permutations or a population of deployments.
