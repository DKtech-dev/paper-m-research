#!/usr/bin/env python3
"""Named, hand-built counterexamples / witnesses for MODEL_v3 (each asserted). Run: python3 -I ce_suite.py"""
import os
import sys
sys.path.insert(0, os.path.dirname(__file__))
from lts import System, Monitor, est_recursive, status, determined  # noqa

results = []


def check(name, cond, note):
    results.append((name, bool(cond), note))
    assert cond, name


def one_field(dom, X0, kfn, mfn, m0, read=False, unobs=None, rc=None):
    labels = {'a': dict(obs=True, step={(v,): [(kfn[v],)] for v in dom}, R=(0,) if read else (),
                        rc=rc)}
    if unobs:
        labels['u'] = dict(obs=False, step={(v,): [(unobs[v],)] for v in dom}, R=(), rc=None)
    S = System([dom], {(v,) for v in X0}, labels)
    M = Monitor((m0,), lambda q, o: (o[2][0],) if o[2] else (mfn[q[0]],))
    return S, M


# CE1 -- the user's counterexample: g(0)=0, g(1)=0, g(2)=2, applied by BOTH kernel and monitor.
# Kernel value 1, monitor value 0 (guaranteed incoherent), one observed g-step, no READ.
g = {0: 0, 1: 0, 2: 2}
S, M = one_field((0, 1, 2), {1}, g, g, 0)
E0 = est_recursive(S, ())
h = (('a', 0, ()),)
E1 = est_recursive(S, h)
check('CE1_before_GI', status(E0, 0, M.run(())[0]) == 'GI', 'kernel 1, monitor 0')
check('CE1_after_GC', status(E1, 0, M.run(h)[0]) == 'GC',
      'g non-constant, non-injective, same fn both sides, no READ: coherence RESTORED')
check('CE1_g_nonconstant', len(set(g.values())) > 1, '')
check('CE1_g_noninjective', len(set(g.values())) < len(g), '')

# CE1b -- same with an UNCERTAIN prior (X0={0,1}): every consistent prior collapses to 0.
S, M = one_field((0, 1, 2), {0, 1}, g, g, 1)
check('CE1b_before_U', status(est_recursive(S, ()), 0, 1) == 'U', '')
check('CE1b_after_GC', status(est_recursive(S, h), 0, M.run(h)[0]) == 'GC', 'collapse from uncertainty')

# CE2 -- observation refinement through ANOTHER field (cross-field): f unchanged, monitor never
# updates f, a READ of g eliminates the only witness.
dom = (0, 1)
X0 = {(0, 0), (1, 1)}                                  # f and g correlated (e.g. same origin)
labels = {'r': dict(obs=True, step={x: [x] for x in [(a, b) for a in dom for b in dom]}, R=(1,),
                    rc=None)}
S = System([dom, dom], X0, labels)
M = Monitor((0, 0), lambda q, o: (q[0], o[2][0]))      # monitor carries f, copies g
h = (('r', 0, (0,)),)
check('CE2_before_U', status(est_recursive(S, ()), 0, 0) == 'U', '')
check('CE2_after_GC', status(est_recursive(S, h), 0, M.run(h)[0]) == 'GC',
      'f neither READ nor updated; READ of g refines the consistent set')

# CE2b -- refinement through a return code (permission-check outcome) with no READ at all.
labels = {'c': dict(obs=True, step={(v,): [(v,)] for v in (0, 1)}, R=(),
                    rc={(0,): 0, (1,): 1})}             # rc=0 iff f==0 (like a privilege check)
S = System([(0, 1)], {(0,), (1,)}, labels)
M = Monitor((0,), lambda q, o: q)
h = (('c', 0, ()),)
check('CE2b_before_U', status(est_recursive(S, ()), 0, 0) == 'U', '')
check('CE2b_after_GC', status(est_recursive(S, h), 0, 0) == 'GC', 'rc=0 rules out f=1')

# CE3 -- different functions that agree on reachable/consistent inputs: kernel identity, monitor
# maps 2->0, consistent domain {0,1}: GC preserved although functions differ (v2 necessity case iii).
kid = {0: 0, 1: 1, 2: 2}
mdiff = {0: 0, 1: 1, 2: 0}
S, M = one_field((0, 1, 2), {1}, kid, mdiff, 1)
h = (('a', 0, ()),)
check('CE3_before_GC', status(est_recursive(S, ()), 0, 1) == 'GC', '')
check('CE3_after_GC', status(est_recursive(S, h), 0, M.run(h)[0]) == 'GC', 'functions differ only off-domain')

# CE4 -- reset on the restricted consistent domain only: kernel maps 1,2->2 but 0->0 (non-constant),
# monitor resets to 2; X0={1,2}; monitor wrong before.
k4 = {0: 0, 1: 2, 2: 2}
S, M = one_field((0, 1, 2), {1, 2}, k4, {0: 2, 1: 2, 2: 2}, 0)
check('CE4_before_GI', status(est_recursive(S, ()), 0, 0) == 'GI', '')
check('CE4_after_GC', status(est_recursive(S, h), 0, M.run(h)[0]) == 'GC',
      'kernel not globally constant; constant on the consistent domain')

# CE5 -- unobserved transition breaks CARRY-MATCH: GC at h, an unobserved step may change f.
S, M = one_field((0, 1, 2), {1}, kid, kid, 1, unobs={0: 0, 1: 2, 2: 2})
check('CE5_before_GC_on_E', status(est_recursive(S, ()), 0, 1) == 'GC', '')
check('CE5_after_U', status(est_recursive(S, h), 0, M.run(h)[0]) == 'U',
      'same fn, coherent before, yet not GC: the unobserved step is not covered by A-obs')

# CE6 -- empty consistent set: history impossible under the model (e.g. a dropped event or wrong
# semantics). Universal statements are vacuous; status EMPTY must be reported, not GC.
S, M = one_field((0, 1), {0}, {0: 0, 1: 1}, {0: 0, 1: 1}, 0, read=True)
h_bad = (('a', 0, (1,)),)                               # READ says 1, but the model only allows 0
check('CE6_empty', status(est_recursive(S, h_bad), 0, M.run(h_bad)[0]) == 'EMPTY',
      'model-inconsistent history flagged')

# CE7 -- initial conditions: identical system, only X0 differs; GC vs U at the empty history.
S1, _ = one_field((0, 1), {0}, kid, kid, 0)
S2, _ = one_field((0, 1), {0, 1}, kid, kid, 0)
check('CE7_known_init_GC', status(est_recursive(S1, ()), 0, 0) == 'GC', '')
check('CE7_unknown_init_U', status(est_recursive(S2, ()), 0, 0) == 'U', '')

# W8 -- persistence holds under Cor 4.2 assumptions (same injective fn, no READ, witness survives).
perm = {0: 1, 1: 2, 2: 0}
S, M = one_field((0, 1, 2), {0, 1}, perm, perm, 0)
for n in range(1, 5):
    hn = tuple([('a', 0, ())] * n)
    check(f'W8_persist_{n}', status(est_recursive(S, hn), 0, M.run(hn)[0]) == 'U', 'injective carry')

# W9 -- determined but wrong => GI (Cor 1): reconstruction defect, fixable without new observations.
S, M = one_field((0, 1, 2), {1}, kid, {0: 2, 1: 2, 2: 2}, 1)   # monitor 'resets' wrongly
hn = (('a', 0, ()),)
E = est_recursive(S, hn)
check('W9_determined', determined(E, 0), '')
check('W9_GI', status(E, 0, M.run(hn)[0]) == 'GI', 'D1-like: determined value, wrong reconstruction')

for n, ok, note in results:
    print(f"{'PASS' if ok else 'FAIL'}  {n:24s} {note}")
print(f"{sum(r[1] for r in results)}/{len(results)} assertions passed")
