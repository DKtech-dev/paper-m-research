#!/usr/bin/env python3
"""Bounded verification of the configuration theorems (MODEL_v3.1 §11), paper M, 2026-12-14.
Two configurations share the kernel and the monitor code; configuration k1 observes a SUBSET of the
labels observed by k2 (labels in k2 minus k1 become unobservable). Views are taken at a marker label
'm' (identity, observable in both). For every run ending in 'm' we compare the k1 and k2 estimates.
Checked:
  C1  E_k2(h2) is a subset of E_k1(h1)            (information monotonicity)
  C1' D_k1 implies D_k2                            (determinacy monotone)
  C3  GC_k1 and not GC_k2  implies  D_k2 and GI_k2 (non-monotonicity certifies a reconstruction defect)
  C3' estimator monitor M* (reconstruction-correct): GC_k1 implies GC_k2
Counted (existence, C2): views where a fixed monitor is GC with fewer observations but not with more,
and vice versa.  Usage: python3 -I check_config.py [n_systems] [seed] [max_len]"""
import itertools
import json
import os
import random
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(__file__))
from lts import System, Monitor, est_recursive, status, determined  # noqa
from check_v3 import gen_system, gen_monitor  # noqa


def with_obs(sys_, observable):
    labels = {s: dict(L, obs=(s in observable)) for s, L in sys_.labels.items()}
    return System(sys_.doms, sys_.X0, labels)


def add_marker(sys_):
    labels = dict(sys_.labels)
    labels['m'] = dict(obs=True, step={x: [x] for x in sys_.X}, R=(), rc=None)
    return System(sys_.doms, sys_.X0, labels)


def runs_ending_in_marker(sys_, max_len):
    """Yield (labels, states) for all runs x0 -s1-> ... -m-> with at most max_len steps before m."""
    frontier = [((), (x0,)) for x0 in sys_.X0]
    for _ in range(max_len + 1):
        nxt = []
        for labs, sts in frontier:
            x = sts[-1]
            yield labs + ('m',), sts + (x,)
            for s in sys_.labels:
                if s == 'm':
                    continue
                for y in sys_.succ(x, s):
                    nxt.append((labs + (s,), sts + (y,)))
        frontier = nxt


def project(sys_, labs, sts):
    h = []
    for i, s in enumerate(labs):
        if sys_.labels[s]['obs']:
            h.append(sys_.obs(sts[i], s, sts[i + 1]))
    return tuple(h)


def estimator_value(E, f):
    vals = {x[f] for x in E}
    return next(iter(vals)) if len(vals) == 1 else None


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261215
    max_len = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    rng = random.Random(seed)
    C = Counter()
    witness = {}
    for _ in range(n):
        base, meta = gen_system(rng)
        mon, _ = gen_monitor(base, meta, rng)
        base = add_marker(base)
        labs = [s for s in base.labels if s != 'm']
        obs2 = {s for s in labs if base.labels[s]['obs']} | {'m'}
        # k1: drop a random non-empty subset of k2's observable labels (except the marker)
        cand = sorted(obs2 - {'m'})
        if not cand:
            continue
        drop = set(rng.sample(cand, rng.randint(1, len(cand))))
        obs1 = obs2 - drop
        S1, S2 = with_obs(base, obs1), with_obs(base, obs2)

        def upd(q, o, mon=mon):
            return q if o[0] == 'm' else mon.upd(q, o)
        M = Monitor(mon.q0, upd)
        seen = set()
        for labs_r, sts in runs_ending_in_marker(base, max_len):
            h1, h2 = project(S1, labs_r, sts), project(S2, labs_r, sts)
            if (h1, h2) in seen:
                continue
            seen.add((h1, h2))
            E1, E2 = est_recursive(S1, h1), est_recursive(S2, h2)
            q1, q2 = M.run(h1), M.run(h2)
            C['views'] += 1
            if not E2 <= E1:
                C['FAIL_C1'] += 1
            for f in range(base.k):
                C['field_views'] += 1
                D1, D2 = determined(E1, f), determined(E2, f)
                if D1 and not D2:
                    C['FAIL_C1_determinacy'] += 1
                st1, st2 = status(E1, f, q1[f]), status(E2, f, q2[f])
                if st1 == 'GC' and st2 != 'GC':
                    C['C2_fixed_monitor_GC_lost_with_more_capture'] += 1
                    witness.setdefault('GC_lost_with_more_capture', (labs_r, sts, sorted(obs1), sorted(obs2), f))
                    if not (D2 and st2 == 'GI'):
                        C['FAIL_C3'] += 1
                if st1 != 'GC' and st2 == 'GC':
                    C['C2_fixed_monitor_GC_gained_with_more_capture'] += 1
                # actual-level version: actually coherent with less capture, actually incoherent with more
                if sts[-1][f] == q1[f] and sts[-1][f] != q2[f]:
                    C['actual_coherent_less_incoherent_more'] += 1
                    # is the richer configuration's failure a reconstruction defect (D2 and GI) or not?
                    if D2 and st2 == 'GI':
                        C['actual_flip_is_reconstruction_defect'] += 1
                    else:
                        C['actual_flip_NOT_certificate'] += 1
                        if st1 == 'GC':
                            C['FAIL_C3_actual_given_GC1'] += 1
                # C3': reconstruction-correct (estimator) monitor
                e1, e2 = estimator_value(E1, f), estimator_value(E2, f)
                if e1 is not None and e2 is None:
                    C['FAIL_C3prime'] += 1
    fails = {k: v for k, v in C.items() if k.startswith('FAIL')}
    print(json.dumps(dict(seed=seed, n=n, max_len=max_len, counts=dict(sorted(C.items())), FAILURES=fails,
                          example_GC_lost_with_more_capture=str(witness.get('GC_lost_with_more_capture'))),
                     indent=1))


if __name__ == '__main__':
    main()
