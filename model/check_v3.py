#!/usr/bin/env python3
"""Bounded verification of MODEL_v3 and refutation search for MODEL.md / MODEL_v2.md claims.

Usage: python3 -I check_v3.py [n_systems] [seed] [max_obs]
Every check is over randomly generated finite systems (seeded, reproducible) PLUS an exhaustive
sweep of all single-field, single-label systems over a 3-value domain (see sweep_exhaustive).
Nothing here is specific to Linux credentials.
"""
import itertools
import json
import random
import sys
from collections import Counter

sys.path.insert(0, __import__('os').path.dirname(__file__))
from lts import System, Monitor, est_recursive, est_bruteforce, histories, status, determined  # noqa

# ------------------------------------------------------------------------------------------------
# Random generation


def rand_fn(dom, rng):
    kind = rng.choice(['id', 'const', 'perm', 'any', 'any', 'noninj'])
    d = list(dom)
    if kind == 'id':
        return {a: a for a in d}, kind
    if kind == 'const':
        c = rng.choice(d)
        return {a: c for a in d}, kind
    if kind == 'perm':
        p = d[:]
        rng.shuffle(p)
        return dict(zip(d, p)), kind
    if kind == 'noninj' and len(d) >= 3:
        # non-constant, non-injective: collapse two values, keep a third distinct
        a, b, c = rng.sample(d, 3)
        m = {x: rng.choice(d) for x in d}
        m[a] = m[b] = rng.choice(d)
        while m[c] == m[a]:
            m[c] = rng.choice(d)
        return m, 'noninj'
    return {a: rng.choice(d) for a in d}, 'any'


def gen_system(rng, separable=False):
    k = rng.choice([1, 2, 2]) if not separable else 2
    doms = [tuple(range(rng.choice([2, 3, 3]))) for _ in range(k)]
    X = list(itertools.product(*doms))
    nobs = rng.choice([1, 2, 3])
    nun = 0 if separable else rng.choice([0, 0, 1])
    labels = {}
    meta = {}
    for i in range(nobs + nun):
        name = f"a{i}" if i < nobs else f"u{i}"
        is_obs = i < nobs
        # kernel update: per field either field-local function or cross-field table; maybe nondet
        local = {}
        step = {}
        cross = (not separable) and rng.random() < 0.35
        nondet = (not separable) and rng.random() < 0.15
        for f in range(k):
            local[f] = rand_fn(doms[f], rng)
        if separable and not is_obs:
            for f in range(k):
                local[f] = ({a: a for a in doms[f]}, 'id')
        for x in X:
            if (not separable) and rng.random() < 0.1:
                step[x] = []            # label disabled in x (e.g. EPERM path modelled as no-op elsewhere)
                continue
            if cross:
                x2 = tuple(rng.choice(doms[f]) for f in range(k))
            else:
                x2 = tuple(local[f][0][x[f]] for f in range(k))
            succs = [x2]
            if nondet:
                succs.append(tuple(rng.choice(doms[f]) for f in range(k)))
            step[x] = sorted(set(succs))
        if separable:
            R = tuple(f for f in range(k) if rng.random() < 0.3)
            # rc may depend only on field 1 (not on field 0, the scored field)
            rc = None if rng.random() < 0.5 else {x: (x[1] % 2) for x in X}
        else:
            R = tuple(f for f in range(k) if rng.random() < 0.35)
            r = rng.random()
            rc = None if r < 0.5 else {x: rng.randint(0, 1) for x in X}
        labels[name] = dict(obs=is_obs, step=step, R=R, rc=rc)
        meta[name] = dict(local=None if cross else {f: local[f] for f in range(k)}, cross=cross)
    if separable:
        X0 = set(itertools.product(*[rng.sample(d, rng.randint(1, len(d))) for d in doms]))
    else:
        X0 = set(rng.sample(X, rng.randint(1, len(X))))
    return System(doms, X0, labels), meta


def gen_monitor(sys_, meta, rng, separable=False):
    k = sys_.k
    q0 = tuple(rng.choice(d) for d in sys_.doms)
    table = {}
    for s in sys_.obs_labels:
        L = sys_.labels[s]
        per = {}
        for f in range(k):
            m = meta[s]['local']
            if f in L['R'] and (separable or rng.random() < 0.85):
                per[f] = ('read',)
            elif m is not None and rng.random() < 0.5:
                per[f] = ('fn', m[f][0])            # same function as the kernel (field-local)
            elif separable or rng.random() < 0.6:
                per[f] = ('fn', rand_fn(sys_.doms[f], rng)[0])
            else:
                per[f] = ('tab', {(q, rc): rng.choice(sys_.doms[f])
                                  for q in itertools.product(*sys_.doms) for rc in (0, 1)})
        table[s] = per

    def upd(q, o):
        s, rc, rv = o
        L = sys_.labels[s]
        out = []
        for f in range(k):
            p = table[s][f]
            if p[0] == 'read':
                out.append(rv[L['R'].index(f)])
            elif p[0] == 'fn':
                out.append(p[1][q[f]])
            else:
                out.append(p[1][(q, rc)])
        return tuple(out)
    return Monitor(q0, upd), table


# ------------------------------------------------------------------------------------------------
# Step predicates


def read_f(sys_, o, f, v2):
    s, rc, rv = o
    R = sys_.labels[s]['R']
    return f in R and rv[R.index(f)] == v2


def kernel_global_local_fn(sys_, s, f):
    """If the kernel's effect of label s on f is a field-local function phi(x[f]) over ALL states
    (deterministic), return phi; else None."""
    phi = {}
    for x in sys_.X:
        for x2 in sys_.succ(x, s):
            if x[f] in phi and phi[x[f]] != x2[f]:
                return None
            phi[x[f]] = x2[f]
    return phi


def monitor_resets(sys_, mon, o, f):
    vals = {mon.upd(q, o)[f] for q in itertools.product(*sys_.doms)}
    return next(iter(vals)) if len(vals) == 1 else None


def s2_global(sys_, mon, o, f):
    """v2 RESET-MATCH: kernel sets f to constant c from every state (all of X), monitor sets c for
    every monitor state."""
    s = o[0]
    vals = {x2[f] for x in sys_.X for x2 in sys_.succ(x, s)}
    c = monitor_resets(sys_, mon, o, f)
    return len(vals) == 1 and c is not None and c in vals


def s2_consistent(sys_, mon, E, o, f):
    """RESET-MATCH restricted to the consistent pre-set UR(E) (restricted reachable domain)."""
    s = o[0]
    vals = {x2[f] for x in sys_.UR(E) for x2 in sys_.succ(x, s)}
    c = monitor_resets(sys_, mon, o, f)
    return len(vals) == 1 and c is not None and c in vals


def s3_v2(sys_, mon, q, E, o, f, use_UR=True):
    """v2 CARRY-MATCH: f guaranteed coherent before; kernel applies a field-local function phi
    (over all states); monitor applies the same phi to its value."""
    pre = sys_.UR(E) if use_UR else E
    if status(pre, f, q[f]) != 'GC':
        return False
    phi = kernel_global_local_fn(sys_, o[0], f)
    if phi is None:
        return False
    return q[f] in phi and mon.upd(q, o)[f] == phi[q[f]]


def s3_joint(sys_, mon, q, E, o, f):
    """Joint CARRY-MATCH over a field set F containing f: all fields in F guaranteed coherent on
    UR(E); kernel's f-update is a function of x|F over all states; monitor's new f equals that
    function applied to q|F. Tries all F containing f."""
    pre = sys_.UR(E)
    k = sys_.k
    for r in range(1, k + 1):
        for F in itertools.combinations(range(k), r):
            if f not in F:
                continue
            if any(status(pre, g, q[g]) != 'GC' for g in F):
                continue
            phi = {}
            ok = True
            for x in sys_.X:
                for x2 in sys_.succ(x, o[0]):
                    key = tuple(x[g] for g in F)
                    if key in phi and phi[key] != x2[f]:
                        ok = False
                    phi[key] = x2[f]
            if not ok:
                continue
            key = tuple(q[g] for g in F)
            if key in phi and mon.upd(q, o)[f] == phi[key]:
                return True
    return False


# ------------------------------------------------------------------------------------------------
# Main verification over one (system, monitor)


def verify(sys_, mon, max_obs, C, examples, check_bf=True):
    hs = histories(sys_, max_obs)
    if check_bf:
        bf = est_bruteforce(sys_, max_obs)
        for h, E in hs:
            if bf.get(h, frozenset()) != E:
                C['FAIL_lemma_recursive_estimator'] += 1
        # brute force must not contain histories the observer missed
        hset = {h for h, _ in hs}
        for h, E in bf.items():
            if E and h not in hset:
                C['FAIL_lemma_recursive_estimator_missing'] += 1
        C['chk_lemma_recursive_estimator'] += len(hs)
    k = sys_.k
    for h, E in hs:
        q = mon.run(h)
        for f in range(k):
            st = status(E, f, q[f])
            D = determined(E, f)
            C['views'] += 1
            C['status_' + st] += 1
            # T1 determinacy decomposition
            uniq = next(iter({x[f] for x in E})) if D else None
            if (st == 'GC') != (D and q[f] == uniq):
                C['FAIL_T1'] += 1
            # Cor 1: uncertainty only without determinacy; determined => GC or GI
            if st == 'U' and D:
                C['FAIL_Cor1'] += 1
            if D and st not in ('GC', 'GI'):
                C['FAIL_Cor1b'] += 1
            # Prop 1: actual vs guaranteed (each x in E is the endpoint of some actual run)
            for x in E:
                if st == 'GC' and x[f] != q[f]:
                    C['FAIL_P1_gc'] += 1
                if st == 'GI' and x[f] == q[f]:
                    C['FAIL_P1_gi'] += 1
            if st == 'U':
                C['actual_coherent_but_not_GC_exists'] += 1
            # T2 estimator optimality: estimator value = uniq when D; GC(any mon) => D
            if st == 'GC' and not D:
                C['FAIL_T2'] += 1
        # step-level checks
        if len(h) >= max_obs:
            continue
        for o in sys_.enabled_obs(E):
            E2 = sys_.post(E, o)
            if not E2:
                continue
            q2 = mon.upd(q, o)
            UR = sys_.UR(E)
            for f in range(k):
                st1 = status(E, f, q[f])
                st2 = status(E2, f, q2[f])
                gc2 = st2 == 'GC'
                C['steps'] += 1
                # T3 exact one-step criterion
                crit = all(x2[f] == q2[f] for x in UR for x2 in sys_.succ(x, o[0])
                           if sys_.obs(x, o[0], x2) == o)
                if crit != gc2:
                    C['FAIL_T3_exact'] += 1
                rd = read_f(sys_, o, f, q2[f])
                s2g = s2_global(sys_, mon, o, f)
                s2c = s2_consistent(sys_, mon, E, o, f)
                s3 = s3_v2(sys_, mon, q, E, o, f, use_UR=True)
                s3_noUR = s3_v2(sys_, mon, q, E, o, f, use_UR=False)
                s3j = s3_joint(sys_, mon, q, E, o, f)
                # sufficient conditions (v3)
                for name, cond in (('S1', rd), ('S2g', s2g), ('S2c', s2c), ('S3', s3), ('S3j', s3j)):
                    if cond:
                        C['hit_' + name] += 1
                        if not gc2:
                            C['FAIL_suff_' + name] += 1
                # A-obs is needed: S3 with GC only on E (not on UR(E)) can fail
                if s3_noUR and not gc2:
                    C['CE_S3_without_Aobs'] += 1
                    examples.setdefault('CE_S3_without_Aobs', (sys_, mon, h, o, f))
                # v2 necessity claim: not(S1 or S2 or S3) => not GC after
                if gc2 and not (rd or s2g or s3):
                    C['CE_v2_necessity'] += 1
                    kind = classify_restoration(sys_, mon, q, E, o, f, q2, st1)
                    C['CE_v2_necessity_kind_' + kind] += 1
                    examples.setdefault('CE_v2_necessity_' + kind, (sys_, mon, h, o, f))
                # v2 persistence claim: not GC before, and neither READ nor RESET-MATCH => not GC after
                if st1 != 'GC':
                    C['steps_from_notGC'] += 1
                    if gc2:
                        kind = classify_restoration(sys_, mon, q, E, o, f, q2, st1)
                        C['restore_' + kind] += 1
                        if not (rd or s2g):
                            C['CE_v2_persistence'] += 1
                            examples.setdefault('CE_v2_persistence_' + kind, (sys_, mon, h, o, f))
                        if not rd:
                            C['CE_v1_only_READ_restores'] += 1
                    # T4 restoration: every witness eliminated or converges (exact)
                    W = [x for x in UR if x[f] != q[f]]
                    ok = all(all(x2[f] == q2[f] for x2 in sys_.succ(x, o[0])
                                 if sys_.obs(x, o[0], x2) == o) for x in UR)
                    if ok != gc2:
                        C['FAIL_T4'] += 1
                    # Cor 4.1: a surviving witness successor with wrong value => not GC
                    surv = any(x2[f] != q2[f] for x in W for x2 in sys_.succ(x, o[0])
                               if sys_.obs(x, o[0], x2) == o)
                    if surv and gc2:
                        C['FAIL_Cor41'] += 1
                    # Cor 4.2 (persistence under explicit assumptions): no READ of f, kernel and monitor
                    # apply the same field-local INJECTIVE phi, and some witness survives o => not GC
                    phi = kernel_global_local_fn(sys_, o[0], f)
                    if (not rd and phi is not None and len(set(phi.values())) == len(phi)
                            and q2[f] == phi.get(q[f], None)):
                        wsurv = any(sys_.obs(x, o[0], x2) == o for x in W for x2 in sys_.succ(x, o[0]))
                        if wsurv:
                            C['chk_Cor42'] += 1
                            if gc2:
                                C['FAIL_Cor42'] += 1


def classify_restoration(sys_, mon, q, E, o, f, q2, st1):
    UR = sys_.UR(E)
    if read_f(sys_, o, f, q2[f]):
        return 'READ'
    if s2_global(sys_, mon, o, f):
        return 'RESET_GLOBAL'
    if s2_consistent(sys_, mon, E, o, f):
        return 'RESET_ON_CONSISTENT_DOMAIN'
    # did the observation eliminate states? (refinement)
    surv = {x for x in UR for x2 in sys_.succ(x, o[0]) if sys_.obs(x, o[0], x2) == o}
    refined = surv != set(UR)
    phi = kernel_global_local_fn(sys_, o[0], f)
    same_fn = phi is not None and q2[f] == phi.get(q[f])
    if st1 == 'GC':
        # coherent before but not by S3: kernel and monitor functions differ globally (or are
        # cross-field) yet agree on the consistent inputs
        return 'DIFFERENT_FNS_AGREE_ON_CONSISTENT' + ('+REFINE' if refined else '')
    if same_fn and phi is not None and len(set(phi.values())) < len(phi):
        return 'SAME_NONINJECTIVE_FN_COLLAPSE' + ('+REFINE' if refined else '')
    if refined:
        return 'OBSERVATION_REFINEMENT'
    return 'OTHER_COLLAPSE'


# ------------------------------------------------------------------------------------------------
# Theorem 5: field-separable systems, composition criterion


def verify_separable(sys_, mon, table, max_obs, C):
    """Scored field f=0. Separable: kernel f-update field-local deterministic, never disabled,
    unobservable labels identity, rc independent of f, X0 product. Monitor field-local on f.
    T5: GC(h,f) iff [last READ at k with value r: Phi(r) == Psi(r)]
                    [no READ: Phi constant on X0_f and equal to Psi(m0_f)]."""
    f = 0
    for h, E in histories(sys_, max_obs):
        q = mon.run(h)
        st = status(E, f, q[f])
        # find last READ of f
        k = None
        for i, o in enumerate(h):
            if f in sys_.labels[o[0]]['R']:
                k = i
        def phi_of(s):
            return {a: sys_.succ(next(x for x in sys_.X if x[f] == a), s)[0][f] for a in sys_.doms[f]}

        def psi_of(s):
            p = table[s][f]
            return None if p[0] == 'read' else p[1]
        if k is not None:
            o = h[k]
            r = o[2][sys_.labels[o[0]]['R'].index(f)]
            a = b = r
            rest = h[k + 1:]
            for o2 in rest:
                a = phi_of(o2[0])[a]
                b = psi_of(o2[0])[b]
            pred = (a == b)
        else:
            X0f = {x[f] for x in sys_.X0}
            imgs = set()
            for r in X0f:
                a = r
                for o2 in h:
                    a = phi_of(o2[0])[a]
                imgs.add(a)
            b = mon.q0[f]
            for o2 in h:
                b = psi_of(o2[0])[b]
            pred = (imgs == {b})
        C['T5_views'] += 1
        if k is not None:
            C['T5_views_with_READ'] += 1
            if st == 'U':
                C['FAIL_T5_cor_noU_after_READ'] += 1
        if pred != (st == 'GC'):
            C['FAIL_T5'] += 1


# ------------------------------------------------------------------------------------------------
# Exhaustive sweep: ALL single-field, single-observable-label systems over domain {0,1,2}:
# kernel function (27) x monitor function (27) x X0 (7 non-empty subsets) x monitor init (3)
# x READ flag (2), histories up to length 3. Plus the same with a second, unobservable label that
# applies an arbitrary function (27) -- to exercise unobserved transitions; in that sweep the monitor
# function is restricted to {same as kernel, identity, constant 0} to bound run time.


def sweep_exhaustive(C, examples, with_unobs=False):
    dom = (0, 1, 2)
    fns = [dict(zip(dom, t)) for t in itertools.product(dom, repeat=3)]
    subsets = [set(s) for r in (1, 2, 3) for s in itertools.combinations(dom, r)]
    ufns = fns if with_unobs else [None]
    for kf in fns:
        mfs = fns if not with_unobs else [kf, {0: 0, 1: 1, 2: 2}, {0: 0, 1: 0, 2: 0}]
        for mf in mfs:
            for X0 in subsets:
                for m0 in dom:
                    for readflag in (False, True):
                        for uf in ufns:
                            labels = {'a': dict(obs=True, step={(v,): [(kf[v],)] for v in dom},
                                                R=(0,) if readflag else (), rc=None)}
                            if uf is not None:
                                labels['u'] = dict(obs=False, step={(v,): [(uf[v],)] for v in dom},
                                                   R=(), rc=None)
                            S = System([dom], {(v,) for v in X0}, labels)
                            mfc = mf

                            def upd(q, o, mfc=mfc):
                                return (o[2][0],) if o[2] else (mfc[q[0]],)
                            M = Monitor((m0,), upd)
                            verify(S, M, 3, C, examples, check_bf=False)


def describe(ex):
    sys_, mon, h, o, f = ex
    E = est_recursive(sys_, h)
    q = mon.run(h)
    E2 = sys_.post(E, o)
    q2 = mon.upd(q, o)
    lab = {}
    for s, L in sys_.labels.items():
        lab[s] = dict(obs=L['obs'], R=list(L['R']),
                      step={str(x): [list(y) for y in v] for x, v in L['step'].items()},
                      rc=None if L.get('rc') is None else {str(x): r for x, r in L['rc'].items()})
    return dict(doms=[list(d) for d in sys_.doms], X0=sorted(map(list, sys_.X0)), labels=lab,
                history=[list(map(str, x)) for x in h], obs=str(o), field=f,
                E_before=sorted(map(list, E)), UR_before=sorted(map(list, sys_.UR(E))),
                monitor_before=list(q), E_after=sorted(map(list, E2)), monitor_after=list(q2),
                status_before=status(E, f, q[f]), status_after=status(E2, f, q2[f]))


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261214
    max_obs = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    rng = random.Random(seed)
    C = Counter()
    examples = {}
    for i in range(n):
        S, meta = gen_system(rng)
        M, _ = gen_monitor(S, meta, rng)
        verify(S, M, max_obs, C, examples, check_bf=True)
    CS = Counter()
    for i in range(n):
        S, meta = gen_system(rng, separable=True)
        M, table = gen_monitor(S, meta, rng, separable=True)
        verify_separable(S, M, table, max_obs + 1, CS)
    CE = Counter()
    sweep_exhaustive(CE, examples, with_unobs=False)
    CU = Counter()
    sweep_exhaustive(CU, examples, with_unobs=True)
    out = dict(seed=seed, n_random_systems=n, max_obs=max_obs,
               random=dict(sorted(C.items())), separable=dict(sorted(CS.items())),
               exhaustive_1field_1label=dict(sorted(CE.items())),
               exhaustive_1field_1label_plus_unobserved=dict(sorted(CU.items())))
    fails = {k: v for part in (C, CS, CE, CU) for k, v in part.items() if k.startswith('FAIL')}
    out['FAILURES'] = fails
    out['examples'] = {k: describe(v) for k, v in sorted(examples.items())}
    print(json.dumps(out, indent=1, default=str))


if __name__ == '__main__':
    main()
