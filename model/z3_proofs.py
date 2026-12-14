#!/usr/bin/env python3
"""Machine-checked one-step lemmas of MODEL_v3 over UNBOUNDED (uninterpreted) state and value sorts.
Each lemma is proved by showing its negation UNSAT. The bounded checks in check_v3.py complement these
(they also exercise the history/estimator layer, which is not encoded here).
Encoding: State, Val, Obs uninterpreted sorts; fld: State->Val (the scored field);
pre(x): x in UR(E(h)); step(x,y): y is an o-successor of x with observation o;
post(y) := exists x. pre(x) and step(x,y)  (Lemma R, by definition of the estimator).
"""
from z3 import (DeclareSort, Function, BoolSort, Const, Consts, ForAll, Exists, Implies, And, Not,
                Solver, unsat, Or)

State = DeclareSort('State')
Val = DeclareSort('Val')
fld = Function('fld', State, Val)
fld2 = Function('fld2', State, Val)          # a second field (cross-field lemmas)
pre = Function('pre', State, BoolSort())
step = Function('step', State, State, BoolSort())
x, y, z = Consts('x y z', State)
v, v2, r, c = Consts('v v2 r c', Val)
phi = Function('phi', Val, Val)


def post(yy):
    xx = Const('xx', State)
    return Exists([xx], And(pre(xx), step(xx, yy)))


def GC_pre(val):
    return ForAll([x], Implies(pre(x), fld(x) == val))


def GC_post(val):
    return ForAll([y], Implies(post(y), fld(y) == val))


def prove(name, hyp, concl):
    s = Solver()
    s.set('timeout', 60000)
    s.add(hyp)
    s.add(Not(concl))
    res = s.check()
    print(f"{'PROVED' if res == unsat else 'NOT PROVED (' + str(res) + ')'}  {name}")
    return res == unsat


ok = True
# S1 READ: every o-successor has f = r (the observation carries r), monitor sets v2 = r.
ok &= prove('S1 READ => GC after',
            And(ForAll([x, y], Implies(step(x, y), fld(y) == r)), v2 == r), GC_post(v2))
# S2 RESET-MATCH on the consistent domain: kernel sets f=c from every consistent pre-state.
ok &= prove('S2 RESET-MATCH (consistent domain) => GC after',
            And(ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == c)), v2 == c), GC_post(v2))
# S3 CARRY-MATCH: GC before, kernel f' = phi(f) on consistent pre-states, monitor v2 = phi(v).
# No injectivity of phi assumed.
ok &= prove('S3 CARRY-MATCH (no injectivity) => GC after',
            And(GC_pre(v), ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == phi(fld(x)))),
                v2 == phi(v)), GC_post(v2))
# S3j joint carry-match over fields {f, f2}: kernel f' = psi(f, f2).
psi = Function('psi', Val, Val, Val)
w = Const('w', Val)
ok &= prove('S3j JOINT CARRY-MATCH => GC after',
            And(ForAll([x], Implies(pre(x), And(fld(x) == v, fld2(x) == w))),
                ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == psi(fld(x), fld2(x)))),
                v2 == psi(v, w)), GC_post(v2))
# Restoration theorem (T4, exact): GC after <=> every consistent pre-state's o-successors have f=v2.
ok &= prove('T4 => direction',
            GC_post(v2), ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == v2)))
ok &= prove('T4 <= direction',
            ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == v2)), GC_post(v2))
# Cor 4.2 persistence: a witness w0 (pre, f != v) with an o-successor; same INJECTIVE phi on both
# sides => not GC after.
w0, y0 = Consts('w0 y0', State)
ok &= prove('Cor4.2 injective same-fn persistence => not GC after',
            And(pre(w0), fld(w0) != v, step(w0, y0),
                ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == phi(fld(x)))),
                ForAll([v, w], Implies(phi(v) == phi(w), v == w)),
                v2 == phi(Const('vm', Val)), Const('vm', Val) == v),
            Not(GC_post(v2)))
# Negative control: the same persistence claim WITHOUT injectivity must NOT be provable (CE1).
ok_neg = not prove('[control, expected NOT PROVED] persistence without injectivity',
                   And(pre(w0), fld(w0) != v, step(w0, y0),
                       ForAll([x, y], Implies(And(pre(x), step(x, y)), fld(y) == phi(fld(x)))),
                       v2 == phi(v)),
                   Not(GC_post(v2)))
# Negative control: v2 necessity ("no READ, no RESET, not GC before => not GC after") is not provable.
ok_neg &= not prove('[control, expected NOT PROVED] v2 necessity without READ/RESET',
                    And(pre(w0), fld(w0) != v, Not(ForAll([x, y], Implies(step(x, y), fld(y) == c)))),
                    Not(GC_post(v2)))
print('ALL LEMMAS PROVED' if ok else 'SOME LEMMA NOT PROVED',
      '| negative controls behave as expected' if ok_neg else '| NEGATIVE CONTROL UNEXPECTED')
