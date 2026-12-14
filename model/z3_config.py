#!/usr/bin/env python3
"""z3 proofs (unbounded uninterpreted sorts) for the configuration theorems, MODEL_v3.1 §11.
P1/P2 = consistent sets under the coarser (k1) and finer (k2) configuration. Inductive step of C1:
if P2 is a subset of P1 before a kernel step, it is after. Case A: the step's label is observed by both
(same observation o). Case B: observed only by k2 (k1 treats it as unobservable; its estimate is closed
under that label). C3: from C1 + definitions."""
from z3 import (DeclareSort, Function, BoolSort, Consts, Const, ForAll, Exists, Implies, And, Not, Solver, unsat)

S = DeclareSort('State')
V = DeclareSort('Val')
fld = Function('fld', S, V)
P1 = Function('P1', S, BoolSort())
P2 = Function('P2', S, BoolSort())
stepo = Function('stepo', S, S, BoolSort())     # successor via the label WITH observation o
stepany = Function('stepany', S, S, BoolSort())  # successor via the label with ANY observation
x, y = Consts('x y', S)


def prove(name, hyp, concl):
    s = Solver()
    s.add(hyp, Not(concl))
    r = s.check()
    print(('PROVED  ' if r == unsat else f'NOT PROVED ({r})  ') + name)
    return r == unsat


sub = ForAll([x], Implies(P2(x), P1(x)))
ok = True
# Case A: both observe o.  post_i(y) = exists x. P_i(x) and stepo(x,y)
xa = Const('xa', S)
post1A = lambda yy: Exists([xa], And(P1(xa), stepo(xa, yy)))
post2A = lambda yy: Exists([xa], And(P2(xa), stepo(xa, yy)))
ok &= prove('C1 step, label observed by both', sub, ForAll([y], Implies(post2A(y), post1A(y))))
# Case B: only k2 observes. k2: post2 = exists x. P2(x) and stepo(x,y); stepo implies stepany.
# k1 (label unobservable): its estimate Q1 contains P1 and is closed under stepany.
Q1 = Function('Q1', S, BoolSort())
hypB = And(sub, ForAll([x, y], Implies(stepo(x, y), stepany(x, y))),
           ForAll([x], Implies(P1(x), Q1(x))), ForAll([x, y], Implies(And(Q1(x), stepany(x, y)), Q1(y))))
ok &= prove('C1 step, label observed only by the finer configuration', hypB,
            ForAll([y], Implies(post2A(y), Q1(y))))
# Case C (added after the in-project AI referee review): a label unobservable to BOTH configurations,
# i.e. closure monotonicity. k2's unobservable steps are among k1's (Sigma_u(k2) subset of Sigma_u(k1)).
# Inductive step of UR_k2(P2) subset of Q1: from a state in Q1, a k2-unobservable step stays in Q1.
# (UR is the least closed superset; every element is reached by a finite chain, so this step plus the
# base case P2 subset of Q1 gives the inclusion by induction on chain length.)
stepu1 = Function('stepu1', S, S, BoolSort())   # steps by labels unobservable to k1
stepu2 = Function('stepu2', S, S, BoolSort())   # steps by labels unobservable to k2
hypC0 = And(sub, ForAll([x], Implies(P1(x), Q1(x))),
            ForAll([x, y], Implies(stepu2(x, y), stepu1(x, y))),
            ForAll([x, y], Implies(And(Q1(x), stepu1(x, y)), Q1(y))))
ok &= prove('C1 base: P2 subset of closed k1 estimate', hypC0, ForAll([x], Implies(P2(x), Q1(x))))
ok &= prove('C1 step, label unobservable to both (closure monotonicity)', hypC0,
            ForAll([y], Implies(Exists([xa], And(Q1(xa), stepu2(xa, y))), Q1(y))))
ok_neg2 = not prove('[control, expected NOT PROVED] closure monotonicity when k2 hides a label k1 observes',
                    And(sub, ForAll([x], Implies(P1(x), Q1(x))),
                        ForAll([x, y], Implies(And(Q1(x), stepu1(x, y)), Q1(y)))),
                    ForAll([y], Implies(Exists([xa], And(Q1(xa), stepu2(xa, y))), Q1(y))))
# C3: if GC under k1 (all P1 states have f=v1) and P2 subset P1 and P2 non-empty, then f is determined
# under k2 with value v1; so a k2 monitor value v2 != v1 is guaranteed incoherent (reconstruction defect).
v1, v2 = Consts('v1 v2', V)
w = Const('w', S)
hypC = And(sub, ForAll([x], Implies(P1(x), fld(x) == v1)), P2(w), v2 != v1)
ok &= prove('C3 GC with less capture & different value with more capture => GI (determined, wrong)',
            hypC, And(ForAll([x], Implies(P2(x), fld(x) == v1)), ForAll([x], Implies(P2(x), fld(x) != v2))))
# Negative control: the converse of C1 (P1 subset of P2 after the step) must not be provable.
ok_neg = not prove('[control, expected NOT PROVED] converse of C1', sub,
                   ForAll([y], Implies(post1A(y), post2A(y))))
print('ALL PROVED' if ok else 'SOME NOT PROVED', '| controls OK' if (ok_neg and ok_neg2) else '| CONTROL UNEXPECTED')
