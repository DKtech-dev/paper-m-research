"""Supplementary local lemmas. Require actual SAT on controls and on the premises."""
from z3 import *
R=DeclareSort('Run'); V=DeclareSort('Value'); H=DeclareSort('History')
x,w=Consts('r w',R); a,b=Consts('a b',V)
rich,poor=Function('rich',R,H),Function('poor',R,H)
project=Function('project',H,H); value=Function('value',R,V)
eligible=Function('eligible',R,BoolSort())
def check(name,assumptions,conclusion,expected):
    s=Solver();s.set(timeout=10000);s.add(*assumptions)
    assert s.check()==sat,name
    s.add(Not(conclusion)); r=s.check(); print(name,r)
    assert r==expected,(name,r)
if not __debug__:raise SystemExit('assertions required')
coarse=ForAll(x,Implies(And(eligible(x),poor(x)==poor(w)),value(x)==a))
projection=ForAll(x,Implies(eligible(x),poor(x)==project(rich(x))))
fine=ForAll(x,Implies(And(eligible(x),rich(x)==rich(w)),value(x)!=b))
hyp=[eligible(w),coarse,a!=b]
check('common marker projection and coarse guarantee',hyp+[projection],fine,unsat)
check('no projection',hyp,fine,sat)
check('only actual agreement',[eligible(w),projection,value(w)==a,a!=b],fine,sat)
check('vacuous without feasibility',[coarse,Not(eligible(w))],value(w)==a,sat)
# Each output class has nonnegative mass. Refined groups 0,1 share a three-value alphabet.
m=[[Real(f'm{i}{j}') for j in range(3)] for i in range(2)]
def maximum(z):
    u,v,w=z
    return If(u>v,If(u>w,u,w),If(v>w,v,w))
mass=[x>=0 for row in m for x in row]+[Sum(sum(m,[]))==1]
pooled=1-maximum([x+y for x,y in zip(*m)])
split=1-Sum([maximum(row) for row in m])
check('minimum weighted loss under refinement',mass,split<=pooled,unsat)
check('strict decrease unnecessary',mass,split<pooled,sat)
