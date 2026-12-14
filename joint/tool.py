"""Offline utility for a coded context,template,difference CSV. No network access.
One unit per observed edge. The report concerns rescoring this fixed support.
"""
import csv,json,runpy,sys
from pathlib import Path
if not __debug__:raise SystemExit('assertions required')
p=runpy.run_path('joint/pack.py')
m=p['m']
check=runpy.run_path('joint/audit.py')['check']
def plan(rows):
    if not rows or len(set((g,t) for g,t,x in rows))!=len(rows):
        raise ValueError('expected a nonempty simple context-by-template support')
    if not all(type(d)==int and abs(d)<=2 for _,_,d in rows):raise ValueError('expected signed differences in [-2,2]')
    e,d,A,g=m['graph'](rows)
    R,r,x=m['flow'](A,d,True)
    out=dict(cells=len(rows),center=int(sum(d)),radius=R,queries=[i for i,z in enumerate(r) if z],
             coefficients=[int(z) for z in r if z],uniform_budget_optimal=False)
    if not R:out['uniform_budget_optimal']=True
    elif max(abs(r))==1:
        for seed in range(60):
            c=p['pack'](e,r,seed)
            if len(c)==R:
                check(rows,r.tolist(),c)
                out['uniform_budget_optimal']=True
                break
    return out
def estimate(report,answers):
    # Answers must be consistent with one feasible weighting. Only their range is checked.
    if any(i not in report['queries'] or x not in (0,1,2) for i,x in answers.items()):
        raise ValueError('invalid count or queried index')
    mid=report['center'];rad=report['radius']
    for i,z in zip(report['queries'],report['coefficients']):
        if i in answers:
            mid+=(answers[i]-1)*z;rad-=abs(z)
    return mid-rad,mid+rad
if __name__=='__main__':
    if len(sys.argv)==1:
        rows=[('A','a',1),('A','b',0),('B','a',0),('B','b',0)]
        report=plan(rows)
        assert report['uniform_budget_optimal'] and estimate(report,{})==(0,2)
        assert estimate(report,{report['queries'][0]:1})==(1,1)
        print('Synthetic example passed')
    else:
        with open(sys.argv[1]) as f:rows=[(g,t,int(d)) for g,t,d in csv.reader(f)]
        print(json.dumps(plan(rows)))
