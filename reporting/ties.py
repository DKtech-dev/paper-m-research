"""Discovery sensitivity to ties and to the choice of permutation mixture."""
from fractions import Fraction as F
from math import comb,prod
import sys,runpy,csv
from pathlib import Path
from collections import Counter,defaultdict
import numpy as np
if not __debug__:raise SystemExit('assertions required')
m=runpy.run_path('reporting/schedule.py')
def assess(v):
    w,h=map(list,zip(*v))
    n=len(w)
    for rho in (0,1):
        p,D=m['targets'](n,rho)
        expected=np.arange(n+1)*sum(w) if rho else D*np.cumsum([0]+sorted(w,reverse=True))
        assert (p@np.array(sorted(w,reverse=True))==expected).all()
    if not sum(h):return ['NA']*7
    blocks=defaultdict(list)
    for j in sorted(range(n),key=lambda j:-w[j]):blocks[w[j]].append(j)
    positives={a:sum(h[i] for i in ids) for a,ids in blocks.items() if any(h[i] for i in ids)}
    first=max(positives)
    start=sum(x>first for x in w)
    lo=start+1;hi=lo+len(blocks[first])-positives[first]
    avg=start+F(len(blocks[first])+1,positives[first]+1)
    # Uniform permutation of labels within each equal-width block, independent
    # of the matching draw. Conditional survival has a hypergeometric form.
    plans,D=m['family'](w)
    survive={a:[F(comb(len(blocks[a])-j,t),comb(len(blocks[a]),t)) for j in range(len(blocks[a])+1)] for a,t in positives.items()}
    total=F(0)
    for mass,order in plans:
        used=Counter()
        for i in order:
            total+=mass*prod(s[used[a]] for a,s in survive.items())
            used[w[i]]+=1
    # Any optimal schedule has the same expected prefix count in each block.
    # The minimum floor for other labels and the cap 1 bound positive mass.
    p,den=m['targets'](n)
    maxmass=np.zeros(n+1,dtype=np.int64)
    fixedmass=np.zeros(n+1,dtype=np.int64)
    start=0
    for a,ids in blocks.items():
        c=len(ids);t=positives.get(a,0)
        u=p[:,start:start+c]
        maxmass+=np.minimum(t*den,u.sum(axis=1)-(c-t)*np.arange(n+1))
        fixedmass+=u@np.array([h[i] for i in ids])
        start+=c
    bound=lambda mass:F(int(np.maximum(0,den-mass).sum()),den)
    assert bound(maxmass)<=bound(fixedmass) and bound(maxmass)<=total/D
    return [lo,hi,avg,total/D,bound(maxmass),bound(fixedmass),F(n+1,sum(h)+1)]
if __name__=='__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('period panel a b best_width worst_width avg_width avg_tie_schedule LB_all LB_fixed uniform'.split())
    for key,wh in runpy.run_path('reporting/run.py')['histograms'](Path(sys.argv[1])):
        out.writerow([*key,*assess(wh)])
