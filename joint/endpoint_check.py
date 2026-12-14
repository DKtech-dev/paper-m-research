"""Construct and verify both sharp endpoints after subsets of residual answers."""
import runpy
from collections import Counter
import numpy as np
if not __debug__:raise SystemExit('assertions required')
p=runpy.run_path('joint/pack.py')
m=p['m']
t=runpy.run_path('joint/tool.py')
seeds={tuple(line.split()[:5]):int(line.split()[-1]) for line in open('joint/pack.txt')}
for key,rows in m['cases']():
    if not p['selected'](key):continue
    e,d,A,g=m['graph'](rows)
    R,r,x=m['flow'](A,d,True)
    plan=t['plan'](rows)
    assert plan['uniform_budget_optimal']
    c=p['pack'](e,r,seeds.pop(tuple(map(str,key))))
    # Columns are independent feasible directions, each improving by one.
    H=np.zeros((len(rows),R),dtype=np.int8)
    for j,z in enumerate(c):
        H[z[::2],j]=1;H[z[1::2],j]=-1
        H[z,j]*=int(H[z,j]@d[z])
    assert np.max(abs(H).sum(axis=1))==1 and not (A@H).any() and np.all(d@H==1)
    for k in range(R+1):
        answers={}
        amplitudes=np.zeros(R,dtype=int)
        pinned=np.zeros(R,dtype=bool)
        for i in plan['queries'][:k]:
            j,=np.flatnonzero(H[i])
            assert not pinned[j]
            pinned[j]=True
            amplitudes[j]=(j+k)%3-1
            answers[i]=1+int(amplitudes[j]*H[i,j])
        bounds=t['estimate'](plan,answers)
        for direction,end in zip((-1,1),bounds):
            a=np.where(pinned,amplitudes,direction)
            # H has zero divergence, disjoint rows and unit score effects.
            assert all(1+int(a[j]*H[i,j])==v for i,v in answers.items() for j in np.flatnonzero(H[i]))
            assert int(d.sum()+a.sum())==end
    print(*key,R+1,'budgets, mixed answer endpoints verified')
assert not seeds
