"""Offline order sensitivity. No workload execution or monitor inputs to priority rules."""
import random,runpy,io,contextlib
from collections import Counter,defaultdict
from itertools import permutations,product
from math import sqrt
if not __debug__: raise SystemExit('assertions required')
with contextlib.redirect_stdout(io.StringIO()):
    d=runpy.run_path('final/paired.py')
a=d['a']
def template(k): return k.split('__')[0]
names=[sorted(set(template(k) for k in d['cases'] if k[:3]==f)) for f in ('uid','gid')]
assert list(map(len,names))==[83,83]
idx={s:i for i,s in enumerate(sum(names,[]))}
ops=[sorted({s.split('_')[1] for s in seq}) for seq in names]
assert list(map(len,ops))==[3,3]
base=[0]*4
varied=[]
for refine in [0,1]:
    groups=defaultdict(list)
    for k in d['orders'][0]:
        op=k.split('_')[1]
        group=(k[:3],a[k,'mid'][0][:3],a[k,'post'][0][:3],op if refine else '')
        x,y=d['whole'](k)
        groups[group].append((idx[template(k)],int(x)-int(y)))
    for rows,n in Counter(map(tuple,groups.values())).items():
        assert len(set(i for i,_ in rows))==len(rows)
        if len(set(z for _,z in rows))==1:
            base[2*refine]+=n*rows[0][1]
            base[2*refine+1]+=n*len(rows)*rows[0][1]
        else: varied.append((2*refine,n,rows))
def score(rank):
    sums=base.copy()
    for j,n,rows in varied:
        best=1000
        for i,z in rows:
            if rank[i]<best:
                best=rank[i]
                answer=z
        sums[j]+=answer*n
        sums[j+1]+=answer*n*len(rows)
    return tuple(sums)
assert score([0]*166)==(80,-104,126,32)
def report(label,rows):
    print(label,len(rows))
    for name,v in zip(['pairs equal','pairs size','operation equal','operation size'],zip(*rows)):
        n=len(v); r=sum(t<0 for t in v); p=r/n
        print(name,'range',min(v),max(v),'reversed',r,'ties',v.count(0),'mean',round(sum(v)/n,5),'se',round(sqrt(p*(1-p)/n),6) if label=='template' and r else '-')
blocks=[]
for left,right in product(*[permutations(o) for o in ops]):
    ranks=[(left+right).index(s.split('_')[1]) for s in idx]
    z=score(ranks)
    assert z[2:]==(126,32)
    blocks.append(z)
report('block',blocks)
gen=random.Random(20261214)
out=[]
for _ in range(20000):
    rank=[None]*166
    for j in (0,83):
        perm=list(range(j,j+83))
        gen.shuffle(perm)
        for r,k in enumerate(perm): rank[k]=r
    out.append(score(rank))
report('template',out)
