"""Exhaustive small-design controls and constructive joint frontier check."""
import itertools as it, runpy, csv,json,re
from pathlib import Path
from collections import Counter
from fractions import Fraction as F
if not __debug__:raise SystemExit("Assertions required")
m=runpy.run_path("assurance/margins.py")
dp=runpy.run_path("assurance/independent.py")["dp"]
def oracle(rows):
    outcomes=[(a,sum(r[i] for r,i in zip(rows,a))) for a in it.product(range(3),repeat=len(rows))]
    vals=[v for a,v in outcomes]
    ref=sum(r[1] for r in rows)
    if ref==0:return [min(vals),max(vals),'tie','tie','tie']
    def count(strict):
        return min([sum(i!=1 for i in a) for a,v in outcomes if (v*ref<0 if strict else v*ref<=0)],default='NA')
    cert=min(sum(mask) for mask in it.product([0,1],repeat=len(rows))
        if all(v*ref>0 for a,v in outcomes if all(not b or i==1 for b,i in zip(mask,a))))
    return [min(vals),max(vals),count(False),count(True),cert]
n=0
for rows in it.combinations_with_replacement(it.product([-1,0,1],repeat=3),3):
    assert oracle(rows)==list(m['summary'](rows))==dp(rows)
    n+=1
print(n,'three-block tables including ties, impossible reversals and negative leads')
raw=m['load'](Path('exp/config/runs/r1'))
_,seq=m['compare'](raw,1,4)
v=[x for k,x in seq.items() if not raw[k,'post'][2]]
assert len(v)==3766 and all(all(-1<=y<=1 for y in row) for row in v)
# For each m, use m disjoint +1 to -1 switches then transfer mass.
flips=[i for i,x in enumerate(v) if x[1]==1 and min(x)==-1]
loser=next(i for i,x in enumerate(v) if x[1]==-1)
assert len(flips)==132 and sum(x[1]-min(x)==1 for x in seq.values())==116
for m0 in range(77):
    scores=[x[1] for x in v]
    for i in flips[:m0]:scores[i]=min(v[i])
    w=[1]*len(v)
    for i in flips[m0:76]:w[i]-=1;w[loser]+=1
    assert min(w)>=0 and sum(w)==len(v) and sum(abs(y-1) for y in w)==2*(76-m0)
    assert sum(x*y for x,y in zip(scores,w))==0
print('77 exact joint tie constructions, TV at m=0',F(76,len(v)))
print('changed fraction',F(1824,len(v)),'stratum displacement',F(1824,len(v))-F(21888,63641))
# Shell validity, deterministic counts and suitability.
shell=Path('exp/shell/runs/s1')
assert not (shell/'E1').exists()
for d in sorted(p for p in shell.iterdir() if p.is_dir()):
    truth={};seen=set();counts=Counter();bad=Counter()
    for line in (d/'truth.tsv').read_text().splitlines():
        g,i,p,s=line.split(maxsplit=3)
        assert p not in truth and (g,i) not in seen
        seen.add((g,i));truth[p]=g,s;counts[g]+=1
    assert counts==dict.fromkeys(['R0','R1','R2'],20)
    drops=list(map(int,re.findall(r'detected: (\d+)',(d/'drops.txt').read_text())))
    assert drops and max(drops)==0
    for line in (d/'falco.out').read_text().splitlines():
        if not line.startswith('{'):continue
        o=json.loads(line)
        if o['rule']!='shell redirection probe':continue
        x=o['output_fields'];g,s=truth.pop(str(x['proc.pid']))
        if g!='R0':assert x['fd.num']==int(g[-1])-1
        bad[g]+=int(x['fd.name']!=s)
    assert not truth
    print(d.name,'path discrepancies R0/R1/R2',*[bad[k] for k in sorted(counts)])
print('shell endpoint incompatible with identity and E1 absent')
with open('exp/cost/cost.tsv') as f:
    t={(r,c):int(x) for r,c,x,_ in csv.reader(f,delimiter='\t')}
for c in ['E0','E3']:print('E6 minus',c,'ticks',*[t[r,'E6']-t[r,c] for r in '123'])
