"""Finite counterexample search, independently evaluate reported versus selected target semantics."""
from itertools import product
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from weights import records,calc
if not __debug__: raise SystemExit('assertions required')
data=records(Path('exp/config/runs/r1'))
truth={}
for line in Path('exp/config/runs/r1/E0/grid_truth.tsv').read_text().splitlines():
    tag,phase,r,e,s,*_=line.split()
    truth[tag+'_'+phase]=tuple(map(int,(r,e,s)))
assert set(truth)==set(data)
print('target mismatch counts by E0-E5, label loss')
for idx,label in enumerate(['real','effective','saved']):
    rows=[(k,y,tuple(v!=truth[k][idx] for v in y)) for k,(x,y) in data.items()]
    print(label,[sum(flags[c] for _,_,flags in rows) for c in range(6)],calc(rows,[1]*6,2))
# Validate weighted modal formula and its monotonicity under refinement.
# 4 compatible runs. Loss = min over single predictions or over predictors of a two-cell partition.
B=range(2); n=0
for y in product(B,repeat=4):
    for weights in product(range(3),repeat=4):
        if not any(weights): continue
        best=min(sum(w*(v!=a) for w,v in zip(weights,y)) for a in B)
        assert best==sum(weights)-max(sum(w for w,v in zip(weights,y) if v==a) for a in B)
        for h in product(B,repeat=4):
            fine=min(sum(w*(v!=a[i]) for w,v,i in zip(weights,y,h)) for a in product(B,repeat=2))
            assert fine<=best
            n+=1
print('weighted binary partitions',n)
# Every four-run assignment to endpoints, binary rich histories, and projection functions.
n=0
for y,h in product(product(B,repeat=4),repeat=2):
    for g in product(B,repeat=2):
        for i in range(4):
            a={y[j] for j in range(4) if h[j]==h[i]}
            b={y[j] for j in range(4) if g[h[j]]==g[h[i]]}
            assert a and a<=b
            if len(b)==1: assert a==b
            n+=1
print('projection cases',n)
# If history projection is absent, equal rich histories can hide an endpoint distinction.
assert {0,1} - {0}
# Membership-independent random guesses can happen to match both outputs on two trials.
assert sum((a,b)==(0,1) for a,b in product(B,repeat=2))==1
# Incomplete rows can change a loss rate in either direction.
def rate(y): return 1-max(Counter(y).values())/len(y)
assert rate([0,0])<rate([0,0,1])<rate([0,1])
print('negative controls passed')
rows=[(k,y,tuple(v!=x for v in y)) for k,(x,y) in data.items() if len(set(truth[k]))==1]
print('coincident real/effective/saved',len(rows),'mismatches',[sum(b[c] for _,_,b in rows) for c in range(6)])
for w in ([1]*6,[1]*5+[0]):
    print('coincident design',len(rows)*sum(w),'report',calc(rows,w,1),'label',calc(rows,w,2))
print('coincident E0 to E3 gains and losses',sum(b[0] and not b[3] for _,_,b in rows),sum(b[3] and not b[0] for _,_,b in rows))
