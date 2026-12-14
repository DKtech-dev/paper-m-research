"""Six public count statistics only. Optional input is text, never executed."""
from pathlib import Path
from fractions import Fraction as Q
from collections import Counter,defaultdict
import sys,hashlib,re,runpy
if not __debug__:raise SystemExit('assertions required')
w=dict(setgid=3,setregid=4,setresgid=4,setresuid=5,setreuid=7,setuid=3)
if len(sys.argv)>1:
    data=Path(sys.argv[1]).read_bytes()
    assert hashlib.sha256(data).hexdigest()=='685b02fe003f99d2ba178e62643188fc7a90c14b6bf0351ea573c7115041d546'
    assert hashlib.sha1(b'blob %d\0'%len(data)+data).hexdigest()=='683d1a07177f7650db2a2c9379379cd11c685962'
    tokens=[line.split()[0] for line in data.decode().splitlines() if line.strip()]
    match=[s for s in tokens if s.startswith(tuple(w))]
    assert len(match)==len(set(match))==52
    for f in w:
        assert sum(bool(re.fullmatch(f+r'\d+',t)) for t in tokens)==w[f]
        assert sum(bool(re.match(f+r'[_0-9]',t)) and not t.endswith('_16') for t in tokens)==w[f]
    # alternate count by removing the numeric suffix and pairing compatibility IDs
    native=[x for x in match if x[-1].isdigit() and '_' not in x]
    assert Counter(t.rstrip('0123456789') for t in native)==w
    assert set(match)==set(native)|{x+'_16' for x in native}
m=runpy.run_path('assurance/margins.py')
_,seq=m['compare'](m['load'](Path('exp/config/runs/r1')),1,4)
groups=defaultdict(list)
for k,s in seq.items():groups[k.split('_')[1]].append(s)
assert groups.keys()==w.keys()
other=runpy.run_path('assurance/independent.py')
t,r=other['read'](Path('exp/config/runs/r1'))
check=defaultdict(lambda:defaultdict(lambda:[0]*3))
for (k,p),truth in t.items():
    f=next(x for x in w if '_'+x+'_' in k)
    for i,z in enumerate(truth[:3]):check[f][k][i]+=(r[1][k,p]==z)-(r[4][k,p]==z)
for f in w:assert Counter(groups[f])==Counter(map(tuple,check[f].values()))
print('design real effective saved effective_lo effective_hi union_lo union_hi (agreement count per sequence)')
for name,wt in [('grid',{f:len(v) for f,v in groups.items()}),('equal',{f:1 for f in w}),('inventory',w)]:
    def score(fn,i):
        return sum(wt[f]*fn([x[i] for x in groups[f]]) for f in w)/Q(sum(wt.values()))
    def mean(v):return Q(sum(v),len(v))
    stats=[score(mean,i) for i in range(3)]+[score(min,1),score(max,1),min(score(min,i) for i in range(3)),max(score(max,i) for i in range(3))]
    # Reconstruct integer replicated sample with a common denominator.
    from math import lcm
    n=lcm(*(len(x) for x in check.values()))
    for i in range(3):
        total=low=high=0
        for f in wt:
            values=sorted(v[i] for v in check[f].values())
            total+=sum(values)*(n//len(values))*wt[f]
            low+=values[0]*wt[f];high+=values[-1]*wt[f]
        assert Q(total,n*sum(wt.values()))==stats[i]
        if i==1:assert [Q(x,sum(wt.values())) for x in (low,high)]==stats[3:5]
        assert stats[5]<=Q(low,sum(wt.values()))<=Q(high,sum(wt.values()))<=stats[6]
    print(name,*stats)
    print('per 100',*(f'{100*float(x):.3f}' for x in stats))
