"""Offline paired audit using rendered output and direct TSV records only."""
from collections import Counter
import gzip, json, re, sys, tarfile, tempfile
from pathlib import Path
if not __debug__: raise SystemExit("assertions required")

orders=[]
def read(root):
    data = {}
    for name in ('E1','E4'):
        d=root/name
        truth={}
        for row in (d/'grid_truth.tsv').read_text().splitlines():
            k,p,r,e,s,_,_,rc,err=row.split()
            assert (k,p) not in truth and p in ('mid','post')
            truth[k,p]=tuple(map(int,(r,e,s,rc,err)))
        orders.append([k for (k,phase),v in truth.items() if phase=='post' and v[3]==0])
        if data: assert old==truth
        old=truth
        out={}
        f=d/'falco.out'
        with (f.open() if f.exists() else gzip.open(str(f)+'.gz','rt')) as lines:
            for line in lines:
                if not line.startswith('{'): continue
                text=json.loads(line).get('output','')
                m=re.search(r'FCX2 \S*/m_((?:uid|gid)_\S+)_(mid|post) uid=(\d+) gid=(\d+)',text)
                if not m: continue
                k,p,u,g=m.groups()
                assert (k,p) not in out
                out[k,p]=int(u if k.startswith('uid_') else g)
        assert out.keys()==truth.keys() and len(out)==8964
        data[name]=out
    return {i:(v,data['E1'][i],data['E4'][i]) for i,v in truth.items()}

a=read(Path('exp/config/runs/r1'))
with tempfile.TemporaryDirectory() as d:
    with tarfile.open(sys.argv[1]) as t: t.extractall(d,filter='data')
    for n in 'ab':
        with tarfile.open(Path(d)/'results'/f'vm-{n}.tar.gz') as t:
            t.extractall(Path(d)/n,filter='data')
        root,=(Path(d)/n).iterdir()
        assert a==read(root/'cfg_runs')
print('All three builds agree on rendered family values, triples and call results')
cases={k for k,p in a}
assert len(cases)==4482
def flags(k,p):
    t,u,v=a[k,p]
    return u==t[1],v==t[1]
def tally(label,pairs):
    c=Counter(pairs)
    print(label,sum(c.values()),*(c[i] for i in [(True,True),(True,False),(False,True),(False,False)]))
print('subset n both loss gain neither')
for phase in ['mid','post']:
    tally(phase,(flags(k,phase) for k in cases))
def whole(k): return tuple(map(all,zip(flags(k,'mid'),flags(k,'post'))))
tally('complete',map(whole,cases))
for ok in [True,False]:
    selected=[k for k in cases if (a[k,'post'][0][3]==0)==ok]
    tally('success' if ok else 'failed',map(whole,selected))
    tally('post only', (flags(k,'post') for k in selected))
    if ok:
        tally('successful, coincident post', (flags(k,'post') for k in selected if len(set(a[k,'post'][0][:3]))==1))
for f in ['uid','gid']:
    tally(f,map(whole,[k for k in cases if k.startswith(f+'_')]))
assert all(flags(k,'mid')[0]==flags(k,'mid')[1] for k in cases)
for change in [True,False]:
    s=[k for k in cases if a[k,'post'][0][3]==0 and (a[k,'mid'][0][1]!=a[k,'post'][0][1])==change]
    tally('successful, effective changed '+str(change),map(whole,s))
    tally('successful, effective changed '+str(change)+', coincident post',map(whole,[k for k in s if len(set(a[k,'post'][0][:3]))==1]))
from fractions import Fraction as Q
def summary(label,keys):
    rates=[]
    for change in [True,False]:
        block=[k for k in keys if (a[k,'mid'][0][1]!=a[k,'post'][0][1])==change]
        tally(label+' changed='+str(change), map(whole,block))
        d=[int(x)-int(y) for x,y in map(whole,block)]
        assert set(d)==({0,1} if change else {0,-1})
        rates.append(Q(sum(d),len(d)))
    u,v=rates
    q=-v/(u-v)
    assert q*u+(1-q)*v==0
    print(label,'tie',q,float(q),'25%,50% net excess error pp',*[round(100*float(p*u+(1-p)*v),4) for p in [Q(1,4),Q(1,2)]])
ok=[k for k in cases if a[k,'post'][0][3]==0]
summary('pooled',ok)
for fam in ['uid','gid']:
    summary(fam,[k for k in ok if k.startswith(fam+'_')])
summary('coincident',[k for k in ok if len(set(a[k,'post'][0][:3]))==1])
# Give equal weight to each distinct ordered pair of kernel ID triples within family.
# Different argument lists may lead to the same pair. Keep every member within groups.
from collections import defaultdict
groups=defaultdict(list)
for k in ok:
    groups[k[:3],a[k,'mid'][0][:3],a[k,'post'][0][:3]].append(whole(k))
for changed in [True,False,None]:
    bins=[v for (_,s,t),v in groups.items() if changed is None or (s[1]!=t[1])==changed]
    rates=[sum(Q(v.count(i),len(v)) for v in bins)/len(bins) for i in [(True,False),(False,True)]]
    print('triple pairs',changed,len(bins),'heterogeneous',sum(len(set(v))>1 for v in bins),'loss gain net pp',*[round(100*float(v),5) for v in rates+[rates[0]-rates[1]]])
print('repeat groups',sum(len(v)>1 for v in groups.values()))
# An alternative calculation for the range when a suite keeps one representative
# per group and weights all groups equally. These are adversarial choices only.
diffs=[set(int(x)-int(y) for x,y in v) for v in groups.values()]
print('net extremes',sum(map(min,diffs)),sum(map(max,diffs)),len(diffs))
print('distinct net scores within group',sum(len(s)>1 for s in diffs))
assert all(flags(k,'mid')==(True,True) for k in cases)
assert all(whole(k)==(True,True) for k in cases if a[k,'post'][0][3]!=0)
assert sum(map(len,groups.values()))==len(ok)
# Secondary refinement by operation name. Argument values still vary.
by_op=defaultdict(set)
for k in ok:
    x,y=whole(k)
    by_op[k.split('_')[1],a[k,'mid'][0][:3],a[k,'post'][0][:3]].add(int(x)-int(y))
print('operation refinement',len(by_op),sum(len(v)>1 for v in by_op.values()),sum(map(min,by_op.values())),sum(map(max,by_op.values())))
# Hold each successful row's original mass fixed, or give each parent equal mass.
# A representative inherits its entire group's mass, so only choice freedom changes.
for refine in (False,True):
    bins=defaultdict(list)
    for k in ok:
        p=k[:3],a[k,'mid'][0][:3],a[k,'post'][0][:3]
        x,y=whole(k)
        bins[p,k.split('_')[1] if refine else None].append(int(x)-int(y))
    for equal_parent in (False,True):
        def mass(p,v):
            return Q(len(v),len(groups[p])*len(groups) if equal_parent else len(ok))
        assert sum(mass(p,v) for (p,_),v in bins.items())==1
        span=[sum(mass(p,v)*fn(v) for (p,_),v in bins.items()) for fn in (min,max)]
        print('fixed mass refined',refine,'equal parent',equal_parent,'range pp',*[round(float(100*x),5) for x in span])
# Illustrative deterministic deduplication on archived reference rows, ignoring reports.
for name in ('E1','E4'):
    ordered=[r.split()[0] for r in (Path('exp/config/runs/r1')/name/'grid_truth.tsv').read_text().splitlines() if r.split()[1]=='post' and r.split()[7]=='0']
    assert len(ordered)==len(ok) and set(ordered)==set(ok)
    for refine in (False,True):
        bins=defaultdict(list)
        for k in ordered:
            x,y=whole(k)
            bins[k[:3],a[k,'mid'][0][:3],a[k,'post'][0][:3],k.split('_')[1] if refine else None].append(int(x)-int(y))
        print('reference order',name,'refine',refine,'first then last (equal, size)',[(sum(v[i] for v in bins.values()),sum(v[i]*len(v) for v in bins.values())) for i in [0,-1]])

print('identical successful post order in each setting and build', [o==orders[0] for o in orders])
