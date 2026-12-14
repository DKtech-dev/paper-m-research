"""Independent moments under shared template priorities from structured SQLite records."""
from collections import defaultdict,Counter
from fractions import Fraction as F
from math import sqrt,prod
from itertools import product,permutations
import runpy,contextlib,io,csv
with contextlib.redirect_stdout(io.StringIO()):
    db=runpy.run_path('final/check.py')['db']
if not __debug__:raise SystemExit('assertions required')
def covariance(s,t):
    both=s.keys() & t.keys()
    if not both: return F(0)
    x,y=F(sum(s.values()),len(s)),F(sum(t.values()),len(t))
    return sum((s[i]-x)*(t[i]-y) for i in both)/len(s.keys()|t.keys())
toy=[{'a':1,'b':0,'c':-1},{'a':0,'b':1},{'d':0,'b':1},{'a':1},{'d':-1}]
for s,t in product(toy,repeat=2):
    def centered(d,p):
        return d[next(k for k in p if k in d)]-F(sum(d.values()),len(d))
    v=[centered(s,p)*centered(t,p) for p in permutations(sorted(s.keys()|t.keys()))]
    assert covariance(s,t)==sum(v)/len(v)
records=list(db.execute("""select family,op,r0,e0,s0,r1,e1,s1,
 substr(key,1,instr(key,'__')-1),x-y from pairs join refs on idx=refs.rowid
 where pairs.rc=0 order by idx"""))
assert len(records)==3766
ops=[sorted(set(r[1] for r in records if r[0]==f)) for f in ['uid','gid']]
for ref in [False,True]:
    bins=defaultdict(dict)
    for f,op,*vals,k,z in records:
        group=f,op if ref else '',tuple(vals)
        assert k not in bins[group]
        bins[group][k]=z
    compressed=Counter(tuple(sorted(v.items())) for v in bins.values() if len(set(v.values()))>1)
    gs=[(dict(k),n) for k,n in compressed.items()]
    cov=[(s,n,t,m,covariance(s,t)) for s,n in gs for t,m in gs]
    blocks=[]
    for a,b in product(*map(permutations,ops)):
        ordered=sorted(records,key=lambda r:(a+b).index(r[1]))
        seen={}
        for f,op,*vals,k,z in ordered: seen.setdefault((f,op if ref else '',tuple(vals)),z)
        blocks.append((sum(seen.values()),sum(len(bins[g])*z for g,z in seen.items())))
    for weighted in [False,True]:
        def w(g):return len(g) if weighted else 1
        mu=sum(w(g)*F(sum(g.values()),len(g)) for g in bins.values())
        independent=sum(n*w(g)**2*covariance(g,g) for g,n in gs)
        shared=sum(n*m*w(s)*w(t)*v for s,n,t,m,v in cov)
        vals=[b[weighted] for b in blocks]
        print('refined',ref,'size',weighted,'mu',round(float(mu),5),'SD independent and shared',round(sqrt(independent),4),round(sqrt(shared),4),'block range/reversals/ties',min(vals),max(vals),sum(i<0 for i in vals),vals.count(0))
# Independent histogram probability via integer polynomial evaluation without carries.
for scheme in ['pairs','operation']:
    rows=[list(map(int,row[1:])) for row in list(csv.reader(open('final/counts.csv')))[1:] if row[0]==scheme]
    total=prod((g+n+l)**r for g,n,l,r in rows)
    bits=total.bit_length()
    for size in (False,True):
        offset=0
        val=1
        for g,n,l,r in rows:
            m=g+n+l if size else 1
            offset+=r*m
            val*=pow(g+(n<<(bits*m))+(l<<(2*bits*m)),r)
        # All coefficients below the zero score sum modulo base minus one.
        tail=val% (1<<(bits*offset))
        modulus=(1<<bits)-1
        assert modulus>total and val%modulus==total
        print(scheme,size,'P negative %.8g'%float(F(tail%modulus,total)),'P zero %.8g'%float(F((val>>(bits*offset))&modulus,total)))
# Reproduce the central Monte Carlo count via structured data in template order.
import random
gen=random.Random(20261214)
names=[sorted(set(r[-2] for r in records if r[0]==f)) for f in ('uid','gid')]
assert list(map(len,names))==[83,83]
grouped=defaultdict(dict)
for f,op,*vals,k,z in records:
    grouped[f,tuple(vals)][k]=z
cnt=Counter(tuple(sorted(g.items())) for g in grouped.values())
base=sum(n*len(g)*g[0][1] for g,n in cnt.items() if len(set(v for k,v in g))==1)
lookup=defaultdict(list)
for j,(g,n) in enumerate(cnt.items()):
    if len(set(v for k,v in g))>1:
        for k,v in g:
            lookup[k].append((j,n*len(g)*v))
reversed_count=tied=0
for i in range(20000):
    seen=set()
    diff=base
    for seq in names:
        order=seq.copy()
        gen.shuffle(order)
        for k in order:
            for j,value in lookup[k]:
                if j not in seen:
                    seen.add(j)
                    diff+=value
    reversed_count+=diff<0
    tied+=diff==0
print('SQL first unseen',reversed_count,tied)
assert (reversed_count,tied)==(3524,34)
