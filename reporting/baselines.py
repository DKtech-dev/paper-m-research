"""Second raw join, zero-width filtered controls, direct comparison with general policy."""
from pathlib import Path
from fractions import Fraction as F
import runpy,sys,csv
import numpy as np
if not __debug__:raise SystemExit('assertions required')
policy=runpy.run_path('reporting/general.py')['policy']
def assess(s,raw):
    proof=runpy.run_path('reporting/witness.py')['check']
    certs=list(csv.DictReader(open('reporting/certificate.csv')))
    archive=np.load('reporting/orders.npz',allow_pickle=False)
    curve=iter(csv.DictReader(open('reporting/curves.csv')))
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('period panel a b width90 size90 net90 uniform90 mean_random mean_schedule gain_pp'.split())
    for row in csv.DictReader(open('reporting/frontier.csv')):
        year=24 if row['period']=='early' else 26
        aa=year-(row['panel']=='annual')
        keys=[(y,i) for y in range(aa,year+1) for i in range(1,4)]
        files=set.intersection(*[set(s[g]) for g in keys])
        v=[]
        for name in sorted(files):
            entries=[raw[g].get(name) for g in keys]
            if not all(type(e)==tuple and e[0]==entries[0][0] for e in entries):continue
            n,a=s[aa,int(row['a'])][name]
            _,b=s[year,int(row['b'])][name]
            h=min(a,b)-max(0,a+b-n)
            if h:v.append((h,n,abs(a-b),int(min(a,b)>(raw[aa,int(row['a'])][name][1]&raw[year,int(row['b'])][name][1]).bit_count())))
        w=[a[0] for a in v]
        m=len(w);W=sum(w)
        assert (m,W)==(int(row['m']),int(row['width']))
        p,D=policy(w,[[F(k,2*m)]*m for k in range(m+1)])
        for k,u in enumerate(p@np.array(w)):
            r=next(curve)
            assert (r['period'],r['panel'],r['a'],r['b'],int(r['k']))==(row['period'],row['panel'],row['a'],row['b'],k)
            assert F(int(u),D)==F(r['frontier'])
            if k==m//2:delta=100*(F(r['frontier'])-F(r['mixture']))/W
        def target(i):
            left=W
            for j,item in enumerate(sorted(v,key=lambda x:-x[i]),1):
                left-=item[0]
                if left*10<=W:return j
        h=sum(t[3] for t in v)
        if h:
            fields=['period','panel','a','b']
            record,=[r for r in certs if all(r[i]==row[i] for i in fields)]
            name='_'.join(row[i] for i in fields)
            proof(sorted([(t[0],t[3]) for t in v],reverse=True),archive[name],record)
        out.writerow([row[c] for c in ['period','panel','a','b']]+[target(i) for i in range(3)]+[(9*m+9)//10,F(m+1,h+1) if h else 'NA',row['mean_first'],round(float(delta),3)])
    assert next(curve,None)==None

if __name__=='__main__':
    assess(*runpy.run_path('reporting/independent.py')['read'](Path(sys.argv[1])))
