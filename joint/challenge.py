"""Check the six raw summary files by an alternate join. Verify exact historical optima."""
import sys,gzip,json,runpy,hashlib,re
from pathlib import Path
from itertools import combinations
import numpy as np
if not __debug__:raise SystemExit('assertions required')
p=runpy.run_path('joint/transfer.py')
v=runpy.run_path('joint/vector.py')
b=runpy.run_path('joint/recount.py')
data=json.load(gzip.open('joint/overlap.json.gz'))
if len(sys.argv)>1:
    matches={}
    code=lambda x:hashlib.sha256(json.dumps(x).encode()).hexdigest()[:24]
    begin=re.compile(r'^/('+'|'.join(map(re.escape,Path('external/specs.txt').read_text().split()))+')/')
    for end in ('-2025','-res'):
        for bname in ('chrome','firefox','safari'):
            f=Path(sys.argv[1])/(bname+end)
            for name,item in json.loads(f.read_text()).items():
                m=begin.match(name)
                if not m or item['s'] not in ['P','O'] or not item['c'][1]:continue
                directory=name.split('?')[0].rpartition('/')[0]
                k=(code([m[1],directory]),code(name[len(directory)+1:]),item['c'][1])
                matches.setdefault(k,[]).append(int(item['c'][0]>=item['c'][1]))
    assert sorted([g,t,z] for (g,t,total),z in matches.items() if len(z)==6)==data
print('pair simultaneous_upper_union packed_lower queried_upper stale_recheck')
for i,j in combinations(range(3),2):
    old,new=[[(g,t,z[i+h]-z[j+h]) for g,t,z in data] for h in [0,3]]
    a,b1=[p['solve'](arr) for arr in [old,new]]
    rest=[row for row,bit in zip(new,a[2]) if bit==0]
    rem=p['solve'](rest)
    for rows,trip in [(old,a),(new,b1),(rest,rem)]:
        assert trip[0]==trip[1]==np.count_nonzero(trip[2])==b['independent'](rows)[6]
    # New and old scores are separate coordinates.
    e,d,A,g=p['m']['graph'](old)
    Y=np.column_stack([a[2],b1[2]])
    F=np.column_stack([[z for u,t,z in arr] for arr in [old,new]])
    masks=[Y]
    for init in [Y,F]:
        for seed in range(4):masks.append(v['improve'](e,init,seed))
    mask=min((z.any(axis=1) for z in masks),key=sum)
    v['additive'](e[~mask],F[~mask])
    best=0
    for seed in range(30):
        cycles=p['p']['pack'](e,mask,seed)
        used=set()
        for c in cycles:
            assert len(c)==len(set(c)) and not used.intersection(c)
            used.update(c)
            assert np.any(F[c[::2]].sum(axis=0)!=F[c[1::2]].sum(axis=0))
            for axis in range(2):assert sorted(e[c[::2],axis])==sorted(e[c[1::2],axis])
        best=max(best,len(cycles))
        if best==sum(mask):break
    print(i+1,j+1,sum(Y.any(axis=1)),best,sum(mask),rem[0])
