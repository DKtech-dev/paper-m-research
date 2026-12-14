"""Historical test. Load inert WPT summaries only."""
import sys,runpy,hashlib,json,collections,gzip
from pathlib import Path
from itertools import combinations
import numpy as np
if not __debug__:raise SystemExit('assertions required')
p=runpy.run_path('joint/pack.py');m=p['m']
audit=runpy.run_path('joint/audit.py')
def source(folder):
    specs=Path('external/specs.txt').read_text().split()
    def unique(items):
        x=dict(items)
        assert len(x)==len(items)
        return x
    names=['chrome','firefox','safari']
    def read(name):
        x=(folder/name).read_bytes()
        if x[:2]==b'\x1f\x8b':x=gzip.decompress(x)
        return json.loads(x,object_pairs_hook=unique)
    tables=[read(b+suffix) for suffix in ['-2025','-res'] for b in names]
    def code(x):return hashlib.sha256(json.dumps(x,ensure_ascii=True).encode()).hexdigest()[:24]
    out=[];seen=set()
    for path in set.intersection(*(set(t) for t in tables)):
        prefix=next((s for s in specs if path.startswith('/'+s+'/')),None)
        if not prefix:continue
        cases=[t[path] for t in tables]
        if any(o['s'] not in ('O','P') or o['c'][1]<=0 for o in cases):continue
        if len({o['c'][1] for o in cases})>1:continue
        assert all(0<=o['c'][0]<=o['c'][1] for o in cases)
        base,mark,q=path.partition('?');group,temp=base.rsplit('/',1)
        k=(code([prefix,group]),code(temp+mark+q))
        assert k not in seen
        seen.add(k)
        out.append([*k,[int(o['c'][0]==o['c'][1]) for o in cases]])
    return sorted(out)
def solve(rows):
    e,d,A,g=m['graph'](rows)
    R,r,_=m['flow'](A,d,True)
    best=[]
    for seed in range(60):
        c=p['pack'](e,r,seed)
        if len(c)>len(best):best=c
        if len(best)==np.count_nonzero(r):break
    if len(best)==R:audit['check'](rows,r.tolist(),best)
    else:p['verify'](best,e,d)
    return R,len(best),r
def main():
    path=Path('joint/overlap.json.gz')
    if len(sys.argv)>1:
        rows=source(Path(sys.argv[1]))
        if not path.exists():path.write_bytes(gzip.compress(json.dumps(rows).encode(),mtime=0))
        assert rows==json.load(gzip.open(path))
    data=json.load(gzip.open(path))
    print('matched',len(data))
    print('pair increased decreased old_margin new_margin old_R old_pack old_k new_R new_pack new_k stale_R add_pack add_k')
    for i,j in combinations(range(3),2):
        a,b=[[(g,t,x[i+h]-x[j+h]) for g,t,x in data] for h in [0,3]]
        R,pk,r=solve(a);S,sk,s=solve(b)
        sub=[row for row,x in zip(b,r) if not x]
        T,tk,t=solve(sub)
        inc=sum(z[2]>x[2] for x,z in zip(a,b));dec=sum(z[2]<x[2] for x,z in zip(a,b))
        print(i+1,j+1,inc,dec,sum(x[2] for x in a),sum(x[2] for x in b),R,pk,sum(r!=0),S,sk,sum(s!=0),T,tk,sum(t!=0))
if __name__=='__main__':main()
