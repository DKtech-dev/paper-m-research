"""Score coded groups, never run a browser or a security test."""
import numpy as np
import csv, gzip, itertools,json,sys,math
from pathlib import Path
from fractions import Fraction as F
from collections import Counter,defaultdict
from itertools import combinations
if not __debug__: raise SystemExit('assertions required')
here=Path(__file__).parent
draws=20000

def load():
    data=defaultdict(dict)
    for panel,b,rows in json.load(gzip.open(here/'coded.json.gz')):
        label='file' if panel=='file' else panel
        if panel=='file':
            data['strict'][b]={(g,t):tuple(z) for s,g,t,z in rows}
        data[label][b]={(g,t):v[0] if panel=='file' else v for s,g,t,v in rows}
        assert len(data[label][b])==len(rows)
    return data

def eligible(panel,dd):
    keys=set.intersection(*[set(z) for z in dd])
    if panel=='strict':
        return {k for k in keys if all(z[k][2] and z[k][1] for z in dd) and len({z[k][1] for z in dd})==1}
    return {k for k in keys if all(z[k]!=None for z in dd)}

def moments(v):
    # Size weighting cancels the denominators in each centered score.
    a=[{t:len(g)*d-sumg for t,d in g.items()} for g in v for sumg in [sum(g.values())]]
    var=sum(sum(x*x for x in g.values())//len(g) for g in a)
    by_t=defaultdict(list)
    for i,g in enumerate(a):
        for t in g:by_t[t].append(i)
    terms=defaultdict(int)
    for t,ids in by_t.items():
        for i,j in combinations(ids,2):
            terms[i,j]+=2*a[i][t]*a[j][t]
    delta=sum((F(x,len(a[i].keys()|a[j].keys())) for (i,j),x in terms.items()),F())
    assert var+delta>=0
    return var,delta,len(terms)

def simulate(groups,base,net,shared):
    rng=np.random.default_rng(20261214)
    names=sorted(set().union(*(g.keys() for g in groups)))
    ix={t:i for i,t in enumerate(names)}
    shape=defaultdict(list)
    for g in groups:shape[len(g)].append(g)
    bins=[(np.array([[ix[t] for t in sorted(g)] for g in gl]),np.array([[g[t] for t in sorted(g)] for g in gl],dtype=np.int8)) for n,gl in sorted(shape.items())]
    results=[]
    for start in range(0,draws,100):
        s=np.full(100,base,dtype=int)
        if shared:priorities=rng.random((100,len(ix)))
        for idx,sc in bins:
            rank=priorities[:,idx] if shared else rng.random((100,*idx.shape))
            chosen=rank.argmin(axis=-1)
            s+=idx.shape[1]*sc[np.arange(len(sc)),chosen].sum(axis=1)
        results.append(s)
    z=np.concatenate(results)
    return int(sum(z*net<0)) if net else -1,int(sum(z==0)),z.mean(),z.std()

def score(groups):
    gl=[groups[k] for k in sorted(groups)]
    v=[g for g in gl if len(set(g.values()))>1]
    base=sum(sum(g.values()) for g in gl if len(set(g.values()))==1)
    net=sum(sum(g.values()) for g in gl)
    lo,hi=[base+sum(len(g)*fn(g.values()) for g in v) for fn in (min,max)]
    var,delta,overlap=moments(v)
    out=[len(gl),len(v),overlap,net,lo,hi,var,str(delta),('up' if delta>0 else 'down' if delta<0 else 'same'),math.sqrt(var),math.sqrt(var+delta)]
    if lo>0 or hi<0 or lo==hi:
        return out+['forced',0 if net else '',draws if not net else 0,'','','',0 if net else '',draws if not net else 0,'','','']
    z=simulate(v,base,net,False)
    w=simulate(v,base,net,True) if overlap else z
    out+=['sim' if overlap else 'same-law']
    for r,t,m,sd in (z,w):
        out += [r if net else '',t,math.sqrt(r/draws*(1-r/draws)/draws) if net else '',m,sd]
    return out

def main():
    w=csv.writer(sys.stdout,lineterminator='\n')
    w.writerow('panel support pair union matched groups variable overlaps net low high variance delta direction sdI sdS method reversedI tiedI seI meanI simsdI reversedS tiedS seS meanS simsdS'.split())
    for panel,db in sorted(load().items()):
        names=sorted(db)
        common=eligible(panel,list(db.values()))
        for i,j in combinations(range(len(names)),2):
            a,b=db[names[i]],db[names[j]]
            pool=len(a.keys()|b.keys())
            for label,cases in [('pair',eligible(panel,[a,b])),('all',common)]:
                assert cases
                bins=defaultdict(dict)
                for k in sorted(cases):
                    x,y=a[k],b[k]
                    bins[k[0]][k[1]]=x[0]-y[0] if panel=='strict' else x-y
                w.writerow([panel,label,f'{i+1}-{j+1}',pool,len(cases),*score(bins)])
if __name__=='__main__':main()
