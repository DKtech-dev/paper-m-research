"""Aggregate comparison only. No individual failure diagnostics or system tests."""
import gzip,json,runpy,sys,csv
from pathlib import Path
from itertools import combinations
from collections import defaultdict,Counter
import numpy as np
from scipy.optimize import linprog
from scipy.sparse import csc_matrix
if not __debug__:raise SystemExit('assertions required')
def cases():
    # Optional raw mode uses the separately held source observations.
    if not Path('exp/config/runs/r1').is_dir():
        with gzip.open('joint/coded-comparisons.json.gz','rt') as handle:
            frozen=json.load(handle)
        assert len(frozen)==90
        for key,records in frozen:
            yield tuple(key),[tuple(r) for r in records]
    else:
        m=runpy.run_path('assurance/margins.py')
        raw=m['load'](Path('exp/config/runs/r1'))
        for mode in ('start','endpoints'):
            for t,name in enumerate(('real','effective','saved')):
                rows={}
                for k,h in sorted(raw):
                    if h!='post':continue
                    start,first,_=raw[k,'mid'];end,last,rc=raw[k,h]
                    if mode=='endpoints' and rc:continue
                    g=(k[:3],start,end if mode=='endpoints' else None)
                    key=(g,k.split('__')[0])
                    assert key not in rows
                    rows[key]=tuple(int(u==start[t])+int(v==end[t]) for u,v in zip(first,last))
                assert len(rows)==(4482 if mode=='start' else 3766)
                for a,b in combinations(range(6),2):
                    yield ('linux',mode,name,f'E{a}',f'E{b}'),[(g,t,x[a]-x[b]) for (g,t),x in rows.items()]
    db=defaultdict(dict)
    for panel,b,items in json.load(gzip.open('external/coded.json.gz')):
        db[panel][b]={(g,t):(s,v) for s,g,t,v in items}
        assert len(items)==len(db[panel][b])
    for p in ('strict','file','subtest','privacy','majority'):
        data=db['file' if p=='strict' else p]
        products=sorted(data)
        for common in ('all','pair'):
            for i,j in combinations(range(len(data)),2):
                a,b=products[i],products[j]
                pool=products if common=='all' else (a,b)
                valid=[]
                for k in sorted(set.intersection(*(set(data[x]) for x in pool))):
                    vs=[data[x][k][1] for x in pool]
                    if p=='strict' and (not all(x[2] for x in vs) or len({x[1] for x in vs})!=1):continue
                    f=lambda y:y[0] if isinstance(y,list) else y
                    if any(f(x)==None for x in vs):continue
                    s,x=data[a][k];s2,y=data[b][k];assert s==s2
                    valid.append((*k,s,f(x)-f(y)))
                for mode in (['original','scoped'] if p in ('strict','file') else ['original']):
                    yield (p,common,mode,i+1,j+1),[(g,t if mode=='original' else (s,t),v) for g,t,s,v in valid]
def graph(rows):
    g={};t={}
    for u,v,d in rows:
        g.setdefault(u,len(g));t.setdefault(v,len(t))
    e=np.array([(g[u],len(g)+t[v]) for u,v,d in rows],dtype=np.int64)
    n=len(g)+len(t)
    mat=csc_matrix((np.tile([1,-1],len(rows)),e.ravel(),np.arange(0,2*len(rows)+1,2)),shape=(n,len(rows)))
    return e,np.array([x[-1] for x in rows],dtype=np.int64),mat,len(g)
def flow(A,d,cap):
    # delta from all ones. Exact postverification of objective by weak duality.
    res=linprog(-d,A_eq=A,b_eq=np.zeros(A.shape[0]),bounds=(-1,1 if cap else None),method='highs-ds')
    assert res.success
    x=np.rint(res.x).astype(np.int64)
    y=np.rint(-res.eqlin.marginals).astype(np.int64)
    r=d-A.T@y
    assert (A@x==0).all() and x.min()>=-1
    if cap:assert x.max()<=1
    else:assert r.max()<=0
    assert d@x==np.abs(r).sum()
    return int(d@x),r,x
def stats(rows):
    e,d,A,g=graph(rows)
    from scipy.sparse.csgraph import connected_components
    n=len(d);b=int(d.sum())
    adj=A@A.T
    rank=n-A.shape[0]+connected_components(adj,directed=False,return_labels=False)
    # Context-only centered bounds.
    groups=defaultdict(list)
    for u,v,z in rows:groups[u].append(z)
    w=sum(sum(abs(z-sorted(row)[len(row)//2]) for z in row) for row in groups.values())
    if not rank or not w:
        return [n,g,A.shape[0]-g,rank,b,w,0,b,b,0]
    radius,r,x=flow(A,d,True)
    low=b-flow(A,-d,False)[0] if radius else b
    high=b+flow(A,d,False)[0] if radius else b
    assert low<=b-radius and high>=b+radius and radius<=w
    count=int(np.count_nonzero(r))
    assert count<=rank
    return [n,g,A.shape[0]-g,rank,b,w,radius,low,high,count]
if __name__=='__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('panel scope variant a b n contexts templates rank margin row_radius radius uncap_min uncap_max counters'.split())
    memo={}
    for key,rows in cases():
        if not rows:raise ValueError(key)
        fingerprint=(key[0],key[1],key[2],tuple(x[-1] for x in rows)) if key[0]=='linux' else key
        if fingerprint not in memo:memo[fingerprint]=stats(rows)
        out.writerow([*key,*memo[fingerprint]])
        sys.stdout.flush()
