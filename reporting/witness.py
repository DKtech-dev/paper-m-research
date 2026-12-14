"""Retrospective oracle. All indices are anonymous width ranks with positives first in ties.
The search need not succeed on arbitrary inputs. The verifier uses no matching algorithm."""
import csv,sys,runpy
from pathlib import Path
from fractions import Fraction as F
import numpy as np
if not __debug__:raise SystemExit('assertions required')

def search(v,seed=0):
    from scipy.sparse import csr_matrix
    from scipy.sparse.csgraph import maximum_bipartite_matching as match
    n=len(v);mask=np.array([bool(t[1]) for t in v]);J=np.where(mask)[0]
    x,d=runpy.run_path('reporting/schedule.py')['targets'](n)
    # t+1 is the first prefix with expected exceptional mass at least one.
    t=int(np.argmax(x[:,mask].sum(axis=1)>=d))-1
    a=np.diff(x,axis=0)
    rng=np.random.default_rng(seed)
    orders=[]
    for left in range(d,0,-1):
        b=a>0
        mass=a[:t,mask].sum(axis=0)
        if mass.sum()<left:
            # No early hit in this permutation. Force one at the next position.
            b[:t,mask]=False
            b[t,~mask]=False
            options=[b]
        else:
            # Exactly one early hit. Try each candidate until a matching exists.
            assert mass.sum()==left
            options=[]
            for i in rng.permutation(J[mass>0]):
                z=b.copy()
                z[:t,mask]=False
                z[:t,i]=b[:t,i]
                z[t:,i]=False
                options.append(z)
        for c in options:
            r=rng.permutation(n);s=rng.permutation(n)
            h=match(csr_matrix(c[r][:,s]),perm_type='column')
            if min(h)>=0:
                order=s[h[np.argsort(r)]]
                a[np.arange(n),order]-=1
                orders.append(order)
                break
        else:raise ValueError('no certificate found by this search')
    assert not a.any()
    return np.array(orders,dtype=np.uint16)

def check(v,orders,record):
    n=len(v);den=2*n
    widths=np.array([w for w,h in v])
    hits=np.array([h for w,h in v],dtype=bool)
    assert orders.shape==(den,n) and (np.sort(orders,axis=1)==np.arange(n)).all()
    assert int(record['m'])==n and int(record['p'])==np.argmax(hits)+1 and int(record['r'])==sum(hits)
    cnt=np.zeros(n,dtype=np.int64)
    first=np.argmax(hits[orders],axis=1)+1
    for k in range(1,n+1):
        cnt+=np.bincount(orders[:,k-1],minlength=n)
        assert min(cnt)>=k
        # Every strict width boundary must attain its upper bound.
        for j in range(1,n):
            if widths[j-1]>widths[j]:
                assert sum(cnt[:j])==min(j*den,k*den-(n-j)*k)
        assert sum(first<=k)==min(den,sum(cnt[hits]))
    val=F(int(first.sum()),den)
    assert val==F(record['half_bound'])>F(record['uniform'])
    return val

def audit(data,create=False):
    path='reporting/orders.npz'
    archive={} if create else np.load(path,allow_pickle=False)
    records=iter(csv.DictReader(open('reporting/certificate.csv')))
    names=[]
    for key,raw in data:
        if not any(z for w,z in raw):continue
        v=sorted(raw,reverse=True)
        record=next(records)
        assert list(map(str,key))==[record[i] for i in ['period','panel','a','b']]
        name='_'.join(map(str,key))
        names.append(name)
        if create:archive[name]=search(v)
        val=check(v,archive[name],record)
        print(name,len(archive[name]),'verified permutations. Optimum',val)
    assert set(names)==set(archive) and next(records,None) is None
    if create:np.savez_compressed(path,**archive)
if __name__=='__main__':
    audit(runpy.run_path('reporting/run.py')['histograms'](Path(sys.argv[1])),sys.argv[2:]==['--create'])
