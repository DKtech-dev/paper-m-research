"""Per-item, per-prefix constraints. No optimizer is used to generate the plan.
Floors have shape (m+1,m), with k=0 included. Use exact rational input.
"""
from fractions import Fraction as F
from itertools import permutations,product
from math import lcm
import numpy as np
from scipy.optimize import linprog
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import maximum_bipartite_matching
if not __debug__:raise SystemExit('assertions required')
def policy(weights,lower):
    m=len(weights)
    if m<1 or min(weights)<0 or len(lower)!=m+1 or any(len(row)!=m for row in lower):raise ValueError('dimensions or weights')
    order=sorted(range(m),key=lambda i:-weights[i])
    f=[[F(row[i]) for i in order] for row in lower]
    if any(v<0 or v>1 for row in f for v in row):raise ValueError('floor outside [0,1]')
    D=lcm(*(v.denominator for row in f for v in row))
    if D*m>=2**62:raise ValueError('scale denominator too large')
    f=np.maximum.accumulate(np.array([[int(v*D) for v in row] for row in f],dtype=np.int64),axis=0)
    if np.any(f.sum(axis=1)>D*np.arange(m+1)):raise ValueError('incompatible floors')
    b=np.zeros((m+1,m+1),dtype=np.int64)
    b[:,:m]=f[:,::-1].cumsum(axis=1)[:,::-1]
    b=D*np.arange(m+1)[:,None]-b
    h=np.minimum(np.arange(m+1)*D,np.minimum.accumulate(b[::-1],axis=0)[::-1])
    p=np.diff(h,axis=1)
    assert (p>=f).all() and (p.sum(axis=1)==np.arange(m+1)*D).all()
    assert (np.diff(p,axis=0)>=0).all() and (p[-1]==D).all()
    return p[:,np.argsort(order)],D
def decompose(p,D):
    a=np.diff(p,axis=0)
    n=len(a)
    assert (a>=0).all() and (a.sum(axis=1)==D).all() and (a.sum(axis=0)==D).all()
    plans=[]
    while a.any():
        v=maximum_bipartite_matching(csr_matrix(a),perm_type='column')
        assert sorted(v)==list(range(n))
        mass=int(a[np.arange(n),v].min())
        assert mass>0
        a[np.arange(n),v]-=mass
        plans.append((mass,tuple(map(int,v))))
    assert sum(i for i,x in plans)==D
    return plans
def verify(w,f):
    n=len(w)
    p,D=policy(w,f)
    out=decompose(p,D)
    a=np.zeros_like(p)
    for z,s in out:
        for j,i in enumerate(s):a[j+1:,i]+=z
    assert np.array_equal(a,p)
    # Compare every prefix with an LP over all possible full permutations.
    orders=list(permutations(range(n)))
    cube=np.zeros((n+1,n,len(orders)))
    for i,s in enumerate(orders):
        for j,v in enumerate(s):cube[j+1:,v,i]=1
    for k in range(1,n):
        res=linprog(-np.array(w)@cube[k],A_ub=-cube.reshape(-1,len(orders)),b_ub=-np.array(f,dtype=float).ravel(),A_eq=np.ones((1,len(orders))),b_eq=[1])
        assert res.success and abs(res.fun+np.array(w)@p[k]/D)<1e-7
def main():
    # Exhaust all feasible three-item profiles with half-grid lower bounds.
    feasible=0
    for a,b in product(product([0,F(1,2),1],repeat=3),repeat=2):
        if sum(a)>1 or sum(map(max,a,b))>2:continue
        verify([2,7,5],[[0]*3,a,b,[1]*3]);feasible+=1
    try:policy([2,1],[[0,0],[1,1],[1,1]])
    except ValueError:pass
    else:raise ValueError
    # Structured heterogeneous profiles from random probability measures.
    rng=np.random.default_rng(7261)
    total=0
    for n in range(2,7):
        for _ in range(10):
            x=np.zeros((n+1,n),dtype=int)
            for i in range(8):
                for j,t in enumerate(rng.permutation(n)):x[j+1:,t]+=1
            f=[[F(int(rng.integers(0,y+1)),8) for y in row] for row in x]
            verify(rng.integers(1,13,n).tolist(),f)
            total+=1
    print('permutation LP checked all prefixes:',feasible,'3-item half-grid profiles and',total,'generated feasible profiles')
    print('incompatible request rejected')
if __name__=='__main__':main()
