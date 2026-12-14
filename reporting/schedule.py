"""Exact rational prefix-optimal inspection policy. Input is widths only."""
from fractions import Fraction as Q
import numpy as np
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import maximum_bipartite_matching
if not __debug__:raise SystemExit('Assertions required')

def targets(m,rho=Q(1,2)):
    """Return integer prefix probabilities scaled by D. Priority is descending width."""
    rho=Q(rho)
    if m<=0 or not 0<=rho<=1:raise ValueError('need positive m and rho in [0,1]')
    D=m*rho.denominator
    if D*m>=2**62:raise ValueError('integer range')
    floor=np.arange(m+1,dtype=np.int64)[:,None]*rho.numerator
    spare=np.arange(m+1,dtype=np.int64)[:,None]*D-m*floor
    p=floor+np.clip(spare-np.arange(m)*(D-floor),0,D-floor)
    assert (p.sum(axis=1)==np.arange(m+1)*D).all() and (np.diff(p,axis=0)>=0).all()
    return p,D

def family(widths,rho=Q(1,2)):
    """Return a mixture [(integer mass, permutation)], denominator D.
    File positions refer to original order. Supply only ambiguous files.
    """
    if not all(isinstance(v,int) and v>0 for v in widths):raise ValueError('positive integer widths only')
    m=len(widths)
    if not m:return [(1,())],1
    order=sorted(range(m),key=lambda i:-widths[i])
    p,D=targets(m,rho)
    a=np.diff(p,axis=0)
    out=[];pos=np.arange(m)
    while a.any():
        match=maximum_bipartite_matching(csr_matrix(a),perm_type='column')
        assert np.array_equal(np.sort(match),pos)
        z=int(a[pos,match].min());assert z>0
        a[pos,match]-=z
        out.append((z,tuple(order[i] for i in match)))
    assert sum(z for z,perm in out)==D
    return out,D

def choose(widths,rng,rho=Q(1,2)):
    """rng supplies randrange. Draw once, then inspect successive prefixes."""
    plans,D=family(widths,rho)
    s=rng.randrange(D)
    for z,order in plans:
        if s<z:return order
        s-=z
    raise AssertionError

def evaluate(widths,hits,rho=Q(1,2)):
    assert len(widths)==len(hits)
    a,D=family(widths,rho)
    m=len(widths);mass=np.zeros((m,m),dtype=np.int64)
    first=[];hit=np.zeros(m+1,dtype=np.int64)
    for z,order in a:
        assert sorted(order)==list(range(m))
        mass[np.arange(m),order]+=z
        idx=next((k for k,i in enumerate(order,1) if hits[i]),m+1)
        hit[idx:]+=z
        first.append(z*min(idx,m))
    cumulative=np.vstack([np.zeros(m,dtype=int),mass.cumsum(axis=0)])
    order=sorted(range(m),key=lambda i:-widths[i])
    p,_=targets(m,rho)
    assert (cumulative[:,order]==p).all()
    return cumulative@np.array(widths),D,hit,sum(first),len(a)
