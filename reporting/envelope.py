"""Policy for a sequence of coverage floors, including delayed hard deadlines."""
from fractions import Fraction as F
import numpy as np
from scipy.optimize import linprog
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import maximum_bipartite_matching
from itertools import product,permutations,combinations
from math import lcm
if not __debug__:raise SystemExit('assertions required')
def envelope(floors):
    m=len(floors)-1
    f=list(map(F,floors))
    if m<1 or any(x<0 or m*x>k for k,x in enumerate(f)):raise ValueError('infeasible prefix floor')
    f=[max(f[:k+1]) for k in range(m+1)]
    D=lcm(*(x.denominator for x in f))
    if D*m>=2**62:raise ValueError('integer range')
    # For first j priority files by time k: separate budget bound,
    # then all future budget bounds as these are nested inspections.
    j=np.arange(m+1)
    b=np.arange(m+1)[:,None]*D-(m-j)*np.array([int(x*D) for x in f])[:,None]
    h=np.minimum(j*D,np.minimum.accumulate(b[::-1],axis=0)[::-1])
    p=np.diff(h,axis=1)
    assert (p.sum(axis=1)==j*D).all() and np.all(np.diff(p,axis=0)>=0)
    assert (p<=D).all() and (np.diff(p,axis=1)<=0).all()
    assert all(p[k].min()>=x*D for k,x in enumerate(f))
    return p,D

def direct_lp(f,weights):
    # LP over distributions on complete permutations, independent of the matrix proof.
    m=len(weights)
    perms=list(permutations(range(m)))
    cube=np.zeros((m+1,m,len(perms)))
    for j,s in enumerate(perms):
        for k,i in enumerate(s):cube[k+1:,i,j]=1
    marg=cube.reshape(-1,len(perms))
    b=np.repeat(np.array(f,dtype=float),m)
    p,D=envelope(f)
    for k in range(1,m):
        ret=linprog(-np.array(weights)@cube[k],A_ub=-marg,b_ub=-b,A_eq=np.ones((1,len(perms))),b_eq=[1])
        assert ret.success and abs(ret.fun+p[k]@weights/D)<1e-7
def continuous_tests():
    count=0;conflict=0
    for m in range(2,7):
        for steps in product(*(range(k+1) for k in range(1,m))):
            if sorted(steps)!=list(steps):continue
            f=[F(i,m) for i in (0,*steps,m)]
            p,D=envelope(f);count+=1
            conflict+=int(any(p[k,0:j].sum()<min(j*D,k*D-(m-j)*f[k]*D) for k in range(m+1) for j in range(1,m)))
            if m<=5:direct_lp(f,list(range(m,0,-1)))
    print(count,'discrete nondecreasing floor profiles,',conflict,'with incompatible separate optima')
    p,D=envelope([0,0,F(1,2),F(1,2),1])
    assert list(p[1])==[1,1,0,0] and D==2
    print('deadline example',p.tolist(),'denominator',D)
    return count
def realized(widths,floors):
    p,D=envelope(floors)
    left=np.diff(p,axis=0)
    m=len(widths);order=np.argsort(-np.array(widths),kind='stable')
    out=[]
    while left.any():
        match=maximum_bipartite_matching(csr_matrix(left),perm_type='column')
        assert min(match)>=0 and len(set(match))==m
        size=int(left[np.arange(m),match].min())
        assert size>=1
        left[np.arange(m),match]-=size
        out.append((size,tuple(int(i) for i in order[match])))
    assert sum(z for z,x in out)==D
    return out,D
if __name__=='__main__':continuous_tests()
