"""Signed multiplicity differences over 128-bit opaque handles. Standard finite-field sparse interpolation."""
from receipt import Counter,require,Refusal,Reader,enc,seal,digest
from math import gcd,isqrt
import hashlib
P=2**128+51
def prime():
    def small(n):return n>=2 and all(n%i for i in range(2,isqrt(n)+1))
    def prove(n,fac):
        import math
        assert math.prod(fac)==n-1
        for q in set(fac):
            assert any(pow(b,n-1,n)==1 and gcd(pow(b,(n-1)//q,n)-1,n)==1 for b in range(2,200))
    L=12275703273579557140363
    f=[2,3,11,569,27359837,11947489969]
    g=[2,3,3,3,3,3,17,89,6481,5816689]
    assert all(small(i) for i in f+g)
    prove(L,f);prove(P,g+[L])
def powers(h,k):
    m=[0]*(2*k)
    for x,c in h.items():
        require(len(x)==16)
        a=int.from_bytes(x,'big');v=c
        for j in range(len(m)):m[j]+=v;v=(v*a)%P
    return [x%P for x in m]
def create(sk,scope,rows,k):
    h=Counter(rows)
    require(0<k<=64 and len(rows)<P//2)
    return seal(sk,scope,b'M',len(rows),digest(h),enc(k)+b''.join(x.to_bytes(17,'big') for x in powers(h,k)))
def trim(f):
    while f and not f[-1]:f.pop()
    return f
def divrem(f,g):
    t=f[:];h=[0]*max(0,len(f)-len(g)+1);v=pow(g[-1],-1,P)
    while len(t)>=len(g):
        j=len(t)-len(g);c=t[-1]*v%P;h[j]=c
        for u,x in enumerate(g):t[j+u]=(t[j+u]-x*c)%P
        trim(t)
    return trim(h),t
def mul(f,g,h):
    out=[0]*(len(f)+len(g)-1)
    for i,a in enumerate(f):
        for j,b in enumerate(g):out[i+j]+=a*b
    return divrem(trim([x%P for x in out]),h)[1]
def power(y,n,h):
    x=[1]
    while n:
        if n&1:x=mul(x,y,h)
        y=mul(y,y,h);n>>=1
    return x
def roots(h):
    if len(h)==2:return [(-h[0]*pow(h[1],-1,P))%P]
    require(len(h)>2 and power([0,1],P,h)==[0,1])
    for a in range(64):
        v=power([a,1],(P-1)//2,h) or [0]
        v[0]=(v[0]-1)%P;trim(v)
        x,y=h,v
        while y:x,y=y,divrem(x,y)[1]
        if 1<len(x)<len(h):return roots(x)+roots(divrem(h,x)[0])
    raise Refusal('factorization cap')
def solve(matrix):
    n=len(matrix)
    for j in range(n):
        i=next((k for k in range(j,n) if matrix[k][j]),None)
        if i is None:return None
        matrix[j],matrix[i]=matrix[i],matrix[j]
        q=pow(matrix[j][j],-1,P)
        matrix[j]=[a*q%P for a in matrix[j]]
        for l,row in enumerate(matrix):
            if l==j:continue
            b=row[j];matrix[l]=[(a-b*c)%P for a,c in zip(row,matrix[j])]
    return [row[-1] for row in matrix]
def recover(payload,sink,typ):
    require(typ==b'M')
    r=Reader(payload);k=r.nat()
    require(0<k<=64 and len(sink)<P//2)
    H=Counter(sink)
    m=[(int.from_bytes(r.get(17),'big')-x)%P for x in powers(H,k)]
    r.done()
    if not any(m):return H
    for s in range(k,0,-1):
        coeff=solve([m[i:i+s]+[-m[i+s]%P] for i in range(s)])
        if coeff is None:continue
        poly=coeff+[1]
        pts=roots(poly)
        require(len(set(pts))==s and all(x<1<<128 for x in pts))
        diff=solve([[pow(x,j,P) for x in pts]+[m[j]] for j in range(s)])
        require(diff!=None)
        for x,c in zip(pts,diff):
            key=x.to_bytes(16,'big')
            H[key]+=c-P if c>P//2 else c
            if not H[key]:del H[key]
        return H
    raise Refusal('bad rank')
