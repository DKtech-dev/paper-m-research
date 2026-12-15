"""Auditor API for an unknown contiguous outage OR one whole stripe."""
from receipt import *
import ctypes,os,array,collections
from pathlib import Path
def meta_for(rows,chunk,B,G):
    first={};freq=Counter(rows)
    for pos,x in enumerate(rows):
        j=pos//chunk;g=j%G
        if x not in first:first[x]=g
        if first[x]!=g:first[x]=-1
    pairs=sorted(ranges(rows,chunk,B),key=lambda z:(z[1] or (-1,-1),first[z[0]]))
    X=[x for x,_ in pairs]
    table=[(*(t or (-1,-1)),first[x],len(x)) for x,t in pairs]
    size,ids=compact_tags(X)
    raw=b''.join(map(enc,[chunk,B,G,len(X),size]))+b''.join(ids)
    raw+=b''.join(enc(freq[x]) for x in X)+b''.join(enc(len(x)) for x in X)
    raw+=bytes(g+1 for l,r,g,w in table)
    last=0;seq=[]
    for l,r,g,w in table:
        if l<0:seq.append(b'\0')
        else:seq.append(enc(l-last+1)+enc(r-l));last=l
    return X,table,pack(raw+b''.join(seq))

def parse(meta):
    o=Reader(zstd.decompress(meta))
    chunk,B,G,n,size=[o.nat() for _ in range(5)]
    require(0<chunk and 0<B and 0<G<=32 and 0<size<=32 and n<=2000000)
    ids={o.get(size):i for i in range(n)};require(len(ids)==n)
    counts=[o.nat() for _ in range(n)]
    lengths=[o.nat() for _ in range(n)]
    groups=[k-1 for k in o.get(n)];table=[];last=0
    for w,g in zip(lengths,groups):
        delta=o.nat();l=r=-1
        if delta:
            l=last+delta-1;r=l+o.nat();last=l
        table.append((l,r,g,w))
    o.done()
    return G,size,ids,counts,table

def peak(table,G):
    span=Counter();stripe=[0]*G;amount=0
    for l,r,g,w in table:
        require(0<=w<=1000000 and -1<=g<G and -1<=l<=r<100000000)
        if g>=0:stripe[g]+=w
        if l>=0:span[l]+=w;span[r+1]-=w
        if g>=0 or l>=0:amount+=w
    best=cur=0
    for key in sorted(span):
        cur+=span[key];best=max(best,cur)
    return best,max(stripe),amount
def generate(table,G):
    x,y,m=peak(table,G);K=max(x,y)
    require(K<=3000000 and m<=20000000 and G*K<=4500000)
    lib=ctypes.CDLL(os.environ.get('FOREST_LIB',str(Path(__file__).with_name('forest.so').resolve())))
    u=ctypes.c_int
    fn=lib.design;fn.argtypes=[u,u,ctypes.POINTER(u),u,ctypes.POINTER(u)];fn.restype=u
    inp=array.array('i',(v for row in table for v in row))
    data=array.array('i',[0])*(m*2)
    require(inp.itemsize==4)
    require(fn(K,len(table),(u*len(inp)).from_buffer(inp),G,(u*len(data)).from_buffer(data))==m)
    return K,data

def plan(rows,chunk,B,G):
    require(1<=G<=32 and len(rows)>0)
    X,table,meta=meta_for(rows,chunk,B,G)
    K,A=generate(table,G)
    return X,table,meta,K,A

def send(sk,scope,rows,chunk,B,G):
    X,table,meta,K,A=plan(rows,chunk,B,G)
    parity=bytearray(K+1);at=twice=0
    for x,(l,r,g,w) in zip(X,table):
        if l<0 and g<0:continue
        for c in x:
            a,b=A[at],A[at+1];at+=2
            parity[a]^=c
            if b!=K:parity[b]^=c;twice+=1
    x,y,m=peak(table,G)
    require(at==2*m)
    packet=seal(sk,scope,b'F',len(rows),digest(Counter(rows)),blob(meta)+parity[:K])
    return packet,(K,x,y,len(meta),twice,m)

def recover(payload,sink):
    stream=Reader(payload);G,size,ids,counts,table=parse(stream.block())
    K,A=generate(table,G);parity=bytearray(stream.get(K));stream.done()
    X=[None]*len(counts)
    for x in set(sink):
        i=ids.get(tag(x)[:size])
        require(i!=None and X[i] is None and len(x)==table[i][-1])
        X[i]=x
    at=0;unknown=[]
    for i,(l,r,g,w) in enumerate(table):
        if X[i]==None:
            require(not w or l>=0 or g>=0)
            unknown.append((i,at,w));at+=2*w
        elif l>=0 or g>=0:
            for c in X[i]:
                a,b=A[at],A[at+1];at+=2
                parity[a]^=c
                if b!=K:parity[b]^=c
    require(at==len(A))
    if unknown:
        deg=array.array('i',[0])*K;ends=array.array('i',[0])*K;solved={}
        for i,start,w in unknown:
            for u in range(start,start+2*w,2):
                for j in (A[u],A[u+1]):
                    if j!=K:deg[j]+=1;ends[j]^=u
        todo=[i for i,t in enumerate(deg) if t==1]
        while todo:
            j=todo.pop()
            if deg[j]!=1:continue
            u=ends[j];c=parity[j];solved[u]=c
            for v in (A[u],A[u+1]):
                if v!=K:
                    deg[v]-=1;ends[v]^=u;parity[v]^=c
                    if deg[v]==1:todo.append(v)
        require(not any(deg))
        for i,start,w in unknown:
            x=bytes(solved[u] for u in range(start,start+2*w,2))
            require(ids.get(tag(x)[:size])==i)
            X[i]=x
    require(not any(parity))
    return dict(zip(X,counts))

def greedy(table,G,K):
    lib=ctypes.CDLL(os.environ.get('FOREST_LIB',str(Path(__file__).with_name('forest.so').resolve())))
    u=ctypes.c_int
    fn=lib.greedy;fn.argtypes=[u,u,ctypes.POINTER(u),u];fn.restype=u
    inp=array.array('i',(v for row in table for v in row))
    result=fn(K,len(table),(u*len(inp)).from_buffer(inp),G)
    require(K<=result<=2*K);return result
