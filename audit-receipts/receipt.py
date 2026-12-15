"""Authenticated exact projection restoration. Python 3.14, cryptography, zstandard via stdlib.
Public API takes opaque bytes. Never overwrite or silently replace source evidence.
"""
from collections import Counter,defaultdict
from compression import zstd
import hashlib,hmac,math,struct,heapq
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
class Refusal(ValueError):pass
def require(cond):
    if not cond:raise Refusal('inconsistent evidence')
def enc(n):
    require(n>=0)
    a=bytearray()
    while n>=128:a.append((n&127)|128);n>>=7
    a.append(n)
    return bytes(a)
def blob(x):return enc(len(x))+x
class Reader:
    def __init__(self,b):self.b=b;self.pos=0
    def get(self,n):
        s=self.pos;self.pos+=n
        require(n>=0 and self.pos<=len(self.b))
        return self.b[s:self.pos]
    def nat(self):
        v=0
        for i in range(10):
            c=self.get(1)[0];v|=(c&127)<<(7*i)
            if c<128:return v
        raise Refusal('integer limit')
    def block(self):return self.get(self.nat())
    def done(self):require(self.pos==len(self.b))
def canonical(H):
    return b''.join(blob(x)+enc(H[x]) for x in sorted(H))
def read_hist(payload):
    o=Reader(payload);h={}
    while o.pos<len(payload):
        x=o.block();c=o.nat()
        require(c>0 and x not in h);h[x]=c
    return h
def digest(H):return hashlib.sha256(canonical(H)).digest()
def pack(x):return zstd.compress(x,level=6)
def seal(sk,scope,typ,n,root,payload):
    a=b'AR1'+blob(scope)+typ+enc(n)+root+payload
    return sk.sign(a)+a
def unpack(pk,scope,packet):
    pk.verify(packet[:64],packet[64:])
    o=Reader(packet[64:]);require(o.get(3)==b'AR1' and o.block()==scope)
    return o.get(1),o.nat(),o.get(32),o.b[o.pos:]
def sequential(x):return b''.join(map(blob,x))
def split(x):
    r=Reader(x)
    while r.pos<len(x):yield r.block()
def base(sk,scope,rows,mode):
    h=Counter(rows)
    if mode=='exact':t,p=b'H',pack(canonical(h))
    elif mode=='seq':t,p=b'Q',pack(sequential(rows))
    elif mode=='copy':t,p=b'C',pack(b''.join(map(blob,sorted(h)))+b''.join(enc(h[x]) for x in sorted(h)));p=enc(len(h))+p
    elif mode=='columns':
        x=sorted(h);L=enc(len(x))
        lengths=b''.join(enc(len(k)) for k in x)
        counts=b''.join(enc(h[k]) for k in x)
        t,p=b'L',L+pack(lengths+counts+b''.join(x))
    elif mode=='digest': t,p=b'D',b''
    else:raise ValueError(mode)
    return seal(sk,scope,t,len(rows),digest(h),p)

def ranges(rows,chunk,B):
    n=(len(rows)+chunk-1)//chunk;require(0<B<=n)
    points={}
    for i,x in enumerate(rows):
        q=i//chunk
        if x not in points:points[x]=[q,q]
        else:points[x][1]=q
    for x,(a,b) in points.items():
        l=max(0,b-B+1);r=min(n-B,a)
        yield x,(l,r) if l<=r else None

def allocate(items,pad):
    # Items sorted by left endpoint. Lane IDs are never stored on wire.
    busy=[];free=[];peak=0;plan=[]
    unit=max((w for t,w in items if t),default=0)
    for i,(t,w) in enumerate(items):
        if t is None:plan.append(());continue
        l,r=t
        while busy and busy[0][0]<l:
            _,_,q=heapq.heappop(busy);free.extend(q)
        need=unit if pad else w
        use=free[-need:] if need else []
        if use:del free[-len(use):]
        if need>len(use):
            grow=need-len(use);use.extend(range(peak,peak+grow));peak+=grow
        heapq.heappush(busy,(r,i,use))
        plan.append(use[:w])
    return peak,plan

def tag(x):return hashlib.sha256(b'roster-v1'+x).digest()
def compact_tags(X):
    raw=[tag(x) for x in X]
    for s in range(1,33):
        tags=[h[:s] for h in raw]
        if len(set(tags))==len(X):return s,tags
    raise Refusal('nonunique content address')
def synth(sk,scope,rows,chunk,B,pad=False):
    H=Counter(rows);pairs=sorted(ranges(rows,chunk,B),key=lambda t:t[1] or (-1,-1))
    X=[x for x,t in pairs]
    size,tags=compact_tags(X)
    items=[(t,len(x)) for x,t in pairs]
    peak,plan=allocate(items,pad);parity=bytearray(peak)
    for x,lanes in zip(X,plan):
        for a,j in zip(x,lanes):parity[j]^=a
    meta=b''.join(map(enc,(chunk,B,len(X),size)))+b''.join(tags)
    meta+=b''.join(enc(H[x]) for x in X)+b''.join(enc(len(x)) for x in X)
    prior=0;spans=[]
    for _,t in pairs:
        if t is None:spans.append(b'\x00')
        else:
            a,b=t;spans.append(enc(a-prior+1)+enc(b-a));prior=a
    meta=pack(meta+b''.join(spans))
    return seal(sk,scope,b'P' if pad else b'B',len(rows),digest(H),blob(meta)+parity),peak,len(meta)
def rebuild(payload,sink,pad):
    w=Reader(payload);o=Reader(zstd.decompress(w.block()))
    chunk,B,n,size=(o.nat() for _ in range(4))
    require(0<size<=32 and chunk and B)
    indices={o.get(size):i for i in range(n)}
    require(len(indices)==n)
    counts=[o.nat() for i in range(n)];lengths=[o.nat() for i in range(n)]
    prior=0;items=[]
    for length in lengths:
        delta=o.nat();t=None
        if delta:
            prior+=delta-1;t=(prior,prior+o.nat())
        items.append((t,length))
    o.done();peak,plan=allocate(items,pad)
    parity=bytearray(w.get(peak));w.done()
    values=[None]*n
    for x in set(sink):
        k=tag(x)[:size]
        require(k in indices)
        i=indices[k]
        require(values[i] is None and lengths[i]==len(x))
        values[i]=x
        for a,j in zip(x,plan[i]):parity[j]^=a
    used=set()
    for i,v in enumerate(values):
        if v is not None:continue
        lanes=plan[i]
        require(len(lanes)==lengths[i] and used.isdisjoint(lanes))
        used.update(lanes);v=bytes(parity[j] for j in lanes)
        require(indices.get(tag(v)[:size])==i)
        values[i]=v
    return dict(zip(values,counts))
def restore(pk,scope,packet,sink):
    typ,n,root,payload=unpack(pk,scope,packet)
    if typ==b'H':out=read_hist(zstd.decompress(payload))
    elif typ==b'D':out=Counter(sink)
    elif typ==b'Q':out=Counter(split(zstd.decompress(payload)))
    elif typ==b'L':
        rd=Reader(payload);k=rd.nat();o=Reader(zstd.decompress(payload[rd.pos:]))
        lens=[o.nat() for _ in range(k)];vals=[o.nat() for _ in range(k)]
        out={o.get(w):v for w,v in zip(lens,vals)};o.done()
    elif typ==b'C': 
        rd=Reader(payload);k=rd.nat();o=Reader(zstd.decompress(payload[rd.pos:]))
        X=[o.block() for _ in range(k)];out=dict(zip(X,[o.nat() for x in X]));o.done()
    elif typ in (b'B',b'P'):out=rebuild(payload,sink,typ==b'P')
    elif typ==b"M":
        from sparse import recover
        out=recover(payload,sink,typ)
    elif typ==b'F':
        from forest import recover
        out=recover(payload,sink)
    else:raise Refusal('unknown version')
    require(sum(out.values())==n and all(c>0 for c in out.values()) and hmac.compare_digest(root,digest(out)))
    return out
