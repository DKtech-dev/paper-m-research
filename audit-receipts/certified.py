"""Trusted source. Offline verifier which needs only a receipt, sink and trust context."""
from compare import *
from inputs import code
from itertools import chain
def alphabet(rows,raw):
    if not raw:return b'',16,{x:x for x in set(rows)}
    cols=[sorted(set(col),key=code) for col in zip(*map(json.loads,set(rows)),strict=True)]
    m=math.prod(map(len,cols));L=max(1,((m-1).bit_length()+7)//8)
    return pack(code(cols)),L,encode_dict(cols,L,set(rows))
def encode_dict(cols,L,items):
    sets=[{code(v):j for j,v in enumerate(c)} for c in cols]
    def toint(x):
        j=0
        for t,v in zip(sets,json.loads(x),strict=True):j=j*len(t)+t[code(v)]
        return j.to_bytes(L)
    return {x:toint(x) for x in items}
def invert(cols,x):
    if not cols:return x
    j=int.from_bytes(x);v=[]
    for c in reversed(cols):
        j,a=divmod(j,len(c));v.append(c[a])
    require(j==0);return code(v[::-1])
def emit(sk,scope,rows,B,raw=False,kind='table',factor=None):
    alpha,L,f=alphabet(rows,raw);H=Counter(rows)
    J={f[x]:H[x] for x in H};keys=sorted(J);require(len(J)==len(H))
    hdr=blob(alpha)+enc(L)+blob(pack(b''.join(enc(J[x]) for x in keys)))
    def sign(typ,p):return seal(sk,scope,typ,len(rows),digest(H),hdr+p)
    if kind=='gaps':
        prev=0;delta=[]
        for x in keys:
            a=int.from_bytes(x);delta.append(enc(a-prev));prev=a
        return sign(b'G',pack(b''.join(delta)))
    X,jobs=demands(rows,B)
    X=[f[x] for x in X]
    if factor:
        lean=factor<0;factor=abs(factor)
        k=max(map(len,jobs));w=(factor*k+299)//300;p=0
    else:
        w,p=size(X,jobs)
        if w is None:return None
    ch=bool(factor) and not lean;b=32 if ch else max(1,(k if factor else p).bit_length())
    data=[0]*(3*w);cnt=[0]*(3*w)
    if w:
        for x in keys:
            z=int.from_bytes(x+(fingerprint(x) if ch else b''))
            for a in buckets(x,w):data[a]^=z;cnt[a]+=1
    packed=bytearray((3*w*b+7)//8)
    for i,c in enumerate(cnt):
        for j in range(b):
            t=i*b+j;packed[t//8]|=((c>>j)&1)<<(t%8)
    return sign(b'I',enc(w)+enc(b)+enc(int(ch))+packed+b''.join(z.to_bytes(L+8*ch) for z in data))
def decode(pk,scope,z,sink):
    typ,n,h,p=unpack(pk,scope,z)
    r=Reader(p);alpha=r.block();L=r.nat()
    cols=json.loads(zstd.decompress(alpha)) if alpha else []
    mult=Reader(zstd.decompress(r.block()))
    if typ==b'G':
        gaps=Reader(zstd.decompress(r.get(len(p)-r.pos)));prev=0;known=set()
        while gaps.pos<len(gaps.b):
            a=0
            for i in range(19):
                c=gaps.get(1)[0];a|=(c&127)<<(7*i)
                if c<128:break
            else:raise Refusal('gap')
            prev+=a;known.add(prev.to_bytes(L))
    else:
        require(typ==b'I')
        w,b,ch=r.nat(),r.nat(),r.nat()
        known=set(encode_dict(cols,L,set(sink)).values()) if cols else set(sink)
        require(all(len(x)==L for x in known))
        packed=r.get((3*w*b+7)//8);cnt=[0]*(3*w)
        for i in range(3*w):
            for j in range(b):
                t=i*b+j;cnt[i]|=((packed[t//8]>>(t%8))&1)<<j
        m=L+8*ch
        data=[int.from_bytes(r.get(m)) for i in range(3*w)];r.done()
        mask=(1<<b)-1;queue=[]
        def remove(x,enqueue):
            v=int.from_bytes(x+(fingerprint(x) if ch else b''))
            for j in buckets(x,w):
                data[j]^=v;cnt[j]=(cnt[j]-1)&mask
                if enqueue and cnt[j]==1:queue.append(j)
        if w:
            for x in known:remove(x,False)
            queue=[i for i,c in enumerate(cnt) if c==1]
            while queue:
                a=queue.pop()
                if cnt[a]!=1:continue
                item=data[a].to_bytes(m);x=item[:L]
                if x in known or a not in buckets(x,w) or (ch and item[L:]!=fingerprint(x)):continue
                known.add(x);require(len(known)<=n);remove(x,True)
        require(not any(cnt) and not any(data))
    H={invert(cols,x):mult.nat() for x in sorted(known)};mult.done()
    require(sum(H.values())==n and all(H.values()) and digest(H)==h);return H
def experiment(root):
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('source level kind rows B missing width backup gaps forest cert fixed130 pass124 pass130 pass140 cells peak degree_bits'.split())
    for key,rows in chain(panels(root),native(root)):
        raw=key[-1]=='raw';B=(len(rows)+1023)//1024
        scope=('/'.join(map(str,key))+'/v1').encode()
        H=Counter(rows);alpha,L,f=alphabet(rows,raw)
        X,jobs=demands(rows,B);t=[f[x] for x in X]
        w,p=size(t,jobs)
        tests=[int(size(t,jobs,[v])[0]!=None) for v in (124,130,140)]
        gap=emit(sk,scope,rows,B,raw,'gaps')
        assert decode(pk,scope,gap,[])==H
        z=emit(sk,scope,rows,B,raw);blind=emit(sk,scope,rows,B,raw,factor=130)
        backup=min(len(base(sk,scope,rows,m)) for m in ['exact','seq','copy','columns'])
        dual=len(send(sk,scope,rows,128,B,8)[0])
        for job in [max(jobs[:-8],key=len),max(jobs[-8:],key=len)]:
            miss={X[i] for i in job};r=[x for x in reversed(rows) if x not in miss]*2
            if z:assert decode(pk,scope,z,r)==H
            if tests[1]:assert decode(pk,scope,blind,r)==H
        out.writerow([*key,len(rows),B,max(map(len,jobs)),L,backup,len(gap),dual,len(z) if z else 'NA',len(blind),*tests,*([3*w,p,max(1,p.bit_length())] if z else ['NA']*3)])
if __name__=='__main__':experiment(sys.argv[1])
