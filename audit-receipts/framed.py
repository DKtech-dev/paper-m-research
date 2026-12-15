from certified import *
def layout(lens,B):
    N=len(lens)
    table=[(max(0,i-B+1),min(i,N-B),i%8,n) for i,n in enumerate(lens)]
    K,A=generate(table,8);return K,A
def blocks(rows):
    return [pack(sequential(rows[i:i+128])) for i in range(0,len(rows),128)]
def issue(sk,scope,rows,B):
    pieces=blocks(rows);lens=list(map(len,pieces))
    K,A=layout(lens,B);parity=bytearray(K+1);at=0
    for x in pieces:
        for c in x:
            parity[A[at]]^=c;parity[A[at+1]]^=c;at+=2
    meta=pack(b''.join(map(enc,lens)))
    return seal(sk,scope,b'J',len(rows),digest(Counter(rows)),enc(B)+blob(meta)+parity[:K])
def indexed(pk,scope,z,parts):
    typ,n,h,p=unpack(pk,scope,z);require(typ==b'J')
    r=Reader(p);B=r.nat();s=Reader(zstd.decompress(r.block()))
    lens=[s.nat() for _ in range((n+127)//128)];s.done()
    K,A=layout(lens,B);parity=bytearray(r.get(K));r.done()
    deg=array.array('i',[0])*K;ids=array.array('i',[0])*K
    buf=bytearray(sum(lens));pos=0
    for i,l in enumerate(lens):
        if i in parts:
            x=pack(sequential(parts[i]));require(len(x)==l)
            buf[pos:pos+l]=x
        for t in range(pos,pos+l):
            for j in (A[2*t],A[2*t+1]):
                if j==K:continue
                if i not in parts:deg[j]+=1;ids[j]^=t
                else:parity[j]^=buf[t]
        pos+=l
    todo=[j for j,v in enumerate(deg) if v==1]
    while todo:
        a=todo.pop()
        if deg[a]!=1:continue
        t=ids[a];c=parity[a];buf[t]=c
        for j in (A[2*t],A[2*t+1]):
            if j!=K:
                parity[j]^=c;ids[j]^=t;deg[j]-=1
                if deg[j]==1:todo.append(j)
    require(not any(deg) and not any(parity))
    H=Counter();at=0
    for l in lens:
        H.update(split(zstd.decompress(buf[at:at+l])));at+=l
    require(sum(H.values())==n and digest(H)==h);return H
def run(root):
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('source level kind n requests signed blind_bag'.split())
    for (key,rows),r in zip(chain(panels(root),native(root)),csv.DictReader(open('certified.csv')),strict=True):
        assert key==(r['source'],int(r['level']),r['kind'])
        scope=('/'.join(map(str,key))+'/v1').encode()
        B=int(r['B']);lens=list(map(len,blocks(rows)));N=len(lens)
        z=issue(sk,scope,rows,B)
        for sets in ([range(i,i+B) for i in range(N-B+1)],[range(g,N,8) for g in range(8)]):
            worst=max(sets,key=lambda t:sum(lens[i] for i in t))
            parts={i:rows[i*128:i*128+128] for i in range(N) if i not in worst}
            assert indexed(pk,scope,z,parts)==Counter(rows)
        out.writerow([*key,len(rows),N,len(z),min(int(r[x]) for x in ('backup','gaps','forest','cert') if r[x]!='NA')])
if __name__=='__main__':run(sys.argv[1])
