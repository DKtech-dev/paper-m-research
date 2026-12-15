from forest import *
from additional import panels
from measure import structural
import csv,json,sys,struct,zipfile,uuid
if not __debug__:raise RuntimeError()
def native(root):
    prev=set()
    for src,f,j in [('cloud','base.zip','base.json'),('hold','test.zip','merged_cloudtrail.json')]:
        rs=json.loads(zipfile.ZipFile(Path(root)/f).read(j))['Records']
        ids=[a['eventID'] for a in rs if a['should_sample'] is False and a['eventID'] not in prev]
        prev.update(ids)
        rows=[uuid.UUID(x).bytes for x in ids]
        assert all(str(uuid.UUID(bytes=b))==x for x,b in zip(ids,rows))
        yield (src,3,'uuid'),rows
def rawhash(x):return struct.unpack('<III',hashlib.sha256(b'cell'+x).digest()[:12])
def buckets(x,w):return tuple(i*w+a%w for i,a in enumerate(rawhash(x)))
def fingerprint(x):return hashlib.sha256(b'check'+x).digest()[:8]
def demands(rows,B):
    N=(len(rows)+127)//128
    jobs=[[] for _ in range(N-B+1+8)];occ=defaultdict(set)
    for i,x in enumerate(rows):occ[x].add(i//128)
    for i,c in enumerate(occ.values()):
        for j in range(max(0,max(c)-B+1),min(N-B,min(c))+1):jobs[j].append(i)
        if len({x%8 for x in c})==1:jobs[N-B+1+min(c)%8].append(i)
    return list(occ),jobs
def size(X,jobs,grid=range(120,161,2)):
    k=max(map(len,jobs))
    if not k:return 0,0
    lib=ctypes.CDLL(os.environ['PEEL_LIB'])
    h=array.array('I',(v for x in X for v in rawhash(x)))
    s=array.array('i',(i for job in jobs for i in [len(job),*job]))
    u=ctypes.c_int
    for f in grid:
        w=(k*f+299)//300
        p=lib.check(w,len(s),(u*len(h)).from_buffer(h),(u*len(s)).from_buffer(s))
        if p>=0:return w,p
    return None,None
def build(sk,scope,H,w,b,check):
    # check=True includes 8-byte checksum and ordinary 32-bit count
    data=[0]*(3*w);cnt=[0]*(3*w)
    if w:
        for x in H:
            z=int.from_bytes(x+(fingerprint(x) if check else b''))
            for a in buckets(x,w):data[a]^=z;cnt[a]+=1
    mask=(1<<b)-1
    packed=bytearray((3*w*b+7)//8)
    for i,c in enumerate(cnt):
        for j in range(b):
            t=i*b+j
            packed[t//8]|=((c>>j)&1)<<(t%8)
    extra=pack(canonical({x:n for x,n in H.items() if n>1}))
    raw=enc(w)+enc(b)+enc(int(check))+blob(extra)+packed+b''.join(z.to_bytes(16+8*check) for z in data)
    return seal(sk,scope,b'T',sum(H.values()),digest(H),raw)
def read(pk,scope,z,sink):
    typ,n,h,p=unpack(pk,scope,z);require(typ==b'T')
    r=Reader(p);w,b,ch=r.nat(),r.nat(),r.nat()
    extra=read_hist(zstd.decompress(r.block()))
    packed=r.get((3*w*b+7)//8);cnt=[0]*(3*w)
    for i in range(3*w):
        for j in range(b):
            t=i*b+j;cnt[i]|=((packed[t//8]>>(t%8))&1)<<j
    m=16+8*ch
    data=[int.from_bytes(r.get(m)) for i in range(3*w)];r.done()
    known=set(sink);mask=(1<<b)-1;queue=[]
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
            item=data[a].to_bytes(m);x=item[:16]
            if x in known or a not in buckets(x,w) or (ch and item[16:]!=fingerprint(x)):continue
            known.add(x);require(len(known)<=n);remove(x,True)
    require(not any(cnt) and not any(data) and extra.keys()<=known)
    H=dict.fromkeys(known,1);H.update(extra)
    require(sum(H.values())==n and digest(H)==h);return H
def study(root):
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    writer=csv.writer(sys.stdout,lineterminator='\n')
    writer.writerow('source level kind rows distinct B jobs peak_missing dual backup cells max_load compact_count_bits ordinary compact optimistic optimistic_ok'.split())
    for key,rows in __import__('itertools').chain(((key,r) for key,r in panels(root) if key[-1]=='token'),native(root)):
        H=Counter(rows);scope=('/'.join(map(str,key))+'/v1').encode()
        B=(len(rows)+1023)//1024
        X,jobs=demands(rows,B);K=max(map(len,jobs))
        packet,stats=send(sk,scope,rows,128,B,8)
        assert stats[0]==16*K
        costs=[len(base(sk,scope,rows,m)) for m in ['exact','seq','copy','columns']]
        w,p=size(X,jobs)
        prefix=[*key,len(rows),len(X),B,len(jobs),K,len(packet),min(costs)]
        if w is None:writer.writerow(prefix+['NA']*7);continue
        bits=max(1,p.bit_length())
        tables=[build(sk,scope,H,w,b,ch) for b,ch in ((32,True),(bits,False),(1,False))]
        ok=0
        for job in [max(jobs[:-8],key=len),max(jobs[-8:],key=len)]:
            miss={X[i] for i in job};received=[x for x in reversed(rows) if x not in miss]*2
            assert restore(pk,scope,packet,received)==H
            for t in tables[:2]:assert read(pk,scope,t,received)==H
            try:assert read(pk,scope,tables[2],received)==H;ok+=1
            except Refusal:pass
        writer.writerow(prefix+[3*w,p,bits,*map(len,tables),ok])
if __name__=='__main__':study(sys.argv[1])
