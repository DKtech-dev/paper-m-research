from receipt import *
from inputs import load,code,handle
import time,resource,json,sys,csv,statistics,gc,io,zipfile
from pathlib import Path
if not __debug__:raise RuntimeError()
def sources(path):
    root=Path(path);data=load(root)
    raw=(root/'firewall.zip').read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='9865aa2f47a269b4d76c48ea33f30c3a050da855b9ab7a5d218fe560eff9470a'
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=csv.DictReader(io.StringIO(z.read('log2.csv').decode()))
        data['firewall']=[]
        for r in rows:
            a=[r['Action']];b=a+[r['Destination Port']]
            assert len(r)==12 and all(v for v in r.values())
            data['firewall'].append([a,b,b+[r['Source Port'],r['Bytes']]])
    return data

def panels(path):
    for source,A in sources(path).items():
        for j in range(3):
            for typ in ['raw','token']:
                rows=[code(r[j]) if typ=='raw' else bytes.fromhex(handle(r[j])) for r in A]
                yield (source,j,typ),rows

def channel(source,rows,mode):
    ops=json.load(open('observations.json'))[mode]['attempts']
    return [x for a,j,n,c,e,*_ in ops if a==source and e for x in rows[128*j:128*(j+1)]]

def delivery(path='observations.json'):
    data=json.load(open('data.json'));output=[]
    for mode,z in json.load(open(path)).items():
        for source in ('cloud','ssh'):
            triples=['.'.join(e) for e in zip(*data[source])]
            verified=[]
            for a,j,n,status,persist,h,b in z['attempts']:
                if a!=source:continue
                expected=triples[128*j:128*(j+1)]
                assert len(expected)==n and hashlib.sha256(chr(10).join(expected).encode()).hexdigest()==h
                verified.append((j,n,status,persist,b))
            sent=[i for a,i,status in z['client'] if a==source]
            assert sent==list(range(math.ceil(len(triples)/128)))
            unique={j:n for j,n,s,p,b in verified if p}
            output.append((source,mode,len(triples),len(verified),sum(n*p for j,n,s,p,b in verified),sum(unique.values()),sum(b for j,n,s,p,b in verified)))
    return output

def rowtest(pk,scope,z,sink,H):
    try:out=restore(pk,scope,z,sink)
    except Refusal:return 0
    assert out==H
    return 1

def structural(rows,B):
    # Independently count truly absent bytes by deleting each contiguous window.
    blocks=[Counter(rows[j:j+128]) for j in range(0,len(rows),128)]
    H=Counter(rows);U=Counter()
    for d in blocks[:B]:U.update(d)
    lost=sum(len(k) for k,v in U.items() if v==H[k]);nums=[lost]
    for start in range(len(blocks)-B):
        for k,v in blocks[start].items():
            if U[k]==H[k]:lost-=len(k)
            U[k]-=v
        for k,v in blocks[start+B].items():
            U[k]+=v
            if U[k]==H[k]:lost+=len(k)
        nums.append(lost)
    return nums

def amortized(sk,scope,rows,B):
    # Matched, position-aware stripe. Source request indices identify missing chunks.
    pieces=[pack(sequential(rows[i:i+128])) for i in range(0,len(rows),128)]
    data=[];proof=[]
    for offset in range(B):
        stripe=pieces[offset::B]
        L=max(map(len,stripe))
        x=0
        for t in stripe:x^=int.from_bytes(t,'little')
        data.append(blob(x.to_bytes(L,'little')))
    payload=enc(B)+enc(len(pieces))+blob(pack(b''.join(enc(len(t)) for t in pieces)))+b''.join(data)
    return seal(sk,scope,b'R',len(rows),digest(Counter(rows)),payload)

def recover_stripe(pk,scope,z,parts):
    typ,n,h,p=unpack(pk,scope,z)
    require(typ==b'R')
    rd=Reader(p);B=rd.nat();N=rd.nat();q=Reader(zstd.decompress(rd.block()));L=[q.nat() for _ in range(N)];q.done()
    result=Counter()
    for offset in range(B):
        xor=int.from_bytes(rd.block(),'little');gaps=[]
        for i in range(offset,N,B):
            if i not in parts:gaps.append(i);continue
            result.update(parts[i]);xor^=int.from_bytes(pack(sequential(parts[i])),'little')
        assert len(gaps)<=1
        if gaps:result.update(split(zstd.decompress(xor.to_bytes(L[gaps[0]],'little'))))
    assert hmac.compare_digest(h,digest(result)) and sum(result.values())==n
    return result

def main(path,timings):
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    f=csv.writer(sys.stdout,lineterminator='\n')
    f.writerow('source level format n distinct B windows checked root exact seq copy columns stripe packet peak directory padded padded_peak empty_pass disabled_pass ack_pass'.split())
    with open(timings,'w') as tf:
        t=csv.writer(tf,lineterminator='\n');t.writerow('source level format B method make_ms read_ms maxrss_kib'.split())
        for key,rows in panels(path):
            source,j,typ=key;scope=('/'.join(map(str,key))+'/v1').encode()
            H=Counter(rows);N=math.ceil(len(rows)/128)
            ts=lambda:time.perf_counter_ns()
            def clock(fn,read,name,B=0):
                t0=ts();v=fn();t1=ts();out=read(v);t2=ts()
                assert out==H
                t.writerow([*key,B,name,round((t1-t0)/1e6,3),round((t2-t1)/1e6,3),resource.getrusage(resource.RUSAGE_SELF).ru_maxrss])
                return v
            basics=[]
            for method in ['digest','exact','seq','copy','columns']:
                z=clock(lambda:base(sk,scope,rows,method),lambda v:restore(pk,scope,v,rows),method)
                basics.append(len(z))
            for B in sorted({1,min(4,N),math.ceil(N/8)}):
                nums=structural(rows,B)
                worst=nums.index(max(nums))
                def view(i):return rows[:i*128]+rows[(i+B)*128:]
                v=view(worst)
                z,peak,ds=clock(lambda:synth(sk,scope,rows,128,B),lambda x:restore(pk,scope,x[0],v),'interval',B)
                assert peak==max(nums)
                p,wide,_=clock(lambda:synth(sk,scope,rows,128,B,True),lambda x:restore(pk,scope,x[0],v),'padded',B)
                assert wide>=peak
                parts={i:rows[128*i:128*(i+1)] for i in range(N) if not worst<=i<worst+B}
                stripe=clock(lambda:amortized(sk,scope,rows,B),lambda x:recover_stripe(pk,scope,x,parts),'stripe',B)
                positions=range(len(nums)) if source!='firewall' else sorted({0,len(nums)//2,len(nums)-1,worst})
                for i in positions:
                    s=view(i)
                    # Remove request framing, reverse and duplicate surviving records.
                    assert restore(pk,scope,z,s[::-1]+s[::7])==H
                assert restore(pk,scope,z,rows)==H
                pilot=[rowtest(pk,scope,z,channel(source,rows,m),H) for m in ('disabled','ack')] if source in ('cloud','ssh') else ['','']
                f.writerow([*key,len(rows),len(H),B,len(nums),len(positions),*basics,len(stripe),len(z),peak,ds,len(p),wide,rowtest(pk,scope,z,[],H),*pilot])
if __name__=='__main__':main(sys.argv[1],sys.argv[2])
