from cost import *
from cryptography.exceptions import InvalidSignature
import tempfile,itertools
if not __debug__:raise RuntimeError()
def throws(test):
    try:test()
    except (Refusal,InvalidSignature,KeyError,IndexError,ValueError):return
    raise AssertionError('unsafe acceptance')
def validate(rows,B,G=8,chunk=1):
    N=(len(rows)+chunk-1)//chunk
    X,t,m,K,A=plan(rows,chunk,B,G)
    demands=[set(range(j,j+B)) for j in range(N-B+1)]+[set(range(g,N,G)) for g in range(G)]
    sets=[set(X)-{x for i,x in enumerate(rows) if i//chunk not in s} for s in demands]
    assert K==max(sum(map(len,s)) for s in sets)
    at=0;cols={}
    for x in X:
        if not any(x in s for s in sets):continue
        cols[x]=[]
        for j in x:
            a,b=A[at:at+2];at+=2
            cols[x].append((1<<a)^(0 if b==K else 1<<b))
    assert at==len(A)
    for s in sets:
        pivot={}
        for x in s:
            for v in cols[x]:
                while v and v.bit_length() in pivot:v^=pivot[v.bit_length()]
                assert v
                pivot[v.bit_length()]=v
    return K,greedy(t,G,K)
sk=Ed25519PrivateKey.generate();pk=sk.public_key()
c=0
for n in range(1,7):
    for rows in itertools.product([b'a',b'bc',b'def'],repeat=n):
        for B in range(1,n+1):
            validate(rows,B,3);c+=1
print('Elimination and peak checks',c)
assert validate([bytes([i]) for i in range(9)],2)==(2,3)
assert not any(all(v[i]!=v[(i+1)%9] for i in range(9)) for v in itertools.product([1,2],repeat=9))
assert not any(len(set(v))==4 for v in itertools.product(range(1,4),repeat=4))
print('Odd cycle and three-family obstruction verified')
trials=outside=refused=0
for rows in [[b'a',b'bb',b'ccc',b'bb',b'eee',b'g'],[b'x']*5,[b'']+[b'a']*4]:
    H=Counter(rows);z,_=send(sk,b'window',rows,1,2,3)
    for bits in itertools.product([0,1],repeat=len(rows)):
        missing={i for i,b in enumerate(bits) if b}
        valid=any(missing<=set(range(i,i+2)) for i in range(len(rows)-1)) or len({i%3 for i in missing})<=1
        sink=[x for i,x in enumerate(rows) if not bits[i]][::-1]*4
        trials+=valid;outside+=not valid
        try:assert restore(pk,b'window',z,sink)==H
        except Refusal:assert not valid;refused+=1
print('Forest subset trials',trials,'outside',outside,'refused',refused)
rows=[i.to_bytes(16) for i in (0,1,2,2,4,5,0,10,5,3,2)]
t=emit(sk,b'w',rows,1);assert t
for bits in itertools.product([0,1],repeat=len(rows)):
    assert decode(pk,b'w',t,[x for i,x in enumerate(rows) if bits[i]]*3)==Counter(rows)
print('All 2048 partial losses in a single request with multiplicities verified')
for packet in (t,send(sk,b'w',rows,128,1,8)[0]):
    throws(lambda:consume(pk,b'x',packet,rows))
    throws(lambda:consume(pk,b'w',packet[:-1],rows))
    throws(lambda:consume(pk,b'w',packet[:70]+bytes([packet[70]^1])+packet[71:],rows))
    throws(lambda:consume(Ed25519PrivateKey.generate().public_key(),b'w',packet,rows))
    throws(lambda:consume(pk,b'w',packet,rows+[b'p'*16]))
    typ,n,h,p=unpack(pk,b'w',packet)
    throws(lambda:consume(pk,b'w',seal(sk,b'w',typ,n,b'x'*32,p),rows))
print('Wrong scope, truncation, modification, wrong key, alien input and signed bad root rejected on both methods')
with tempfile.TemporaryDirectory() as dest:
    d=Path(dest);(d/'private').write_bytes(sk.private_bytes_raw());(d/'public').write_bytes(pk.public_bytes_raw())
    for kind in ['raw','token','uuid']:
        def val(i):
            if kind=='raw':return ['allow',i,None]
            if kind=='token':return i.to_bytes(16).hex()
            return str(uuid.UUID(int=i))
        seq=[val(i) for i in range(512)]+[val(0)]
        for name,s in [('source',seq),('sink',seq[128:][::-1]*2)]:
            (d/name).write_bytes(b''.join(code(x)+b'\n' for x in s))
        args=[sys.executable,'-B','audit.py','--kind',kind,'--packet',d/kind,'--burst','1']
        subprocess.run(args+['issue','--key',d/'private','--rows',d/'source','--scope','fresh'],check=True)
        for scope in ('invalid','fresh'):
            out=d/(kind+scope)
            v=subprocess.run(args+['restore','--key',d/'public','--scope',scope,'--output',out,'--rows',d/'sink'],capture_output=True)
            if scope=='invalid':assert v.returncode!=0 and not out.exists()
            else:
                assert v.returncode==0 and {code(a):b for a,b in map(json.loads,out.read_bytes().splitlines())}==Counter(map(code,seq))
print('CLI round trips and wrong scope refusals passed on raw, token, uuid')
