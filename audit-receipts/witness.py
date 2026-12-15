"""Independent structural verifier. Only input conversion uses the encoder."""
from certified import *
from collections import deque
def oracle(rows,B,raw):
    f=alphabet(rows,raw)[2]
    supports=defaultdict(set)
    for i,x in enumerate(rows):supports[f[x]].add(i//128)
    N=(len(rows)+127)//128
    tests=[set(range(i,i+B)) for i in range(N-B+1)]+[set(range(g,N,8)) for g in range(8)]
    # Determine unknown sets by actual subset inclusion. All subloss
    # patterns are covered by heredity, not by enumerating subsets here.
    jobs=[tuple(x for x,S in supports.items() if S<=test) for test in tests]
    def peel(w):
        mapping={}
        peak=0
        for xs in jobs:
            adj={}
            for x in xs:
                if x not in mapping:
                    h=hashlib.sha256(b'cell'+x).digest()
                    mapping[x]=tuple((i,int.from_bytes(h[i*4:i*4+4],'little')%w) for i in range(3))
                for b in mapping[x]:
                    adj.setdefault(b,set()).add(x)
            peak=max(peak,max(map(len,adj.values()),default=0))
            q=deque(a for a,v in adj.items() if len(v)==1)
            while q:
                a=q.popleft()
                if not adj[a]:continue
                x=next(iter(adj[a]))
                for b in mapping[x]:
                    adj[b].remove(x)
                    if len(adj[b])==1:q.append(b)
            if any(adj.values()):return -1
        return peak
    return jobs,peel
def main(root):
    sk=Ed25519PrivateKey.generate()
    truth=list(csv.DictReader(open('certified.csv')))
    w=csv.writer(sys.stdout,lineterminator='\n');w.writerow('source level kind demands peak_keys peak_load fixed130_pass lean_bytes chosen'.split())
    for (key,rows),r in zip(chain(panels(root),native(root)),truth,strict=True):
        assert key==(r['source'],int(r['level']),r['kind'])
        B=int(r['B']);raw=r['kind']=='raw';scope=('/'.join(map(str,key))+'/v1').encode()
        jobs,peel=oracle(rows,B,raw)
        k=max(map(len,jobs));assert k==int(r['missing'])
        p=None
        if r['cert']!='NA':
            p=peel(int(r['cells'])//3);assert p==int(r['peak']) and p<(1<<int(r['degree_bits']))
        ok=int(peel((130*k+299)//300)>=0);assert ok==int(r['pass130'])
        z=emit(sk,scope,rows,B,raw,factor=-130)
        if ok:
            f=alphabet(rows,raw)[2]
            miss=set(max(jobs,key=len));v=[x for x in rows if f[x] not in miss]
            assert decode(sk.public_key(),scope,z,v)==Counter(rows)
        cost={t:int(r[t]) for t in ('backup','gaps','forest','cert') if r[t]!='NA'}
        w.writerow([*key,len(jobs),k,p,ok,len(z),min(cost,key=cost.get)])
if __name__=='__main__':main(sys.argv[1])
