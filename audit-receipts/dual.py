import collections,itertools,sys,csv,time,resource
from forest import *
from measure import channel,structural,delivery
from additional import panels
if not __debug__:raise RuntimeError()

def independent(rows,X,table,cap,A,chunk,B,G):
    # Reconstruct column supports from each fact's observed source occurrences
    # rather than consulting planner spans for per-scenario membership.
    groups=collections.defaultdict(set)
    for i,x in enumerate(rows):groups[x].add(i//chunk)
    assert len(X)==len(set(X))==len(groups)
    bygroup=[[] for _ in range(G)];windows=[[] for _ in range((len(rows)+chunk-1)//chunk-B+1)]
    at=0;two=[]
    for i,x in enumerate(X):
        occ=groups[x]
        common=set(range(max(0,next(iter(occ))-B+1),min(len(windows),next(iter(occ))+1)))
        for t in occ:common.intersection_update(range(max(0,t-B+1),min(len(windows),t+1)))
        stripes=set(t%G for t in occ)
        group=list(stripes)[0] if len(stripes)==1 else -1
        assert table[i]==(*( (min(common),max(common)) if common else (-1,-1)),group,len(x))
        if not common and group<0:continue
        double=any(A[t]!=cap for t in range(at+1,at+2*len(x),2))
        desc=(at//2,at//2+len(x),double)
        for j in common:windows[j].append(desc)
        if group>=0:bygroup[group].append(desc)
        at+=2*len(x)
    assert at==len(A)
    # Validate binary independence via a separate cycle test. Singletons
    # require only unique coordinates, two-term edges then unite components.
    def rank(scenario):
        size=0;occupied=bytearray(cap);extra=[]
        for u,v,check in scenario:
            size+=v-u
            for i in range(u,v):
                a=A[2*i];b=A[2*i+1]
                if b==cap:
                    assert not occupied[a];occupied[a]=1
                else:extra.append((a,b))
        parent={}
        def find(a):
            if occupied[a]:return cap
            while a in parent:
                if parent[a] in parent:parent[a]=parent[parent[a]]
                a=parent[a]
                if a==cap:return cap
            return a
        for a,b in extra:
            a,b=find(a),find(b);assert a!=b
            if a==cap:a,b=b,a
            parent[a]=b
        return size
    w=[rank(s) for s in windows];q=[rank(s) for s in bygroup]
    assert w==structural(rows,B) and max(w+q)==cap
    return w.index(max(w)),q.index(max(q)),len(w)+len(q)
def run(root):
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    w=csv.writer(sys.stdout,lineterminator='\n')
    w.writerow('source level format n unique B scenarios signed parity burst shard directory degree2 covered firstfit best_backup winner portfolio disabled ack'.split())
    for key,rows in panels(root):
        src,level,fmt=key;scope=('/'.join(map(str,key))+'/v1').encode()
        N=(len(rows)+127)//128;H=Counter(rows)
        backups={m:base(sk,scope,rows,m) for m in ['exact','copy','columns','seq']}
        for a in backups.values():assert restore(pk,scope,a,[])==H
        best=min(backups,key=lambda x:len(backups[x]));cost=len(backups[best])
        for B in sorted({1,min(4,N),(N+7)//8}):
            z,stats=send(sk,scope,rows,128,B,8)
            K,b,s,D,twice,cells=stats
            X,table,meta,cap,A=plan(rows,128,B,8)
            assert cap==K
            first=greedy(table,8,K)
            j,g,num=independent(rows,X,table,K,A,128,B,8)
            a=rows[:128*j]+rows[(j+B)*128:]
            q=[x for i,x in enumerate(rows) if i//128%8!=g]
            # End-to-end decode after permutation and partial replay.
            for r in (a,q):
                assert restore(pk,scope,z,r[::-1]+r[:len(r)//2])==H
            actual=['','']
            if src in ('cloud','ssh'):
                actual=[]
                for mode in ('disabled','ack'):
                    received=channel(src,rows,mode)
                    assert restore(pk,scope,z,received)==H
                    actual.append(1)
            w.writerow([*key,len(rows),len(H),B,num,len(z),*stats,first,cost,best,min(len(z),cost),*actual])
if __name__=='__main__':run(sys.argv[1])
