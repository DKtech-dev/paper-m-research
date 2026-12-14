"""Find a common disclosure set for several paired scores. Output only sizes."""
import runpy,numpy as np,random
from collections import Counter,defaultdict
from itertools import combinations
import networkx as nx
p=runpy.run_path('joint/pack.py');m=p['m']
if not __debug__:raise SystemExit('assertions required')
def groups():
    data=defaultdict(list)
    for key,rows in m['cases']():
        if key[0]=='linux' and key[3:] in [('E1','E4'),('E1','E5'),('E4','E5')]:
            data[key[1],'all'].append(rows)
            if key[2]=='effective':data[key[1],'effective'].append(rows)
        if key[:2]==('strict','all'):data[key[0],key[2]].append(rows)
    return data

def additive(e,f):
    # Vector equation f_uv=h_u-h_v checked by graph propagation.
    adj=defaultdict(list)
    for (u,v),r in zip(e,f):adj[u].append((v,-r));adj[v].append((u,r))
    val={}
    for s in adj:
        if s in val:continue
        val[s]=np.zeros(f.shape[1],dtype=int);stack=[s]
        while stack:
            u=stack.pop()
            for v,r in adj[u]:
                if v in val: assert np.array_equal(val[u]+r,val[v])
                else:val[v]=val[u]+r;stack.append(v)
def improve(e,z,seed):
    rng=random.Random(seed)
    ix=defaultdict(list)
    for i,uv in enumerate(e.tolist()):
        for v in uv:ix[v].append(i)
    nodes=list(ix)
    z=z.copy()
    for it in range(8):
        changed=False
        rng.shuffle(nodes)
        for u in nodes:
            I=ix[u];arr=z[I]
            if not arr.any():continue
            cnt=Counter(map(tuple,arr.tolist()))
            mode,c=cnt.most_common(1)[0]
            if c>cnt[(0,)*z.shape[1]]:
                z[I]-=np.array(mode);changed=True
        if not changed:break
    return z
def pairbound(e,z):
    best=0
    for a,b in ((0,1),(1,0)):
        # Matching disjoint pairs of vertices. On their common neighbors
        # unmeasured rows must all have the same vector difference.
        ix=defaultdict(dict)
        for i,edge in enumerate(e.tolist()):ix[edge[a]][edge[b]]=i
        if len(ix)>200:continue
        graph=nx.Graph()
        for u,v in combinations(ix,2):
            freq=Counter(tuple(z[ix[u][k]]-z[ix[v][k]]) for k in ix[u].keys()&ix[v].keys())
            val=sum(freq.values())-max(freq.values(),default=0)
            if val:graph.add_edge(u,v,weight=val)
        mat=nx.max_weight_matching(graph)
        assert len(set(t for uv in mat for t in uv))==2*len(mat)
        best=max(best,sum(graph[u][v]['weight'] for u,v in mat))
    return best
def solve(L):
    assert all([(u,v) for u,v,d in A]==[(u,v) for u,v,d in L[0]] for A in L)
    e,d,A,g=m['graph'](L[0])
    a=np.column_stack([m['graph'](v)[1] for v in L])
    assert np.array_equal(a[:,::3]+a[:,2::3],a[:,1::3])
    r=np.column_stack([m['flow'](A,d,True)[1] for d in a.T])
    additive(e,a-r)
    count=lambda z:np.count_nonzero(z.any(axis=1))
    chosen=r;baseline=count(r)
    for j in [0,1,2]:
        ix=[i for i in range(len(L)) if i%3!=j]
        y=r[:,ix]
        for candidate in (y,a[:,ix]):
            for seed in range(3):
                zz=improve(e,candidate,seed)
                if count(zz)<count(chosen):chosen=zz
    mask=chosen.any(axis=1)
    additive(e[~mask],a[~mask])
    ub=int(sum(mask));lb=0
    for seed in range(12):
        c=p['pack'](e,mask,seed)
        if len(c)>lb:
            used=set()
            for cycle in c:
                assert len(cycle)%2==0 and not used.intersection(cycle) and len(cycle)==len(set(cycle))
                used.update(cycle)
                for col in (0,1):assert Counter(e[cycle[::2],col])==Counter(e[cycle[1::2],col])
                assert (a[cycle[::2]].sum(axis=0)!=a[cycle[1::2]].sum(axis=0)).any()
            lb=len(c)
        if lb==ub:break
    pair=pairbound(e,a) if lb<ub else 0
    assert max(pair,lb)<=ub
    return baseline,lb,pair,max(pair,lb),ub
if __name__=='__main__':
    print('design variant separate_union packing pair_bound_if_needed lower upper')
    for k,L in groups().items():print(*k,*solve(L),flush=True)
