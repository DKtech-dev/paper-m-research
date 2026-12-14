"""Alternate parser and exact integer network simplex. No analysis imports."""
from collections import Counter,defaultdict,deque
from itertools import combinations
import csv,gzip,json,runpy
from pathlib import Path
import networkx as nx
if not __debug__:raise SystemExit('assertions required')
def datasets():
    # Optional raw mode uses the separately held source observations.
    if not Path('exp/config/runs/r1').is_dir():
        with gzip.open('joint/coded-comparisons.json.gz','rt') as handle:
            frozen=json.load(handle)
        assert len(frozen)==90
        for key,records in frozen:
            yield tuple(key),[tuple(r) for r in records]
    else:
        t,y=runpy.run_path('assurance/independent.py')['read'](Path('exp/config/runs/r1'))
        for mode in ['start','endpoints']:
            for coord,name in enumerate(['real','effective','saved']):
                for a,b in combinations(range(6),2):
                    v=[]
                    for k,h in sorted(t):
                        if h!='mid' or (mode=='endpoints' and t[k,'post'][3]!='0'):continue
                        u=(k[:3],t[k,'mid'][:3])+(t[k,'post'][:3] if mode=='endpoints' else ())
                        score=sum((y[b][k,p]!=t[k,p][coord])-(y[a][k,p]!=t[k,p][coord]) for p in ('mid','post'))
                        v.append((u,k.rsplit('__',1)[0],score))
                    yield ('linux',mode,name,'E'+str(a),'E'+str(b)),v
    tables=defaultdict(dict)
    for p,b,rows in json.load(gzip.open('external/coded.json.gz')):
        tables[p][b]={(g,k):(s,x) for s,g,k,x in rows}
    for p in ['strict','file','subtest','privacy','majority']:
        db=list(x for _,x in sorted(tables['file' if p=='strict' else p].items()))
        for scope in ('all','pair'):
            for i,j in combinations(range(len(db)),2):
                ix=range(len(db)) if scope=='all' else [i,j]
                cases=[]
                for g,k in sorted(db[i]):
                    try: cells={u:db[u][g,k] for u in ix}
                    except KeyError:continue
                    spec=cells[i][0]
                    if p=='strict':
                        if any(not x[1][2] or x[1][1]!=cells[i][1][1] for x in cells.values()):continue
                    vals={u:(x[1][0] if isinstance(x[1],list) else x[1]) for u,x in cells.items()}
                    if None not in vals.values():cases.append((g,k,vals[i]-vals[j],spec))
                label=(str(i+1),str(j+1))
                yield (p,scope,'original',*label),[(g,k,d) for g,k,d,s in cases]
                if p in ['strict','file']:yield (p,scope,'scoped',*label),[(g,(s,k),d) for g,k,d,s in cases]
def independent(rows):
    G=nx.DiGraph()
    groups=defaultdict(list)
    for g,t,x in rows:
        G.add_edge((0,g),(1,t),weight=x);groups[g].append(x)
    n=len(rows)
    assert n==G.number_of_edges()
    rank=n-len(G)+nx.number_weakly_connected_components(G)
    z=sum(x for _,_,x in rows)
    width=sum(sum(sorted(v,reverse=True)[:len(v)//2])-sum(sorted(v)[:len(v)//2]) for v in groups.values())
    keep=z
    queue=deque(u for u in G if G.degree(u)<2)
    # Leaves have exactly their recorded weight under both designs.
    while queue:
        u=queue.popleft()
        if u not in G:continue
        for a,b in list(G.in_edges(u))+list(G.out_edges(u)):
            keep-=G[a][b]['weight']
            w=a if a!=u else b
            if G.degree(w)==2:queue.append(w)
        G.remove_node(u)
    base=z-keep
    for u in G:G.nodes[u]['demand']=G.in_degree(u)-G.out_degree(u)
    def solve(c):
        if not G:return base
        nx.set_edge_attributes(G,c,'capacity')
        return base+nx.network_simplex(G)[0]
    lo=solve(2);lower=solve(n)
    for u,v in G.edges():G[u][v]['weight']*=-1
    base=-base
    upper=-solve(n)
    assert -solve(2)-z==z-lo
    return [n,len(groups),len(set(t for g,t,x in rows)),rank,z,width,z-lo,lower,upper]
if __name__=='__main__':
    results={tuple(a[:5]):list(map(int,a[5:-1])) for a in list(csv.reader(open('joint/results.csv')))[1:]}
    assert len(results)==384
    memo={}
    for key,rows in datasets():
        k=(key[:2],tuple(x[-1] for x in rows)) if key[0]=='linux' else key
        if k not in memo:memo[k]=independent(rows)
        assert memo[k]==results.pop(key),(key,memo[k])
    assert not results
    print('384 comparisons. Margins, both capped bounds, context bounds, unrestricted bounds, ranks verified.')
