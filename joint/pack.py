"""Search for packing certificates. Nothing about case identities is exported."""
import runpy,random,sys,csv
from collections import deque,Counter
m=runpy.run_path('joint/analyze.py')
if not __debug__:raise SystemExit('assertions required')
def pack(e,r,seed):
    rng=random.Random(seed)
    graph=[{} for _ in range(int(e.max()+1))]
    targets=[]
    for i,(u,v) in enumerate(e.tolist()):
        if r[i]:targets.append((u,v,i))
        else:graph[u][v]=graph[v][u]=i
    rng.shuffle(targets)
    if seed%3==0:targets.sort(key=lambda x:min(len(graph[x[0]]),len(graph[x[1]])))
    if seed%3==1:targets.sort(key=lambda x:len(graph[x[0]])*len(graph[x[1]]))
    def path(u,v):
        seen={u:None}; todo=deque([u])
        while todo:
            a=todo.popleft()
            if v in graph[a]:
                prev=v;ans=[]
                while a!=None:
                    ans.append(graph[a].pop(prev))
                    graph[prev].pop(a)
                    prev,a=a,seen[a]
                return ans
            ns=list(graph[a]);rng.shuffle(ns)
            for b in ns:
                if b not in seen:
                    seen[b]=a;todo.append(b)
    cycles=[]
    for u,v,i in targets:
        if rng.randrange(2):u,v=v,u
        p=path(u,v)
        if p:cycles.append([i]+p)
    return cycles
def verify(cycles,e,d):
    used=set()
    for c in cycles:
        assert len(c)%2==0 and len(c)==len(set(c)) and not used.intersection(c)
        used.update(c)
        assert abs(sum(int(d[k])*(-1)**j for j,k in enumerate(c)))==1
        for k in [0,1]:
            assert Counter(e[c[::2],k])==Counter(e[c[1::2],k])
def selected(key):
    return (key[:2]==('strict','all') or key[0]=='linux' and key[2:]==('effective','E1','E4'))
def main():
    for key,rows in m['cases']():
        if not selected(key):continue
        e,d,A,g=m['graph'](rows)
        R,r,x=m['flow'](A,d,True)
        assert max(abs(r))==1
        best=[];index=0
        for seed in range(60):
            c=pack(e,r,seed)
            if len(c)>len(best):best=c;index=seed
            if len(best)==R:break
        verify(best,e,d)
        print(*key,R,len(best),index,flush=True)
if __name__=='__main__':main()
