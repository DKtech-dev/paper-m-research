"""Independently check primal cycle and additive certificates on re-parsed data.
No deployment data or row-level findings are written. All checks use integers.
"""
import runpy,itertools,math,csv
from collections import defaultdict,Counter
from fractions import Fraction
from functools import lru_cache
if not __debug__:raise SystemExit('assertions required')
def check(rows,residual,cycles):
    n=len(rows)
    assert len(residual)==n and len(set((g,t) for g,t,z in rows))==n
    support={i for i,x in enumerate(residual) if x}
    assert all(type(x)==int and abs(x)<=1 for x in residual)
    # Solve potential differences without relying on supplier's solver.
    graph=defaultdict(list)
    for i,(g,t,val) in enumerate(rows):
        u,v=(0,g),(1,t)
        a=val-residual[i]
        graph[u].append((v,-a));graph[v].append((u,a))
    p={}
    for root in graph:
        if root in p:continue
        p[root]=0;stack=[root]
        while stack:
            u=stack.pop()
            for v,a in graph[u]:
                if v in p:assert p[v]==p[u]+a
                else:p[v]=p[u]+a;stack.append(v)
    used=set()
    for c in cycles:
        assert len(c)%2==0 and len(c)>=4 and len(set(c)&support)==1
        s=0;delta=Counter()
        for turn,i in enumerate(c):
            assert 0<=i<n and i not in used
            used.add(i)
            u,v,d=rows[i];sgn=1-2*(turn%2)
            delta[0,u]+=sgn;delta[1,v]+=sgn
            s+=sgn*d
        assert not any(delta.values()) and abs(s)==1
    assert len(support)==len(cycles)
    return True

def widths(rows):
    # All hidden integral count vectors satisfying the benchmark marginals.
    def feasible(x):
        c=Counter()
        for (u,v,d),a in zip(rows,x):
            c[0,u]+=a;c[1,v]+=a
        return not any(c.values())
    n=len(rows)
    states=[x for x in itertools.product((-1,0,1),repeat=n) if feasible(x)]
    score=[sum(z*w[2] for z,w in zip(x,rows)) for x in states]
    @lru_cache(None)
    def game(idx,k):
        choices=[score[i] for i in idx]
        w=max(choices)-min(choices)
        if k==0 or w==0:return w
        rates=[]
        for j in range(n):
            parts=defaultdict(list)
            for i in idx:parts[states[i][j]].append(i)
            if len(parts)>1:rates.append(max(game(tuple(z),k-1) for z in parts.values()))
        return min(rates)
    # Compare best adaptive worst-case diameter to best centered radius.
    for k in range(n+1):
        r=min(max(s for x,s in zip(states,score) if all(x[i]==0 for i in q))
              for q in itertools.combinations(range(n),k))
        assert 2*r==game(tuple(range(len(states))),k)
        yield r
def controls():
    for d in itertools.product((-1,0,1),repeat=6):
        rows=[(i//3,i%3,z) for i,z in enumerate(d)]
        w=list(widths(rows))
        assert w[0]==max(d[i]-d[3+i] for i in range(3))-min(d[i]-d[3+i] for i in range(3))
        assert w[2]==0
    # A 2x2 checkerboard has radius four but one query determines the whole table.
    assert list(widths([(0,0,1),(0,1,-1),(1,0,-1),(1,1,1)]))==[4,0,0,0,0]
    print('729 complete 2 by 3 score tables, all budgets. Checkerboard control passed.')
def main():
    controls()
    p=runpy.run_path('joint/pack.py')
    m=p['m']
    b=runpy.run_path('joint/recount.py')
    rebuilt={k:v for k,v in b['datasets']() if p['selected'](k)}
    print('case margin radius exact reference_sign mean_untouched_at_exact mean_untouched_at_sign')
    seeds={tuple(line.split()[:5]):int(line.split()[-1]) for line in open('joint/pack.txt')}
    for key,rows in m['cases']():
        if not p['selected'](key):continue
        label=tuple(map(str,key))
        v=rebuilt.pop(label);n=len(v)
        e,d,A,g=m['graph'](rows)
        R,r,x=m['flow'](A,d,True)
        c=p['pack'](e,r,seeds.pop(label))
        assert check(v,r.tolist(),c)
        for fake,cycles in [(r.tolist(),c[:-1]),([0]*n,c),(r.tolist(),c+[c[0]])]:
            try:check(v,fake,cycles)
            except AssertionError:continue
            raise ValueError('invalid witness accepted')
        z=sum(x[2] for x in v)
        def untouched(k):
            return float(sum(Fraction(math.comb(n-l,k)*s,math.comb(n,k)) for l,s in Counter(map(len,c)).items()))
        sign=max(0,R-abs(z)+1)
        print('/'.join(label),z,R,len(c),sign,round(untouched(R),3),round(untouched(sign),3))
    assert not seeds and not rebuilt
if __name__=='__main__':main()
