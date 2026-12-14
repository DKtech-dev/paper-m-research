"""Second implementation. Rendered text, joint sums and bounded-knapsack DP."""
import csv,gzip,itertools,json,re,sys
from pathlib import Path
from collections import Counter,defaultdict
from fractions import Fraction
if not __debug__:raise SystemExit("Assertions required")
def read(root):
    result={}
    for c in range(6):
        folder=root/f'E{c}'
        truth={}
        with (folder/'grid_truth.tsv').open() as f:
            for k,h,r,e,s,_,_,rc,err in csv.reader(f,delimiter='\t'):
                assert (k,h) not in truth
                truth[k,h]=(r,e,s,rc)
        if c:assert truth==base
        else:base=truth
        seen={}
        path=folder/'falco.out'
        with (path.open() if path.exists() else gzip.open(str(path)+'.gz','rt')) as f:
            for line in f:
                if not line.startswith('{'):continue
                out=json.loads(line).get('output','')
                m=re.search(r'FCX2 \S*/m_((?:uid|gid)_\S+)_(mid|post) uid=(\d+) gid=(\d+)',out)
                if m:
                    k,h,u,g=m.groups()
                    assert (k,h) not in seen
                    seen[k,h]=u if k[:3]=='uid' else g
        assert base.keys()==seen.keys() and len(seen)==8964
        result[c]=seen
    return base,result

def dp(rows):
    low=sum(min(r) for r in rows)
    high=sum(max(r) for r in rows)
    ref=sum(r[1] for r in rows)
    if ref==0:return [low,high,'tie','tie','tie']
    loss=Counter((r[1]-min(r) if ref>0 else max(r)-r[1]) for r in rows)
    # Best attainable adverse change for each exact count of selected nonzero items.
    best=[0]
    for val,count in loss.items():
        if not val:continue
        size=1
        while count:
            n=min(size,count);count-=n;size*=2
            left=best+[-10**6]*n
            right=[-10**6]*n+[x+val*n for x in best]
            best=list(map(max,left,right))
    def first(pred):return next((i for i,v in enumerate(best) if pred(v)), 'NA')
    return [low,high,first(lambda v:v>=abs(ref)),first(lambda v:v>abs(ref)),
            first(lambda v:abs(ref)-best[-1]+v>0)]

def verify(d):
    truth,res=d
    with open('assurance/pairs.csv') as f:table=list(csv.reader(f))[1:]
    assert len(table)==15
    for (i,j),line in zip(itertools.combinations(range(6),2),table):
        obs={k:[(res[j][k]!=t)-(res[i][k]!=t) for t in ts[:3]] for k,ts in truth.items()}
        seq={k:[x+y for x,y in zip(obs[k,'mid'],obs[k,'post'])] for k,h in truth if h=='post'}
        assert len(seq)==4482
        family=[sum(row[u if k.startswith('uid') else g] for k,row in seq.items())
                for u,g in itertools.product(range(3),repeat=2)]
        values=[f'E{i}',f'E{j}',*family[::4],min(family),max(family),
                *[sum(set(row)=={s} for row in obs.values()) for s in (1,-1)],
                *dp(seq.values()),*dp(obs.values())]
        assert list(map(str,values))==line,(line,values)
        if (i,j)!=(1,4):continue
        grouped=defaultdict(list)
        for k,v in seq.items():
            assert obs[k,'mid']==[0,0,0]
            grouped['failed' if truth[k,'post'][3]!='0' else
                    'changed' if truth[k,'mid'][1]!=truth[k,'post'][1] else 'unchanged'].append(v)
        lines=Path('assurance/strata.txt').read_text().splitlines()
        for g,rows in grouped.items():
            assert ' '.join(map(str,[g,len(rows),*map(sum,zip(*rows)),*dp(rows)])) in lines
        p=Fraction(lines[-1].split()[-1])
        def rate(g):return Fraction(sum(x[1] for x in grouped[g]),len(grouped[g]))
        assert p*rate('changed')+(1-p)*rate('unchanged')==0
        assert Counter(x[1] for x in seq.values())=={1:344,-1:192,0:3946}
        assert sum(x[1]==1 and min(x)==-1 for x in seq.values())>=76
    print("All pairs, strata, budgets and crossover verified using rendered records")
if __name__=='__main__':
    d=read(Path('exp/config/runs/r1'))
    for name in ['vm-a','vm-b']:
        root,=(Path(sys.argv[1])/name).iterdir()
        assert d==read(root/'cfg_runs')
    verify(d)
