"""Read only archived observations. Run from repository root with python3 -IB."""
import csv, sys, tarfile, tempfile, runpy
from pathlib import Path
from itertools import combinations, product
from collections import defaultdict
from fractions import Fraction
if not __debug__: raise SystemExit("Checks require assertions")
records=runpy.run_path('extension/weights.py')['records']
def load(root):
    grid=records(root)
    for i in range(6):
        v={}
        for row in (root/f'E{i}/grid_truth.tsv').read_text().splitlines():
            k,p,r,e,s,_,_,rc,_=row.split()
            assert (k,p) not in v and p in ('mid','post')
            x,ys=grid[k+'_'+p]
            assert x==int(e)
            v[k,p]=((int(r),x,int(s)),ys,int(rc))
        if i: assert v==first
        else: first=v
    return first

def cost(values,threshold):
    if threshold<=0:return 0
    for n,v in enumerate(sorted(values,reverse=True),1):
        threshold-=v
        if threshold<=0:return n
    return 'NA'

def summary(rows):
    nominal=sum(x[1] for x in rows)
    lo=sum(map(min,rows)); hi=sum(map(max,rows))
    if nominal==0:return (lo,hi,'tie','tie','tie')
    direction=1 if nominal>0 else -1
    concessions=[direction*x[1]-min(direction*y for y in x) for x in rows]
    return (lo,hi,cost(concessions,abs(nominal)),cost(concessions,abs(nominal)+1),
            cost(concessions,1+sum(concessions)-abs(nominal)))

def compare(data,a,b):
    grouped=defaultdict(list)
    for (k,p),(t,ys,rc) in data.items():
        grouped[k].append(tuple(int(ys[a]==v)-int(ys[b]==v) for v in t))
    assert len(grouped)==4482 and all(len(v)==2 for v in grouped.values())
    seq={k:tuple(map(sum,zip(*v))) for k,v in grouped.items()}
    views=[x for v in grouped.values() for x in v]
    family=[tuple(map(sum,zip(*(v for k,v in seq.items() if k.startswith(f+'_'))))) for f in ('uid','gid')]
    fixed=tuple(map(sum,zip(*family)))
    byfam=[x+y for x,y in product(*family)]
    wins=[sum(all(y==d for y in x) for x in views) for d in (1,-1)]
    return [f'E{a}',f'E{b}',*fixed,min(byfam),max(byfam),*wins,*summary(list(seq.values())),*summary(views)],seq

def main():
    raw=load(Path('exp/config/runs/r1'))
    with tempfile.TemporaryDirectory() as temp:
        with tarfile.open(sys.argv[1]) as t:t.extractall(temp,filter='data')
        for n in 'ab':
            with tarfile.open(Path(temp)/'results'/f'vm-{n}.tar.gz') as t:t.extractall(Path(temp)/n,filter='data')
            root,=(Path(temp)/n).iterdir()
            assert raw==load(root/'cfg_runs')
    w=csv.writer(sys.stdout,lineterminator='\n')
    w.writerow('A B real effective saved family_min family_max forced_A forced_B'.split()+
               [g+'_'+v for g in ('seq','view') for v in ('min','max','erase','reverse','fix')])
    for a,b in combinations(range(6),2):
        row,seq=compare(raw,a,b);w.writerow(row)
        if (a,b)==(1,4):
            strata=defaultdict(list)
            for k,v in seq.items():
                x,_,rc=raw[k,'post']
                strata['failed' if rc else 'changed' if x[1]!=raw[k,'mid'][0][1] else 'unchanged'].append(v)
            rates=[]
            for g in ['changed','unchanged','failed']:
                v=strata[g]
                print(g,len(v),*map(sum,zip(*v)),*summary(v),file=sys.stderr)
                rates.append(Fraction(sum(x[1] for x in v),len(v)))
            print('effective crossover',-rates[1]/(rates[0]-rates[1]),file=sys.stderr)
if __name__=='__main__':main()
