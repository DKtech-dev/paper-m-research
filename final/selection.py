"""Standalone finite-distribution calculation. Needs only the counts CSV."""
import csv, sys
from collections import defaultdict, Counter
from pathlib import Path
from fractions import Fraction
from itertools import product
from math import prod

def distribution(groups, size):
    counts={0:1}
    for g in groups:
        w=sum(g) if size else 1
        after=defaultdict(int)
        for i,n in enumerate(g):
            if n:
                for x,v in counts.items():
                    after[x+(i-1)*w]+=n*v
        counts=after
    if sum(counts.values())!=prod(map(sum,groups)):
        raise ValueError('selection count mismatch')
    return counts

toy=[(1,0,2),(0,2,1),(1,1,0)]
for size in (True,False):
    lists=[[v*(sum(g) if size else 1) for v,n in zip((-1,0,1),g) for _ in range(n)] for g in toy]
    if distribution(toy,size)!=Counter(map(sum,product(*lists))):
        raise ValueError('toy check failed')

src=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).with_name('counts.csv')
bins=defaultdict(list)
with src.open() as f:
    for scheme,*row in list(csv.reader(f))[1:]:
        a,b,c,n=map(int,row)
        if min(a,b,c)<0 or min(n,a+b+c)<1: raise ValueError(row)
        bins[scheme].extend([(a,b,c)]*n)
for scheme,groups in bins.items():
    print(scheme,len(groups),'cases',sum(map(sum,groups)),'net',sum(c-a for a,b,c in groups))
    for size in (False,True):
        counts=distribution(groups,size)
        n=sum(counts.values())
        den=sum(map(sum,groups)) if size else len(groups)
        print('group size' if size else 'equal',min(counts),max(counts),'den',den,
              'expected pp %.5f'%float(Fraction(100*sum(x*v for x,v in counts.items()),den*n)),
              'reversal %.8g'%float(Fraction(sum(v for x,v in counts.items() if x<0),n)),
              'tie %.8g'%float(Fraction(counts.get(0,0),n)))
