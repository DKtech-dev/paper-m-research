"""Finite-population comparator at the same number of retained records."""
from check import *
F=Fraction
def variance(x,k):
    n=len(x)
    return F((n-k)*(n*sum(i*i for i in x)-sum(x)**2),k*(n-1))
for n in range(2,7):
    for x in itertools.combinations_with_replacement((-1,0,1),n):
        for k in range(1,n+1):
            errors=[(F(n*sum(y),k)-sum(x))**2 for y in itertools.combinations(x,k)]
            assert sum(errors)/len(errors)==variance(x,k)
w=csv.writer(sys.stdout,lineterminator='\n')
w.writerow(['panel','support','pair','N','K','SD_simple','SD_independent','SD_shared'])
for r in csv.DictReader(open(here/'results.csv')):
    p,s,ij=[r[k] for k in ('panel','support','pair')]
    x=[t[-1] for t in paired(p,list(map(int,ij.split('-'))),s=='all')]
    k=int(r['groups'])
    w.writerow([p,s,ij,len(x),k,round(math.sqrt(variance(x,k)),6),r['sdI'],r['sdS']])
# Earlier suite. Reconstruct full signed population from the stored histogram.
for panel in ('pairs','operation'):
    x=[];k=0
    for row in csv.DictReader(open(here.parent/'final/counts.csv')):
        if row['scheme']!=panel:continue
        n=int(row['groups']);k+=n
        x+=n*([-1]*int(row['gains'])+[0]*int(row['neutral'])+[1]*int(row['losses']))
    assert len(x)==3766 and sum(x)==152
    w.writerow(['linux',panel,'E1-E4',len(x),k,round(math.sqrt(variance(x,k)),6),*[round(float(v),4) for v in (here.parent/'final/overlap.txt').read_text().splitlines()[1 if panel=='pairs' else 3].split('shared ')[1].split()[:2]]])
