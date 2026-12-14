"""Exact policy curves from aggregate reporting comparisons."""
from pathlib import Path
from fractions import Fraction as F
import csv,sys,runpy
m=runpy.run_path('reporting/schedule.py')
p=runpy.run_path('reporting/paired.py')
if not __debug__:raise SystemExit('assertions required')
def histograms(root):
    for label in ['early','latest']:
        old=label=='early'
        for key,ex,rows in p['tables'](*p['read'](root,old),old):
            if key[1]!='common':continue
            wh=[(min(a,b,n-a,n-b),int(min(a,b)>c)) for _,n,a,b,c in rows if min(a,b,n-a,n-b)>0]
            # Solver sees only the widths. Outcome flags are used after ordering.
            yield (label,key[0],key[2],key[3]),wh

def evaluate(key,wh,curve):
    widths,hits=map(list,zip(*wh))
    n=len(wh);W=sum(widths)
    opt=[0]
    for x in sorted(widths,reverse=True):opt.append(opt[-1]+x)
    gains,D,hit,elapsed,size=m['evaluate'](widths,hits)
    def pct(q):return round(100*float(q/W),3)
    for k in range(n+1):
        a=F(int(gains[k]),D);u=F(k*W,n);mix=(opt[k]+u)/2
        assert mix<=a<=opt[k] and (not sum(hits) or hit[k]>=k)
        curve.writerow([*key,n,k,W,opt[k],u,mix,a,F(k,2*n),F(int(hit[k]),D) if sum(hits) else 'NA'])
    k=n//2
    gain=F(int(gains[k]),D)
    return [*key,n,W,k,pct(opt[k]),pct(F(k*W,n)),pct((opt[k]+F(k*W,n))/2),pct(gain),
            F(k,2*n),F(int(hit[k]),D) if sum(hits) else 'NA',F(elapsed,D) if sum(hits) else 'NA',size]
if __name__=='__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('period panel a b m width k greedy_pct uniform_pct mixture_pct frontier_pct floor hit_at_k mean_first support'.split())
    with open(sys.argv[2],'w') as f:
        curve=csv.writer(f,lineterminator='\n')
        curve.writerow('period panel a b m k width greedy uniform mixture frontier floor hit'.split())
        for key,wh in histograms(Path(sys.argv[1])):
            out.writerow(evaluate(key,wh,curve));sys.stdout.flush()
