"""Decomposition-independent lower bounds from the position of the first possible hit."""
import csv
from fractions import Fraction as F
import sys
if not __debug__:raise SystemExit('assertions required')
def limit(n,p,r,rho):
    result=0
    for k in range(n):
        f=rho*k/n
        result+=max(0,1-r*f-max(0,k-(p-1)-(n-p+1)*f))
    return result
def interval(n,p,r):
    return sum(max(0,1-F(k*r,2*n)) for k in range(p))
if __name__=='__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('period panel a b m r p uniform half_bound interval_bound'.split())
    for row,prior,control in zip(csv.DictReader(open('reporting/ties.csv')),csv.DictReader(open('reporting/frontier.csv')),csv.DictReader(open('reporting/baselines.csv')),strict=True):
        keys=['period','panel','a','b']
        assert all(row[k]==prior[k]==control[k] for k in keys)
        if row['uniform']=='NA':continue
        n=int(prior['m']);p=int(row['best_width'])
        r=F(n+1)/F(row['uniform'])-1
        assert r.denominator==1
        r=int(r)
        half=limit(n,p,r,F(1,2))
        assert half==F(row['LB_all'])<=F(row['LB_fixed'])<=F(prior['mean_first'])
        assert interval(n,p,r)<=half
        assert limit(n,p,r,F(0))==p
        out.writerow([row[k] for k in keys]+[n,r,p,row['uniform'],half,interval(n,p,r)])
