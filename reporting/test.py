"""Run the locked period design. No case identifiers emitted."""
import sys,runpy,csv
from pathlib import Path
from fractions import Fraction
p=runpy.run_path('reporting/paired.py')
if not __debug__:raise SystemExit('assertions required')
def check(s,raw,earlier):
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow(['panel','scope','a','b','eligible',*p['reasons'],'files',*p['columns'],*[k+str(percent) for percent in (50,90,99,100) for k in ['opt','large','net']],
        'first_width','first_size','first_net','random_first','random90'])
    for key,ex,rows in p['tables'](s,raw,earlier):
        info=p['result'](rows)
        # First positive hidden excess. On a null instance all ambiguous files
        # must be resolved, skipping provably singleton files in all three plans.
        tests=[(min(a,b,n-a,n-b),n,abs(a-b),int(min(a,b)>c)) for k,n,a,b,c in rows if min(a,b,n-a,n-b)>0]
        def first(order):
            return next((i for i,z in enumerate(sorted(tests,key=lambda z:-z[order]),1) if z[3]),len(tests))
        h=sum(z[-1] for z in tests)
        rand=Fraction(len(tests)+1,h+1) if h else len(tests)
        # random baseline on the full panel as with large/net width reduction
        out.writerow([*key,*ex,*info,first(0),first(1),first(2),rand,(len(rows)*9+9)//10 if tests else 0])
if __name__=='__main__':
    earlier=sys.argv[2]=='early'
    check(*p['read'](Path(sys.argv[1]),earlier),earlier)
