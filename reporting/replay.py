"""Replay common inputs once per parser, checking byte equality with committed outputs."""
from contextlib import redirect_stdout
from pathlib import Path
from io import StringIO
import sys,csv,runpy
if not __debug__:raise SystemExit('assertions required')
def api(name):return runpy.run_path('reporting/'+name+'.py')
def compare(stream,name):
    assert stream.getvalue().encode()==Path('reporting/'+name+'.csv').read_bytes(),name
def writer(stream,name):
    w=csv.writer(stream,lineterminator='\n')
    w.writerow(Path('reporting/'+name+'.csv').read_text().splitlines()[0].split(','))
    return w
def primary(root):
    data=[]
    test=api('test');p=test['p']
    for label in ('early','latest'):
        old=label=='early'
        s,r=p['read'](root,old)
        buf=StringIO()
        with redirect_stdout(buf):test['check'](s,r,old)
        compare(buf,label)
        for key,ex,rows in p['tables'](s,r,old):
            if key[1]=='common':
                v=[(min(a,b,n-a,n-b),int(min(a,b)>c)) for _,n,a,b,c in rows if min(a,b,n-a,n-b)>0]
                data.append(((label,key[0],key[2],key[3]),v))
        del s,r
    evaluate_panels(data)
def evaluate_panels(data):
    curves,frontier,ties=StringIO(),StringIO(),StringIO()
    c=writer(curves,'curves');f=writer(frontier,'frontier');t=writer(ties,'ties')
    assess=api('ties')['assess'];evaluate=api('run')['evaluate']
    for key,v in data:
        f.writerow(evaluate(key,v,c))
        t.writerow([*key,*assess(v)])
    for buf,name in [(curves,'curves'),(frontier,'frontier'),(ties,'ties')]:compare(buf,name)
    api('witness')['audit'](data)
def second(root):
    independent=api('independent')
    s,r=independent['read'](root)
    for year,label in [(24,'early'),(26,'latest')]:
        rows=list(csv.DictReader(open('reporting/'+label+'.csv')))
        assert len(rows)==12
        independent['audit'](s,r,year,rows)
        print(year,'all paired totals, budgets, first hits and exclusion counts matched')
    buf=StringIO()
    with redirect_stdout(buf):api('baselines')['assess'](s,r)
    compare(buf,'baselines')
if __name__=='__main__':
    root=Path(sys.argv[1])
    primary(root)
    second(root)
