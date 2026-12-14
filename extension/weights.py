"""Independent, read-only recount. Inputs are only measured identity records and kernel references."""
import gzip, json, sqlite3, sys, tarfile
from pathlib import Path
from itertools import combinations
from collections import Counter
from fractions import Fraction as Q
from tempfile import TemporaryDirectory
if not __debug__: raise SystemExit("run without -O")
def records(root):
    cols=[]
    for c in range(6):
        d=root/f'E{c}'
        with (gzip.open(d/'falco.out.gz','rt') if (d/'falco.out.gz').exists() else open(d/'falco.out')) as stream:
            v={}
            for line in stream:
                if not line.startswith('{'): continue
                o=json.loads(line)
                if o['rule']!='fcx2 marker': continue
                f=o['output_fields']; tag=Path(f['fd.name']).name
                if not tag.startswith(('m_uid_','m_gid_')): continue
                key=tag[2:]
                assert key not in v
                v[key]=int(f['user.uid' if key.startswith('uid_') else 'group.gid'])
        x={}
        for line in (d/'grid_truth.tsv').read_text().splitlines():
            a,b,_,e,*_=line.split()
            k=a+'_'+b
            assert k not in x
            x[k]=int(e)
        if not c: truth=x
        assert x==truth and v.keys()==x.keys() and len(v)==8964
        cols.append(v)
    return {k:(x[k],tuple(v[k] for v in cols)) for k in x}
def calc(z,weights,idx):
    # Minimum over candidate answers by explicit evaluation of disagreement loss.
    return sum(min(sum(w for w,v in zip(weights,row[idx]) if v!=a)
                   for a in set(row[idx])) for row in z)
def main():
    raw=records(Path('exp/config/runs/r1'))
    with TemporaryDirectory() as td:
        with tarfile.open(sys.argv[1]) as t: t.extractall(td,filter='data')
        for n in 'ab':
            with tarfile.open(Path(td)/'results'/f'vm-{n}.tar.gz') as t:
                t.extractall(Path(td)/n,filter='data')
            root,=(Path(td)/n).iterdir()
            assert raw==records(root/'cfg_runs')
    print('raw outputs and reference IDs agree on three builds')
    db=sqlite3.connect(':memory:')
    db.execute('create table a(k text,c int,y int,x int,primary key(k,c))')
    db.executemany('insert into a values(?,?,?,?)',((k,c,y,x) for k,(x,ys) in raw.items() for c,y in enumerate(ys)))
    assert db.execute('select count(*) from a').fetchone()==(53784,)
    for field in ['y','(x=y)','x']:
        print('SQL modal loss',field, db.execute(f'select sum(n-best) from (select k,sum(freq) n,max(freq) best from (select k,{field},count(*) freq from a group by k,{field}) group by k)').fetchone()[0])
    data=[(k,ys,tuple(y!=x for y in ys)) for k,(x,ys) in raw.items()]
    print('design mass report_loss correctness_label_loss report_percent')
    for label,w in [('uniform',[1]*6),('without_minimal',[1]*5+[0]),('shipped_pair',[0,1,0,0,1,0]),
                    ('standard_family',[1,1,1,0,0,0]),('equal_profiles',[2,2,2,3,3,6]),
                    ('minimal_1pct',[99]*5+[5]),('minimal_5pct',[19]*5+[5])]:
        loss=calc(data,w,1); den=sum(w)*len(data)
        print(label,den,loss,calc(data,w,2),round(100*loss/den,4))
    print('all 15 two-setting comparisons, output differences, correctness changes, gains, losses')
    for i,j in combinations(range(6),2):
        print(i,j,sum(y[i]!=y[j] for k,y,b in data),sum(b[i]!=b[j] for k,y,b in data),
              sum(b[i] and not b[j] for k,y,b in data),sum(b[j] and not b[i] for k,y,b in data))
    print('uniform by phase and identity family')
    for group in ['mid','post','uid','gid']:
        rows=[r for r in data if group==r[0].split('_')[0] or group==r[0].split('_')[-1]]
        print(group,len(rows)*6,calc(rows,[1]*6,1))
    groups={k.split('_')[1] for k in raw}
    losses=[]
    for name in sorted(groups):
        rows=[r for r in data if r[0].split('_')[1]==name]
        losses.append(Q(calc(rows,[1]*6,1),6*len(rows)))
    print('equal six operation types percent',float(100*sum(losses)/6))
    print('E0 comparator errors by setting', [sum(y[0]!=y[j] for k,y,b in data) for j in range(6)])
    print('per key best attainable matches',sorted(Counter(max(Counter(y).values()) for k,y,b in data).items()))
    print('config-blind target kernel loss',calc([(k,(x,)*6) for k,(x,y) in raw.items()],[1]*6,1))
if __name__=='__main__': main()
