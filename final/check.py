"""Independent SQL grouping from structured event fields in the original build."""
import csv, gzip, json, sqlite3
from pathlib import Path
if not __debug__: raise SystemExit('assertions required')
db=sqlite3.connect(':memory:')
db.executescript("""
create table refs(key text, phase text,r int,e int,s int,rc int, primary key(key,phase));
create table vals(tag text,env int,y int,primary key(tag,env));
""")
base=Path('exp/config/runs/r1')
with (base/'E4/grid_truth.tsv').open() as f:
    for row in csv.reader(f,delimiter='\t'):
        db.execute('insert into refs values(?,?,?,?,?,?)',(*row[:5],row[7]))
for c in (1,4):
    with gzip.open(base/f'E{c}/falco.out.gz','rt') as f:
        for line in f:
            if not line.startswith('{'): continue
            event=json.loads(line)
            if event['rule']!='fcx2 marker': continue
            fields=event['output_fields']
            tag=Path(fields['fd.name']).name
            if tag.startswith(('m_uid_','m_gid_')):
                db.execute('insert into vals values(?,?,?)',(tag,c,fields['user.uid' if tag.startswith('m_uid_') else 'group.gid']))
db.executescript("""
create view pairs as
 select p.rowid idx,substr(p.key,1,3) family, substr(p.key,5,instr(substr(p.key,5),'_')-1) op,
 m.r r0,m.e e0,m.s s0,p.r r1,p.e e1,p.s s1,p.rc rc,
 (a.y=p.e) x,(b.y=p.e) y
 from refs p join refs m using(key)
 join vals a on a.tag='m_'||p.key||'_post' and a.env=1
 join vals b on b.tag=a.tag and b.env=4
 where m.phase='mid' and p.phase='post';
""")
rows=db.execute('select rc=0,e0<>e1,count(*),sum(x*(1-y)),sum(y*(1-x)) from pairs group by 1,2 order by 1,2').fetchall()
print(rows)
assert rows==[(0,0,716,0,0),(1,0,1942,0,192),(1,1,1824,344,0)]
for key,expected in [('family',(1178,950,686,450,-174,276)),('family,op',(1766,None,None,150,102,252))]:
    result=db.execute(f"""
    select count(*),sum(n>1),sum(k>1),sum(l<h),sum(l),sum(h)
    from (select count(*) n,count(distinct 2*x+y) k,min(x-y) l,max(x-y) h
    from pairs where rc=0 group by {key},r0,e0,s0,r1,e1,s1)
    """).fetchone()
    print(key,result)
    assert all(t is None or r==t for r,t in zip(result,expected))
for key in ('family','family,op'):
    result=db.execute(f"""
    with g as (
    select family,r0,e0,s0,r1,e1,s1,count(*) n,min(x-y) l,max(x-y) h
    from pairs where rc=0 group by {key},r0,e0,s0,r1,e1,s1),
    parent as (
    select sum(n*l) a,sum(n*h) b,sum(n) t from g group by family,r0,e0,s0,r1,e1,s1)
    select sum(a),sum(b),sum(t),round(avg(100.0*a/t),5),round(avg(100.0*b/t),5) from parent
    """).fetchone()
    print('weighted',key,result)
# SQLite uses insertion rowid of the E4 reference. Rank without any score column.
for key in ('family','family,op'):
    result=db.execute(f"""
    with w as (
    select x-y d, row_number() over win i,count(*) over win n
    from pairs where rc=0 window win as
    (partition by {key},r0,e0,s0,r1,e1,s1 order by idx rows between unbounded preceding and unbounded following))
    select sum(d) filter(where i=1),sum(n*d) filter(where i=1),sum(d) filter(where i=n),sum(n*d) filter(where i=n) from w
    """).fetchone()
    print('first, last',key,result)
