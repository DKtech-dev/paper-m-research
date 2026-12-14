"""Run from root via python -B review/checks.py."""
from recount import *
import io
def reject(fn):
    try: fn()
    except (AssertionError,KeyError,ValueError): return
    raise AssertionError("corrupt record accepted")
g=grid(P('linux/grid_run1.tsv'))
old=P('exp/fcx2/runs')
def read(file):
    a=c.defaultdict(list)
    for line in gzip.open(old/('falco_'+file+'.out.gz'),'rt'):
        if not line.startswith('{'): continue
        j=json.loads(line)
        if j['rule']!='fcx2 marker': continue
        r=j['output_fields']
        a[r['fd.name'].split('/tmp/fcx/m_')[1]].append((r['user.uid'],r['group.gid'],mask(r['thread.cap_permitted'].split()),mask(r['thread.cap_effective'].split())))
    return a
a=read('smoke')
for k in g:
    assert len(a[k])==3 and len(set(a[k]))==1
    assert a[k][0][int(k.startswith('gid'))]==pred['E0|'+k]
for i in range(1,4):
    assert truth(old/f'grid_r{i}_truth.tsv',g)==g
print('legacy grid triplicates identical')
def compare(file,tables):
    data=read(file); z=c.Counter()
    for path in tables:
        for tag,v,*r in rows(path):
            got,=data[tag+'_'+v]
            if not tag.startswith('n1'): assert got[0]==int(r[1])
            for n,i in [('P',2),('E',3)]:
                if got[i]!=int(r[i+1],16): z[tag[:2],v,n]+=1
    print(file,sorted(z.items()))
compare('kcls',sorted(old.glob('kcls_r*_truth.tsv')))
for file,name in [('smoke','base'),('unsharecfg','ucfg')]:
    compare(file,[old/f'n1x_{name}_truth.tsv'])
with tempfile.TemporaryDirectory() as td:
    d=P(td)/'E0'; d.mkdir()
    src=base/'runs/r1/E0'
    for f in src.glob('*.tsv'): (d/f.name).symlink_to(f.resolve())
    (d/'falco.err').write_text((src/'falco.err').read_text())
    stream=gzip.open(src/'falco.out.gz','rt').readlines()
    i=next(i for i,x in enumerate(stream) if '/tmp/fcx/m_uid_' in x)
    out=d/'falco.out'
    def attempt(lines):
        out.write_text(''.join(lines))
        score(d,g)
    attempt(stream)
    changed=json.loads(stream[i]); changed['output_fields']['user.uid']=123456
    for replace in [[],[stream[i]]*2,[json.dumps(changed)+'\n']]:
        reject(lambda:attempt(stream[:i]+replace+stream[i+1:]))
    (d/'falco.err').write_text('event drop detected: 1')
    reject(lambda:attempt(stream))
print('clean pass, missing, duplicate, altered ID and drop rejected')
