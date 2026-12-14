"""Offline only. Run from repo root with Python >=3.12, without -O."""
import collections as c, gzip, hashlib, json, re, subprocess, sys, tarfile, tempfile
from pathlib import Path as P
if not __debug__: raise SystemExit('assertions required')
base=P('exp/config')
pred=json.load(gzip.open(base/'PREDICTIONS_CONFIG_VIEWS.json.gz'))
counts=json.load(open(base/'PREDICTIONS_CONFIG.json'))
counts.update(json.load(open(base/'PREDICTIONS_E6.json'))['predictions'])
xp=json.load(open('laptop/PREDICTIONS_XMON.json'))
assert len(pred)==53784
bits={n:int(i) for n,i in re.findall(r'^#define CAP_([A-Z_]+)\s+(\d+)',P('/usr/include/linux/capability.h').read_text(),re.M)}
assert set(bits.values())==set(range(41))
def mask(names):
    a=[bits[n.removeprefix('CAP_')] for n in names]
    assert len(a)==len(set(a))
    return sum(1<<i for i in a)
def rows(path):
    for line in path.read_text().splitlines(): yield line.split('\t')
def grid(path):
    z=json.loads(subprocess.check_output([sys.executable,'-IB','linux/credspec.py',path]))
    assert z['validation']=={'n':4536}
    result={}
    for r in rows(path):
        if r[1] in ('setuid','setgid') and r[2]=='-1': continue
        name='_'.join(r[:5])+'__'+'_'.join(r[5:8])
        for phase,i,rc in [('mid',8,['0','0']),('post',16,r[14:16])]:
            assert r[i+1]==r[i+3]
            result[name+'_'+phase]=r[i:i+3]+r[i+4:i+6]+rc
    assert len(result)==8964
    return result
def truth(path,g):
    data={}
    for tag,phase,*r in rows(path):
        k=tag+'_'+phase
        assert k not in data and r==g[k], (path,k,r,g[k])
        data[k]=r
    assert data==g
    return data
def selected(path):
    s,=re.findall(r'\(final set\): (.*)',path.read_text())
    return set(s.split(', '))
def score(d,g,historical=False,extra=False):
    cfg=d.name
    assert re.findall(r'event drop detected: (\d+)',(d/'falco.err').read_text())==['0']
    marks={}; fd=c.defaultdict(list); stats=c.defaultdict(list); errors=set(); vals={}
    def add(group,v,f,bad): stats['|'.join([cfg,group,v,f])].append(int(bad))
    stream=gzip.open(d/'falco.out.gz','rt') if (d/'falco.out.gz').exists() else open(d/'falco.out')
    for line in stream:
        if not line.startswith('{'): continue
        j=json.loads(line); a=j['output_fields']
        if j['rule']=='fcx2 fd probe': fd[a['thread.tid']].append((a['fd.num'],a['fd.name']))
        if j['rule']!='fcx2 marker': continue
        key=a['fd.name'].removeprefix('/tmp/fcx/m_')
        if key.startswith('ready_'): continue
        assert key not in marks
        marks[key]=a
    if not extra:
        ts=truth(d/'grid_truth.tsv',g)
        if not historical:
            for t,n in [('kcls',140),('n1x',40)]:
                more={tag+'_'+v:r for tag,v,*r in rows(d/(t+'_truth.tsv'))}
                assert len(more)==n
                ts.update(more)
            assert marks.keys()==ts.keys()
        for k,r in ts.items():
            a=marks[k]; v=k.rsplit('_',1)[1]; fam=k[:3]
            if fam in ('uid','gid'):
                group=fam+'_grid'
                y=a['user.uid' if fam=='uid' else 'group.gid']
                vals[k]=y
                if y!=int(r[1]): errors.add(k)
                add(group,v,'id',y!=int(r[1]))
                if not historical: assert y==pred[('E0' if cfg=='E6' else cfg)+'|'+k]
                if fam=='gid': continue
            else:
                group='N1x' if k.startswith('n1x') else (k[:2] if v in ('mid','post') else v).upper()
                if group!='N1x': add(group,v,'uid',a['user.uid']!=int(r[1]))
            for f,name,i in [('capE','effective',4),('capP','permitted',3)]:
                if group=='N1x' and v=='mid' and i==3: continue
                add(group,v,f,mask(a['thread.cap_'+name].split())!=int(r[i],16))
    if not historical:
        for tag,_,num,path,pid in rows(d/('fd2_truth.tsv' if extra else 'fd_truth.tsv')):
            al=fd.pop(int(pid)); cls=tag[:2]
            assert len(al)==2 and all(x==int(num) for x,y in al), (d,tag,num,al)
            assert al[0]==al[1] and path
            name=al[0][1]
            add(cls,'fd','fdname',not name if cls=='F5' else name!=path)
        assert not fd
    actual={k:[sum(v),len(v)] for k,v in stats.items()}
    if extra:
        assert actual=={cfg+'|'+f+'|fd|fdname':[20 if cfg in ('E3','E4','E5') else 0,20] for f in ('F4','F5')}
    elif historical:
        print(d.parent.name,dict(sorted(actual.items())))
    else:
        want={k:v for k,v in counts.items() if k.startswith(cfg+'|')}
        assert actual==want,(d,{k:v for k,v in actual.items() if v!=want.get(k)})
    return vals,errors
def batch(root,g):
    val=[]; err=[]
    for i in range(6):
        a,b=score(root/f'E{i}',g); val.append(a);err.append(b)
    assert val[0]==val[1]==val[2]
    print('identity errors',list(map(len,err)),'gains losses',len(err[0]-err[3]),len(err[3]-err[0]),
          'distinct truth signatures',len(set(tuple(r) for r in g.values())))
    print('paired outcomes [both correct, E0 only, E3 only, neither]',[8964-len(err[0]|err[3]),len(err[3]-err[0]),len(err[0]-err[3]),len(err[0]&err[3])])
    for i,j in [(5,0),(5,3),(3,4),(0,1),(1,2)]:
        print('E%d to E%d gains/losses'%(i,j),len(err[i]-err[j]),len(err[j]-err[i]))
    print('value mismatches copying E0', [sum(v[k]!=val[0][k] for k in g) for v in val])
    print('value mismatches constant zero', [sum(x!=0 for x in v.values()) for v in val])
    print('best configuration-blind per-key hindsight errors',sum(6-max(c.Counter(v[k] for v in val).values()) for k in g))
    print('distinct keys with multiple reported values',sum(len({v[k] for v in val})>1 for k in g))
    return val
def audit(lines,t):
    paths={}; records={}
    for l in lines:
        if 'msg=audit(' not in l: continue
        sid=l.split('msg=audit(')[1].split(')')[0]
        if l.startswith('type=PATH ') and 'name="/tmp/fcx/m_' in l:
            assert sid not in paths
            paths[sid]=l.split('name="/tmp/fcx/m_')[1].split('"')[0]
        if l.startswith('type=SYSCALL ') and 'key="fcx2"' in l:
            assert sid not in records
            records[sid]=dict(re.findall(r'\b([a-z]+)=(\d+)',l))
    seen=set()
    for sid in paths.keys() & records.keys():
        k=paths[sid]
        if k not in t: continue
        assert k not in seen
        seen.add(k); f=k[:3] if k.startswith('gid') else 'uid'
        assert [records[sid][p+f] for p in ('','e','s','fs')]==[t[k][i] for i in (0,1,2,1)]
    print('Audit',len(seen),'missing',len(t)-len(seen),'direct',3*len(seen),'inferred',len(seen))
    return seen
def tg(d,t):
    seen=set(); stats=c.defaultdict(list)
    for file in [d/'tetragon.json',*d.glob('tetragon-*.json')]:
        for line in open(file):
            a=json.loads(line).get('process_kprobe',{})
            if a.get('function_name')!='security_file_open': continue
            for arg in a['args']:
                k=arg.get('file_arg',{}).get('path','').removeprefix('/tmp/fcx/m_')
                if k not in t: continue
                assert k not in seen
                seen.add(k); proc=a['process']; fam=k[:3]; v=k.rsplit('_',1)[1]
                prefix='tetragon|'+fam+'_grid|'+v+'|'
                for i,(p,n) in enumerate(zip(('','e','s'),('ruid_or_rgid','euid_or_egid','suid_or_sgid'))):
                    stats[prefix+n].append(int(proc['process_credentials'][p+fam])!=int(t[k][i]))
                if fam=='uid':
                    for i,n in [(3,'permitted'),(4,'effective')]:
                        stats[prefix+'cap'+n[0].upper()].append(mask(proc['cap'][n])!=int(t[k][i],16))
    assert seen==t.keys() and len(stats)==16
    assert {k:[sum(v),len(v)] for k,v in stats.items()}=={k:v for k,v in xp.items() if k.startswith('tetragon|')}
    print('Tetragon complete, 16 aggregates match')
def main():
    lab=P(sys.argv[1])
    assert hashlib.sha256(lab.read_bytes()).hexdigest()=='a6ad439def232ad0908f09a52ab181ad50ae05326bc6df3131ec258d9ea5fa17'
    g=grid(P('linux/grid_run1.tsv')); runs=base/'runs'
    ref=batch(runs/'r1',g)
    assert score(runs/'r2/E3',g)[0]==ref[3]
    assert score(runs/'rm/E6',g)[0]==ref[0]
    for i in range(7): score(runs/('a1' if i<6 else 'rmfd')/f'E{i}',g,extra=True)
    sets=[selected(base/f'dry_E{i}.log') for i in range(6)]
    print('set sizes',list(map(len,sets)),'E3 subset E0',sets[3]<=sets[0])
    print('all strict inclusions',[(i,j) for i,x in enumerate(sets) for j,y in enumerate(sets) if x<y])
    assert sets[3]<selected(base/'dry_E6.log')
    for i in range(1,4):
        a=P('exp/audit'); t=truth(a/f'grid_r{i}_truth.tsv',g)
        t.update({tag+'_'+v:r for tag,v,*r in rows(a/f'kcls_r{i}_truth.tsv')})
        assert len(audit(gzip.open(a/f'audit_r{i}.log.gz','rt'),t))==9104
    with tempfile.TemporaryDirectory() as td:
        with tarfile.open(lab) as f: f.extractall(td,filter='data')
        for name in ('vm-a','vm-b'):
            b=P(td)/'results'/name
            for suffix in ('local','remote'):
                assert hashlib.sha256(b.with_suffix('.tar.gz').read_bytes()).hexdigest()==b.with_suffix('.sha256.'+suffix).read_text().strip()
            with tarfile.open(b.with_suffix('.tar.gz')) as f: f.extractall(b,filter='data')
            d,=b.iterdir(); print(d.name); g=grid(d/'grid_kernel.tsv')
            assert sets==[selected(d/f'dry/dry_E{i}.log') for i in range(6)]
            assert batch(d/'cfg_runs',g)==ref
            for v in ('0.40.0','0.43.0','0.44.1'): score(d/('v'+v)/'E0',g,historical=True)
            tg(d,truth(d/'tg_grid_truth.tsv',g))
            s=audit(open(d/'audit.log'),truth(d/'audit_grid_truth.tsv',g))
            assert len(s)==(5329 if name=='vm-a' else 8964)
            evidence=P("review/evidence")
            repeat=b/'repeat'
            with tarfile.open(evidence/('ubuntu.tgz' if name=='vm-a' else 'debian.tgz')) as f: f.extractall(repeat,filter='data')
            assert hashlib.sha256((d/'fcx2').read_bytes()).hexdigest() in (repeat/'run.log').read_text()
            if name=='vm-a':
                later=audit(gzip.open(evidence/'shutdown.gz','rt'),g)
                assert s<later and len(later)==5981
                assert len(audit((l for l in open(repeat/'records') if 'msg=audit(1797228' in l),truth(repeat/'audit.tsv',g)))==8964
            t=truth(repeat/'tr.tsv',g)
            events={}
            for line in open(repeat/'events.json'):
                obj=json.loads(line)
                assert obj['eventName']=='security_file_open'
                k,=[a['value'].removeprefix('/tmp/fcx/m_') for a in obj['args'] if a['name']=='pathname']
                if k not in t: continue
                assert k not in events and type(obj['userId'])==int
                events[k]=obj['userId']
            assert events.keys()==t.keys()
            for v in ('mid','post'):
                for i,f in [(0,'real'),(1,'effective')]:
                    dif=[u!=int(t[k][i]) for k,u in events.items() if k.startswith('uid_') and k.endswith('_'+v)]
                    assert [sum(dif),len(dif)]==xp['tracee|uid_grid|'+v+'|context_id_vs_'+f]
                    print('Tracee UID',v,f,sum(dif),len(dif))
if __name__=='__main__': main()
