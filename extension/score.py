"""Strict path/PID pairings for the prospective workflow controls. Unknown and absent are distinct from zero."""
from collections import defaultdict,Counter
from pathlib import Path
import json,re,tarfile,tempfile
if not __debug__: raise SystemExit('requires assertions')
def reference(d):
    names={}; calls={}
    for line in open(d/'audit'):
        sid=line.split('audit(')[1].split(')')[0]
        m=dict(re.findall(r'\b([a-z]+)=("[^"]*"|[^ ]+)',line))
        if line.startswith('type=SYSCALL'):
            assert sid not in calls
            calls[sid]=m
        else:
            assert sid not in names
            names[sid]=m['name'].strip('"')
    paths=defaultdict(list)
    for sid,path in names.items():
        if Path(path).name not in tasks: continue
        m=calls[sid]
        assert m['success']=='yes' and int(m['exit'])>=0
        paths[path].append((int(m['pid']),int(m['uid']),int(m['euid']),m['comm'].strip('"')))
    return paths
tasks={'input.h':(1000,'cc1'),'local.deb':(0,'dpkg-deb'),'daemon.conf':(1000,'cat'),'source.tar':(0,'sha256sum')}
def observations(d):
    out=defaultdict(list)
    for f in sorted(d.glob('events*.json')):
        for line in open(f):
            if d.name[0]=='F':
                if not line.startswith('{'): continue
                o=json.loads(line)
                if o['rule']!='Workflow input': continue
                a=o['output_fields']
                out[a['fd.name']].append((a['proc.pid'],a.get('user.uid'),None))
            else:
                a=json.loads(line).get('process_kprobe')
                if not a or a['function_name']!='security_file_open':continue
                p=a['process']; name=a['args'][0]['file_arg']['path']
                out[name].append((p['pid'],p.get('process_credentials',{}).get('euid'),p.get('uid')))
    return out
def score(d,trial):
    log=(d/'run.log').read_text()
    assert log.endswith('done\n') and re.findall('^lost (.*)$',log,re.M)==['0','0']
    ref=reference(d)
    settings=['Fbase','Fplus']+(['Tbase','Tplus'] if trial==51 else [])
    for cfg in settings:
        assert f'ready=1\ncompile=42\npackage=1.0\nservice=workers=3\n/var/tmp/wf{trial}/{cfg}/source.tar: OK' in log
        status=(d/cfg/'log').read_text()
        assert ('event drop detected: 0 occurrences' if cfg[0]=='F' else 'lost=0 errors=0') in status
        obs=observations(d/cfg); n=Counter(explicit=0,agree=0)
        for name,(uid,exe) in tasks.items():
            path=f'/var/tmp/wf{trial}/{cfg}/{name}'
            r=ref[path]; a=obs[path]
            assert r and all((u,e,cmd)==(uid,uid,exe) for pid,u,e,cmd in r),(path,r)
            n['planned']+=1
            n['ref_records']+=len(r);n['sensor_records']+=len(a)
            ids={pid for pid,*_ in r}; got={pid for pid,*_ in a}
            n['missing_process']+=len(ids-got)
            n['extra_process']+=len(got-ids)
            n['repeat_records']+=len(a)-len(got)
            if ids!=got: continue
            n['paired']+=1
            if all(e is not None for _,e,u in a):
                n['explicit']+=1
                n['agree']+=all(e==uid for _,e,u in a)
            if cfg[0]=='T':
                n['top_present']+=all(u is not None for _,e,u in a)
                n['top_agree']+=all(u==uid for _,e,u in a)
        print(cfg,dict(n))
for f,trial in [('ubuntu',51),('debian',51),('a-52',52),('b-52',52)]:
    print(f)
    with tempfile.TemporaryDirectory() as td:
        with tarfile.open(Path(__file__).parent/(f+'.tgz')) as t:t.extractall(td,filter='data')
        score(Path(td),trial)
