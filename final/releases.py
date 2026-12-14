"""Secondary check of the same reduction rule on all archived E0 release contrasts."""
from pathlib import Path
from collections import defaultdict
import tarfile,tempfile,sys,json,gzip
if not __debug__: raise SystemExit('assertions required')
def read(d):
    data={}
    f=d/'falco.out'
    with (f.open() if f.exists() else gzip.open(str(f)+'.gz','rt')) as rows:
        for line in rows:
            if not line.startswith('{'): continue
            rec=json.loads(line)
            if rec['rule']!='fcx2 marker': continue
            fields=rec['output_fields']
            tag=Path(fields['fd.name']).name
            if not tag.startswith(('m_uid_','m_gid_')):continue
            k=tag[2:]
            assert k not in data
            data[k]=int(fields['user.uid' if tag.startswith('m_uid') else 'group.gid'])
    refs={}
    for line in (d/'grid_truth.tsv').read_text().splitlines():
        k,p,r,e,s,_,_,rc,err=line.split()
        assert k+'_'+p not in refs
        refs[k+'_'+p]=(r,e,s,rc,err)
    assert len(data)==8964 and refs.keys()==data.keys()
    assert all(data[k]==int(v[1]) for k,v in refs.items() if k.endswith('_mid'))
    return refs,data

with tempfile.TemporaryDirectory() as d:
    with tarfile.open(sys.argv[1]) as t:t.extractall(d,filter='data')
    for n in 'ab':
        with tarfile.open(Path(d)/'results'/f'vm-{n}.tar.gz') as t:t.extractall(Path(d)/n,filter='data')
        root,=(Path(d)/n).iterdir()
        ref,latest=read(root/'cfg_runs'/'E0')
        for v in ('v0.40.0','v0.43.0','v0.44.1'):
            r,old=read(root/v/'E0')
            assert ref==r
            bins=defaultdict(list)
            for k,(real,e,s,rc,_) in r.items():
                if rc!='0' or not k.endswith('_post'):continue
                pair=k[:3],r[k[:-4]+'mid'][:3],(real,e,s)
                bins[pair].append(int(latest[k]!=int(e))-int(old[k]!=int(e)))
            assert sum(map(len,bins.values()))==3766 and len(bins)==1178
            print(n,v,'to 0.45.2','loss gain',*[sum(b.count(i) for b in bins.values()) for i in (1,-1)],
                  'equal group extremes',*[sum(f(b) for b in bins.values()) for f in (min,max)],
                  'size-weighted extremes',*[sum(len(b)*f(b) for b in bins.values()) for f in (min,max)])
            print('first and last by historical reference, size weights',*[sum(len(b)*b[i] for b in bins.values()) for i in (0,-1)])
