"""Extract coded evaluation tables from locally downloaded public reports only."""
import collections as C, gzip, hashlib,json,sys,re
from pathlib import Path
here=Path(__file__).parent
root=Path(sys.argv[1])
specs='content-security-policy cors mixed-content referrer-policy permissions-policy clear-site-data secure-contexts cross-origin-opener-policy cross-origin-embedder-policy subresource-integrity fetch/metadata reporting storage-access-api trusted-types upgrade-insecure-requests'.split()
browsers=['chrome','firefox','safari']
def unique(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs): raise ValueError("Duplicate JSON object key")
    return d
def rows(f):
    # Bound memory by parsing a single file result at a time.
    decoder=json.JSONDecoder()
    with f.open() as stream:
        buf=stream.read(1048576)
        start=re.match(r'\s*\{\s*"results"\s*:\s*\[',buf)
        if not start: raise ValueError('unexpected report schema')
        i=start.end()
        while True:
            i=re.compile(r'[\s,]*').match(buf,i).end()
            if buf[i:i+1]==']':
                json.loads('{"results":['+buf[i:]+stream.read())
                return
            try: obj,i=decoder.raw_decode(buf,i)
            except json.JSONDecodeError:
                part=stream.read(1048576)
                if not part:raise
                buf=buf[i:]+part;i=0
                continue
            yield obj
def scope(path):
    return next((s for s in specs if path.startswith('/'+s+'/')),None)
def name(obj):
    return hashlib.sha256(json.dumps(obj,ensure_ascii=True).encode()).hexdigest()[:24]
tables={}
def save(panel,d):
    # Key is a unique group/template pair. Retain only hashed labels.
    codes={}
    for b,z in d.items():
        out=[]
        for (s,g,t),v in sorted(z.items()):
            key=(name([s,g]),name(t))
            codes.setdefault(key,(s,g,t))
            assert codes[key]==(s,g,t)
            out.append([s,*key,v])
        tables[panel,b]=out
def wpt():
    files={}; details={}
    for b in browsers:
        info=json.load(open(root/(b+'-res')),object_pairs_hook=unique)
        fil={};cnt=C.Counter()
        for path,o in info.items():
            s=scope(path)
            if not s:continue
            parent,_,base=path.partition('?')[0].rpartition('/')
            t=base+path[len(path.partition('?')[0]):]
            x,n=o['c']
            assert 0<=x<=n
            fil[s,parent,t]=[int(x==n) if n else None,n,o['s'] in ('O','P')]
            cnt[s]+=1
        files[b]=fil
        print('files',b,len(info),len(fil),sum(v[0]!=None for v in fil.values()),[cnt[s] for s in specs])
        sub={}; seen=C.Counter();sc=C.Counter()
        for item in rows(root/(b+'-raw.full')):
            path=item['test'];s=scope(path)
            if not s:continue
            seen[path]+=1
            for obj in item['subtests']:
                t=obj['name'];status=obj['status'];sc[status]+=1
                k=s,path,(s,t)
                if k in sub:sub[k]='duplicate'
                else:sub[k]={'PASS':1,'FAIL':0}.get(status)
        dup=sum(v=='duplicate' or seen[k[1]]!=1 for k,v in sub.items())
        details[b]={k:(None if v=='duplicate' or seen[k[1]]!=1 else v) for k,v in sub.items()}
        print('detail',b,len(seen),len(sub),dup,dict(sorted(sc.items())))
    save('file',files);save('subtest',details)
def privacy():
    src=json.load(open(root/'p.json'),object_pairs_hook=unique)
    assert src['platform']=='Desktop'
    runs=C.defaultdict(list)
    for r in src['all_tests']:
        assert not r['incognito'] and not r['nightly']
        runs[r['browser']].append(r['testResults'])
    cells={(s,k) for vv in runs.values() for r in vv for s,z in r.items() for k in z}
    primary={};majority={}
    for b,seq in sorted(runs.items()):
        assert len(seq)==5
        out={};other={};count=C.Counter()
        for s,k in sorted(cells):
            z=[r.get(s,{}).get(k) for r in seq]
            state='valid'
            if not all(isinstance(o,dict) for o in z): state='missing'
            elif any(o.get('unsupported') or o.get('testFailed') for o in z):state='flagged'
            elif not all(isinstance(o.get('passed'),bool) for o in z):state='unscored'
            else:
                v=sum(o['passed'] for o in z)
                if v not in (0,5):state='mixed'
            count[state]+=1
            out[s,s,k]=int(v==5) if state=='valid' else None
            other[s,s,k]=int(v>=3) if state in ('mixed','valid') else None
        primary[b]=out;majority[b]=other
        print('desktop',b,len(cells),dict(sorted(count.items())))
    save('privacy',primary);save('majority',majority)
privacy();wpt()
raw=json.dumps([[p,b,z] for (p,b),z in sorted(tables.items())],separators=(',',':')).encode()
Path(sys.argv[2]).write_bytes(gzip.compress(raw,compresslevel=6,mtime=0))
