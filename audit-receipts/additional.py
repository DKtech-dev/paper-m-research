from measure import sources
from inputs import code,handle
from pathlib import Path
import json,gzip,hashlib,zipfile
def more(path):
    base=Path(path)
    for name,h in [('kdd.gz','8045aca0d84e70e622d1148d7df782496f6333bf6eb979a1b0837c42a9fd9561'),('test.zip','d5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0')]:
        assert hashlib.sha256((base/name).read_bytes()).hexdigest()==h
    ids={a.get('eventID') for a in json.loads(zipfile.ZipFile(base/'base.zip').read('base.json'))['Records']}-{None}
    data=json.loads(zipfile.ZipFile(base/'test.zip').read('merged_cloudtrail.json'))['Records']
    skip=overlap=0;out=[]
    for r in data:
        if r.get('should_sample') is not False:skip+=1;continue
        if r.get('eventID') in ids:overlap+=1;continue
        a=[r.get(k) for k in ('eventSource','eventName','errorCode')]
        b=[(r.get('userIdentity') or {}).get('principalId')]+a
        out.append([a,b,b+[r.get('eventTime')]])
    yield 'hold',out,dict(rows=len(data),excluded=skip,overlap=overlap,used=len(out))
    del data
    out=[];count=0
    for line in gzip.open(base/'kdd.gz','rt'):
        count+=1
        t=line.strip().split(',')
        assert len(t)==42
        if t[-1]!='normal.':continue
        out.append([t[1:2],t[1:4],t[1:6]])
    yield 'network',out,dict(rows=count,used=len(out))
def panels(root):
    for src,A in [(k,v) for k,v in sources(root).items()]+[(k,v) for k,v,stats in more(root)]:
        for j in range(3):
            for fmt in ['raw','token']:
                yield (src,j,fmt),[code(row[j]) if fmt=='raw' else bytes.fromhex(handle(row[j])) for row in A]
if __name__=='__main__':
    import sys
    for k,v,stats in more(sys.argv[1]):print(k,stats)
