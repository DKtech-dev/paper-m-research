"""Inputs for private measurement. Never send raw rows to the transport fixture."""
import json,hashlib,zipfile,csv,sys,io
from pathlib import Path
from collections import Counter
SOURCE={'base.zip':'01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64',
'ssh.csv':'c0996a11545f4b94b435993760afa441a9e373f7bfc9e787afdb8e62f65acb4f'}
def load(base):
    for file,want in SOURCE.items():
        if hashlib.sha256((base/file).read_bytes()).hexdigest()!=want:raise ValueError('source mismatch')
    out={}
    with zipfile.ZipFile(base/'base.zip') as z:cloud=json.loads(z.read('base.json'))['Records']
    if any(x.get('should_sample') is not False for x in cloud):raise ValueError('eligibility')
    out['cloud']=[]
    for r in cloud:
        a=[r.get(k) for k in ('eventSource','eventName','errorCode')]
        b=[(r.get('userIdentity') or {}).get('principalId')]+a
        out['cloud'].append([a,b,b+[r.get('eventTime')]])
    out['ssh']=[]
    for r in csv.DictReader((base/'ssh.csv').open()):
        a=[r['EventId']];b=a+[r['Pid']]
        out['ssh'].append([a,b,b+[r[t] for t in ['Date','Day','Time']]])
    out['sqlite']=[]
    for vm in ['a','b']:
        data=json.load(open('../continuity/observed/vm-'+vm+'-collect.json'))
        for j,frame in enumerate(data['parallel']):
            for i,project,action in frame['audit']:
                who=frame['roster'][i][1]
                out['sqlite'].append([[action],[who,action],[who,action,project,vm,j]])
    return out
def code(x):
    return json.dumps(x,separators=(',',':'),ensure_ascii=False).encode()
def handle(x):
    return hashlib.sha256(b'field-v1\0'+code(x)).digest()[:16].hex()
def project(raw):
    out={}
    for source,A in raw.items():
        out[source]=[]
        for j in range(3):
            data=[x[j] for x in A]
            h=[handle(x) for x in data]
            if len(set(h))!=len(set(map(code,data))):raise ValueError('ambiguous handle')
            out[source].append(h)
    return out
if __name__=='__main__':
    raw=load(Path(sys.argv[1]));out=project(raw)
    Path(sys.argv[2]).write_bytes(code(out))
    for name,series in out.items():
        for j,h in enumerate(series):
            print(name,j,len(h),len(set(h)),max(Counter(h).values()),sum(None in r[j] for r in raw[name]))
