from inputs import code
from compare import *
def stats(path):
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('source rows groups excess divergent_full divergent0 divergent1 divergent2 changed0 changed1 changed2'.split())
    for key,rows in native(path):
        src=key[0]
        f,j=('base.zip','base.json') if src=='cloud' else ('test.zip','merged_cloudtrail.json')
        data=[r for r in json.loads(zipfile.ZipFile(Path(path)/f).read(j))['Records'] if r.get('should_sample') is False]
        assert [uuid.UUID(r['eventID']).bytes for r in data]==rows
        groups=defaultdict(list)
        for v,r in zip(rows,data):
            a=[r.get(t) for t in ['eventSource','eventName','errorCode']]
            b=[(r.get('userIdentity') or {}).get('principalId')]+a
            groups[v].append([json.dumps(r,sort_keys=True),code(a),code(b),code(b+[r.get('eventTime')])])
        dup=[g for g in groups.values() if len(g)>1]
        out.writerow([src,len(data),len(dup),len(data)-len(groups),
                    *[sum(len({r[i] for r in g})>1 for g in dup) for i in range(4)],
                    *[len({r[i] for g in dup for r in g[1:]}) for i in range(1,4)]])
if __name__=='__main__':stats(sys.argv[1])
