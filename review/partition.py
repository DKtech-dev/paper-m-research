"""Independent offline finite-prior sensitivity analysis. No monitor assumptions beyond the key."""
from collections import Counter,defaultdict
import gzip
if not __debug__: raise SystemExit('assertions required')
tables=[]
for mode in range(3):
    with gzip.open(f'linux/v1b/grid_m{mode}.tsv.gz','rt') as f:
        allrows=[tuple(l.strip().split('\t')) for l in f]
    assert len(allrows)==len({x[:8] for x in allrows})==4536
    rows=[x for x in allrows if x[0]=='uid' and not (x[1]=='setuid' and x[2]=='-1')]
    assert len(rows)==2241
    tables.append(rows)
for label,ts in [('default',tables[:1]),('keep',tables[1:2]),('no_fixup',tables[2:]),('pooled',tables)]:
    for info in ['explicit','both','snapshot','snapshot_no_rc']:
        groups=defaultdict(list)
        for table in ts:
            for r in table:
                key=r[:5]+(r[5:8] if info=='explicit' else (r[9],)+r[12:14])
                if info=='both': key+=r[5:8]
                if info!='snapshot_no_rc': key+=r[14:16]
                groups[key].append(r)
        print(label,info,len(groups),'keys')
        for i in [17,20,21]:
            cs=[Counter(x[i] for x in v) for v in groups.values()]
            print(['effective_id','permitted','effective'][[17,20,21].index(i)],
                  sum(len(c)>1 for c in cs),sum(c.total() for c in cs if len(c)>1),
                  sum(c.total()-max(c.values()) for c in cs))
