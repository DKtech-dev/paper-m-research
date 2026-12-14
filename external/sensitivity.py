from check import *
def write():
    writer=csv.writer(open(here/'coverage.csv','w'),lineterminator='\n')
    writer.writerow(['panel','spec','product','union','present','scored'])
    for panel,ds in data.items():
        specs=(here/'specs.txt').read_text().split() if panel in ('file','subtest') else sorted({s for db in ds.values() for s,v in db.values()})
        for s in specs:
            union=set().union(*[{k for k,v in db.items() if v[0]==s} for db in ds.values()])
            for i,b in enumerate(sorted(ds)):
                db=ds[b]
                writer.writerow([panel,s,i+1,len(union),len(union&db.keys()),sum(valid(panel,[db[k][1]]) for k in union&db.keys())])
    with open(here/'influence.csv','w') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['pair','drop','matched','net','independent_SD','shared_SD','direction'])
        for i,j in itertools.combinations([1,2,3],2):
            r=paired('file',(i,j),False)
            for s in ['none','scope within spec']+sorted(set(z[0] for z in r)):
                sub=[z for z in r if z[0]!=s]
                m,v,d,n=check(group(sub,s=='scope within spec'))
                w.writerow([f'{i}-{j}',s,len(sub),m,round(math.sqrt(v),5),round(math.sqrt(v+d),5),'up' if d>0 else 'down' if d<0 else 'same'])
    groups=collections.defaultdict(list)
    for r in csv.DictReader(open(here/'results.csv')):groups[r['panel'],r['support']].append(r)
    for key,rows in sorted(groups.items()):
        print(*key,'n',len(rows),'matched',min(int(z['matched']) for z in rows),max(int(z['matched']) for z in rows),'up same down',*[sum(r['direction']==x for r in rows) for x in ['up','same','down']],'net ties',sum(r['net']=='0' for r in rows),'no overlap',sum(r['overlaps']=='0' for r in rows))
if __name__=='__main__':write()
