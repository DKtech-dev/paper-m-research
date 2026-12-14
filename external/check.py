"""Alternative verification, no imports from analysis or extractor. Optional raw root."""
import csv,gzip,json,math,sys,collections,itertools,hashlib
from fractions import Fraction
from pathlib import Path
import numpy as np
if not __debug__:raise SystemExit('assertions required')
here=Path(__file__).parent
data=collections.defaultdict(dict)
for p,b,rows in json.load(gzip.open(here/'coded.json.gz')):
    data[p][b]={(g,t):(s,z) for s,g,t,z in rows}
    assert len(rows)==len(data[p][b])

def valid(p,vs):
    if p=='strict' and (not all(v[2] for v in vs) or len(set(v[1] for v in vs))!=1):return False
    return all((v[0] if type(v)==list else v)!=None for v in vs)

def paired(p,idx,allrows):
    db=data['file' if p=='strict' else p]
    a,b=[sorted(db)[i-1] for i in idx]
    pool=list(db) if allrows else [a,b]
    common=set.intersection(*(set(db[bi]) for bi in pool))
    result=[]
    for k in sorted(common):
        if not valid(p,[db[h][k][1] for h in pool]):continue
        x,y=[db[h][k][1] for h in [a,b]]
        result.append((db[a][k][0],*k,(x[0]-y[0]) if isinstance(x,list) else x-y))
    return result
def group(rows,scope=False):
    bins=collections.defaultdict(dict)
    for s,g,t,d in rows:bins[g][(s,t) if scope else t]=d
    return list(bins.values())
def check(groups):
    # Compute E(XY) by conditioning on which part of the union supplies its minimum.
    ix=[z for z in groups if len(set(z.values()))>1]
    m=sum(sum(z.values()) for z in groups)
    v=sum(len(z)*sum(x*x for x in z.values())-sum(z.values())**2 for z in groups)
    diff=Fraction()
    n=0
    for a,b in itertools.combinations(ix,2):
        common=a.keys() & b.keys()
        if not common:continue
        n+=1
        la,lb=len(a),len(b)
        x,y=sum(a.values()),sum(b.values())
        both=la*lb*sum(a[t]*b[t] for t in common)
        only_a=la*y*(x-sum(a[t] for t in common))
        only_b=lb*x*(y-sum(b[t] for t in common))
        diff+=2*(Fraction(both+only_a+only_b,la+lb-len(common))-x*y)
    assert v+diff>=0
    return m,v,diff,n

def convolution(groups):
    counts={0:1}
    for z in groups:
        new=collections.Counter()
        for k,num in collections.Counter(z.values()).items():
            for x,m in counts.items():new[x+k*len(z)]+=num*m
        counts=new
    assert sum(counts.values())==math.prod(map(len,groups))
    m=sum(sum(z.values()) for z in groups)
    return sum(v for k,v in counts.items() if k*m<0)/sum(counts.values()),counts.get(0,0)/sum(counts.values())

def independent_shared(groups):
    # Independent seed and method: permute template IDs, visit groups first time seen.
    r=np.random.Generator(np.random.Philox(4096))
    idx=collections.defaultdict(list)
    for i,z in enumerate(groups):
        for k,y in z.items():idx[k].append((i,y*len(z)))
    byrank=[idx[k] for k in sorted(idx)]
    m=sum(sum(z.values()) for z in groups)
    vals=[]
    for _ in range(20000):
        order=r.permutation(len(byrank))
        seen={}
        for j in order:
            for i,v in byrank[j]:seen.setdefault(i,v)
        vals.append(sum(seen.values()))
    return sum(s*m<0 for s in vals),vals.count(0)

def validate():
    records=list(csv.DictReader(open(here/'results.csv')))
    expect={(p,k,f'{a+1}-{b+1}') for p in [*data,'strict'] for k in ('pair','all')
            for a,b in itertools.combinations(range(len(data['file' if p=='strict' else p])),2)}
    assert len(records)==len(expect)==282
    for row in records:
        p,k,j=[row[t] for t in ('panel','support','pair')]
        expect.remove((p,k,j))
        rows=paired(p,list(map(int,j.split('-'))),k=='all')
        gs=group(rows); m,v,d,n=check(gs)
        assert (m,v,d,n)==(int(row['net']),int(row['variance']),Fraction(row['delta']),int(row['overlaps']))
        assert len(rows)==int(row['matched']) and len(gs)==int(row['groups'])
        assert all(sum(len(g)*fn(g.values()) for g in gs)==int(row[key]) for fn,key in [(min,'low'),(max,'high')])
        if p=='file' and k=='pair':
            exact,tie=convolution(gs)
            trial,ntie=independent_shared(gs)
            print('file',j,'exact independent reversal and tie',round(exact,8),round(tie,8),'shared second reversal and tie',trial,ntie)
            print('MC differences in SE units',round((float(row['reversedI'])/20000-exact)/math.sqrt(exact*(1-exact)/20000),3),round((int(row['reversedS'])-trial)/math.sqrt(40000*(trial/20000)*(1-trial/20000)),3))
    assert not expect
    print('282 matched comparisons and moments verified')
def verify_raw(root):
    def tag(x):
        return hashlib.sha256(json.dumps(x).encode()).hexdigest()[:24]
    specs=(here/'specs.txt').read_text().split()
    for b in data['file']:
        out={}
        for path,item in json.load(open(root/(b+'-res'))).items():
            parent,sep,query=path.partition('?')
            directory,leaf=parent.rsplit('/',1)
            for s in specs:
                if directory==('/'+s) or directory.startswith('/'+s+'/'):
                    good,count=item['c']
                    value=[int(good==count) if count else None,count,item['s'] in ['P','O']]
                    out[tag([s,directory]),tag(leaf+sep+query)]=(s,value)
        assert out==data['file'][b]
    validrows=collections.defaultdict(list)
    for trial in json.load(open(root/'p.json'))['all_tests']:
        for cat,items in trial['testResults'].items():
            for item,test in items.items():
                val=test.get('passed')
                if type(val)==bool and not (test.get('unsupported') or test.get('testFailed')):
                    validrows[trial['browser'],cat,item].append(int(val))
    for panel in ['privacy','majority']:
        for b,ds in data[panel].items():
            actual={}
            for (browser,cat,item),v in validrows.items():
                if b==browser and len(v)==5 and (panel=='majority' or min(v)==max(v)):
                    actual[tag([cat,cat]),tag(item)]=cat,sorted(v)[2]
            assert actual=={k:v for k,v in ds.items() if v[1]!=None}
    print('Primary raw records and repeat handling verified')
if __name__=='__main__':
    if len(sys.argv)>1:verify_raw(Path(sys.argv[1]))
    else:validate()
