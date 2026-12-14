"""Published-summary challenge. Only aggregate counts leave memory."""
import csv,json,re,sys,math
from collections import Counter,defaultdict
from itertools import combinations
from pathlib import Path
if not __debug__:raise SystemExit('assertions required')
def unique(items):
    r=dict(items)
    if len(r)!=len(items):raise ValueError('duplicate key')
    return r
def reports(f):
    decoder=json.JSONDecoder(object_pairs_hook=unique)
    with f.open() as stream:
        buf=stream.read(1048576)
        start=re.match(r'\s*\{\s*"results"\s*:\s*\[',buf)
        assert start
        i=start.end()
        while True:
            i=re.compile(r'[\s,]*').match(buf,i).end()
            if i==len(buf):buf=stream.read(1048576);i=0
            if buf[i:i+1]==']':
                json.loads('{"results":['+buf[i:]+stream.read())
                return
            try:obj,i=decoder.raw_decode(buf,i)
            except json.JSONDecodeError:
                part=stream.read(1048576)
                if not part:raise
                buf=buf[i:]+part;i=0
                continue
            yield obj
names=['chrome','firefox','safari']
def read(root,earlier=False):
    prefixes=tuple('/'+s+'/' for s in Path('external/specs.txt').read_text().split())
    summaries=[];raw=[]
    for year in (['-2023','-2024'] if earlier else ['-2025','-res']):
        for b in names:
            s=json.loads((root/(b+year)).read_text(),object_pairs_hook=unique)
            summaries.append({k:tuple(v['c']) for k,v in s.items() if k.startswith(prefixes) and v['s'] in ('P','O') and v['c'][1]>0})
            del s
            d=defaultdict(list)
            for obj in reports(root/(b+(year+'-raw' if year!='-res' else '-raw.full'))):
                k=obj['test']
                if k in summaries[-1]:
                    d[k].append([(test['name'],test['status']) for test in obj['subtests']])
            raw.append(d)
    return summaries,raw
reasons='entry duplicate nonbinary mismatch names'.split()
def eligibility(pool,s,raw,k):
    if any(len(raw[i].get(k,[]))!=1 for i in pool):return 'entry'
    values=[raw[i][k][0] for i in pool]
    if any(len(dict(v))!=len(v) for v in values):return 'duplicate'
    if any(x not in ('PASS','FAIL') for v in values for _,x in v):return 'nonbinary'
    if any((sum(x=='PASS' for _,x in v),len(v))!=s[i][k] for i,v in zip(pool,values)):return 'mismatch'
    if any(dict(v).keys()!=dict(values[0]).keys() for v in values[1:]):return 'names'
    return 'keep'
def tables(s,raw,earlier=False):
    for mode,base,pairs,n in [('annual',list(range(6)),[(i,i+3) for i in range(3)],2696),
                             ('current',[3,4,5],list(combinations(range(3,6),2)),3440)]:
        pool=[k for k in sorted(set.intersection(*(set(s[i]) for i in base))) if len(set(s[i][k][1] for i in base))==1]
        if earlier:n=len(pool)
        assert len(pool)==n and n>0
        for scope in ('common','pair'):
            for i,j in pairs:
                counts=Counter();rows=[]
                for k in pool:
                    flag=eligibility(base if scope=='common' else [i,j],s,raw,k)
                    counts[flag]+=1
                    if flag!='keep':continue
                    a,total=s[i][k];b,_=s[j][k]
                    both=len(set(raw[i][k][0])&set(raw[j][k][0])&{(name,'PASS') for name,x in raw[i][k][0]})
                    rows.append((k,total,a,b,both))
                yield (mode,scope,i%3+1,j%3+1),[n]+[counts[x] for x in reasons],rows
def result(rows):
    out=Counter()
    stats=[]
    for k,n,a,b,c in rows:
        diff=a-b;lo=max(0,diff);hi=min(a,n-b);w=hi-lo
        assert lo<=a-c<=hi and c>=0
        out.update(dict(n=n,first=a-c,second=b-c,both=c,neither=n-a-b+c,net=diff,low=lo,high=hi,uncertain=int(w>0),
                        tied=int(a==b),tied_amb=int(a==b and w>0),tied_actual=int(a==b and a>c),tied_diff=(a+b-2*c if a==b else 0),
                        hidden=2*(min(a,b)-c),opposing=int(min(a,b)>c)))
        stats.append((w,n,abs(diff)))
    assert out['first']+out['second']+out['both']+out['neither']==out['n']
    def budget(order,p):
        need=math.ceil((out['high']-out['low'])*p/100)
        if need==0:return 0
        cum=0
        for j,r in enumerate(sorted(stats,key=lambda z:-z[order]),1):
            cum+=r[0]
            if cum>=need:return j
    return [len(rows),*[out[k] for k in columns],*[budget(o,p) for p in (50,90,99,100) for o in range(3)]]
columns='n first second both neither net low high uncertain tied tied_amb tied_actual tied_diff hidden opposing'.split()
if __name__=='__main__':
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow(['panel','scope','a','b','eligible',*reasons,'files',*columns,*[k+str(p) for p in (50,90,99,100) for k in ['opt','large','net']]])
    for key,cells,r in tables(*read(Path(sys.argv[1]))):
        out.writerow([*key,*cells,*result(r)])
