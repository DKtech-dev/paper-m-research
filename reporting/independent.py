"""Independent whole-JSON parser, bit sets, Fréchet endpoints, and budget checks."""
import json,sys,csv,math,itertools
from collections import Counter,defaultdict
from fractions import Fraction
from pathlib import Path
if not __debug__:raise SystemExit('assertions required')
def read(root):
    prefixes=set(Path('external/specs.txt').read_text().split())
    summaries={};data={}
    for year in [23,24,25,26]:
        for i,b in enumerate(['chrome','firefox','safari'],1):
            suffix='-20'+str(year) if year<26 else '-res'
            summ={k:(o['c'][1],o['c'][0]) for k,o in json.loads((root/(b+suffix)).read_bytes()).items()
                  if any(k.startswith('/'+p+'/') for p in prefixes) and o['s'] in ['P','O'] and o['c'][1]}
            raw=defaultdict(list)
            def hook(obj):
                if 'subtests' in obj and 'test' in obj:
                    path=obj['test']
                    if path in summ:
                        sub=obj['subtests']
                        names=sorted(x['name'] for x in sub)
                        if len(names)!=len(set(names)):code=1
                        elif any(x['status'] not in ['PASS','FAIL'] for x in sub):code=2
                        elif summ[path]!=(len(sub),sum(x['status']=='PASS' for x in sub)):code=3
                        else:
                            mask=int(''.join('1' if x['status']=='PASS' else '0' for x in sorted(sub,key=lambda x:x['name'])),2)
                            code=(names,mask)
                        raw[path].append(code)
                    return None
                return obj
            path=root/(b+(suffix+'-raw' if year<26 else '-raw.full'))
            result=json.loads(path.read_text(),object_hook=hook)
            assert all(x is None for x in result['results'])
            summaries[year,i]=summ
            data[year,i]={k:(v[0] if len(v)==1 else 0) for k,v in raw.items()}
    return summaries,data
def audit(s,raw,year,rows):
    for record in rows:
        paired=record['scope']=='pair'
        annual=record['panel']=='annual'
        a=(year-annual,int(record['a']));b=(year,int(record['b']))
        group=[(yy,j) for yy in range(year-annual,year+1) for j in [1,2,3]]
        full=set.intersection(*[{(k,n) for k,(n,count) in s[g].items()} for g in group])
        assert len(full)==int(record['eligible'])
        excluded=Counter();stats=Counter();events=[]
        for k,n in sorted(full):
            check=[raw[g].get(k,0) for g in ([a,b] if paired else group)]
            exclusion=min([x for x in check if type(x)==int],default=4)
            if exclusion<4 or any(x[0]!=check[0][0] for x in check):
                excluded['entry duplicate nonbinary mismatch names'.split()[exclusion]]+=1;continue
            l,r=raw[a][k][1],raw[b][k][1]
            left=(l&~r).bit_count();right=(r&~l).bit_count()
            u=(l&r).bit_count();d=n-(l|r).bit_count()
            assert left+right+u+d==n
            net=left-right
            width=min(left,right)+min(u,d)
            stats.update(dict(files=1,n=n,first=left,second=right,both=u,neither=d,net=net,
                              low=left-min(left,right),high=left+min(u,d),uncertain=int(width>0),
                              tied=int(net==0),tied_amb=int(net==0 and width>0),tied_actual=int(net==0 and left>0),
                              tied_diff=(left+right if not net else 0),hidden=left+right-abs(net),opposing=int(left*right>0)))
            events.append((width,n,abs(net),k,left*right>0))
        for x in 'entry duplicate nonbinary mismatch names'.split():assert excluded[x]==int(record[x])
        for x in stats:assert stats[x]==int(record[x]),(year,x)
        for j,label in enumerate(['opt','large','net']):
            z=sorted(events,key=lambda v:(-v[j],v[3]))
            w=sum(v[0] for v in z)
            remain=[w]
            for v in z:remain.append(remain[-1]-v[0])
            for pct in [50,90,99,100]:
                assert next(i for i,x in enumerate(remain) if x*100<=(100-pct)*w)==int(record[label+str(pct)])
            candidates=[v[-1] for v in z if v[0]]
            f=candidates.index(True)+1 if any(candidates) else len(candidates)
            assert f==int(record[['first_width','first_size','first_net'][j]])
        assert int(record['random90'])==(math.ceil(Fraction(9*len(events),10)) if w else 0)
        hits=stats['opposing'];m=stats['uncertain']
        assert Fraction(record['random_first'])==(sum(Fraction(math.comb(m-q,hits),math.comb(m,hits)) for q in range(m)) if hits else m)
if __name__=='__main__':
    s,r=read(Path(sys.argv[1]))
    for year,label in [(24,'early'),(26,'latest')]:
        rows=list(csv.DictReader(open('reporting/'+label+'.csv')))
        assert len(rows)==12
        audit(s,r,year,rows)
        print(year,'all paired totals, budgets, first hits and exclusion counts matched')
