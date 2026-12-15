import csv,statistics as s
from collections import Counter
def data(x):return list(csv.DictReader(open(x+'.csv')))
d=data('dual')
print('Dual scenarios, degree2 cases, FF>K',sum(int(t['scenarios']) for t in d),sum(int(t['degree2'])>0 for t in d),sum(int(t['firstfit'])>int(t['parity']) for t in d))
for f in ('raw','token','uuid'):
    x=[r for r in data('certified') if r['kind']==f]
    print(f,len(x),'fail fixed',*[sum(int(r['pass'+str(p)])==0 for r in x) for p in (124,130,140)],'fail cert',sum(r['cert']=='NA' for r in x))
    print(Counter(min((int(r[k]),k) for k in ('forest','backup','cert','gaps') if r[k]!='NA')[1] for r in x))
    print('wins',[(r['source'],r['level']) for r in x if r['cert']!='NA' and int(r['cert'])<min(int(r[k]) for k in ('backup','gaps','forest'))])
for t in ['timing','cost']:
    x=data(t)
    for k in dict.fromkeys((r['source'],r['kind'],r['method']) for r in x):
        y=[r for r in x if (r['source'],r['kind'],r['method'])==k and int(r['trial'])>0]
        assert len(y)==5
        if k[-1] in ['choose','compact','forest']:continue
        print(*k,y[0]['bytes'],*[round(s.median(float(r[c]) for r in y),2) if y[0][c]!='NA' else '-' for c in ['make_ms','restore_ms']],max(int(r['peak_kib']) for r in y))
