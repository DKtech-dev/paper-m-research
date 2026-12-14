"""Convert paired records into unordered counts for independent review."""
import contextlib, io, runpy
from collections import Counter, defaultdict
with contextlib.redirect_stdout(io.StringIO()):
    d=runpy.run_path('final/paired.py')
print('scheme,gains,neutral,losses,groups')
for mode in ('pairs','operation'):
    groups=defaultdict(Counter)
    for k in d['ok']:
        a=d['a']
        key=(k[:3],a[k,'mid'][0][:3],a[k,'post'][0][:3])
        if mode=='operation': key+=(k.split('_')[1],)
        x,y=d['whole'](k)
        groups[key][int(x)-int(y)]+=1
    for tri,n in sorted(Counter((g[-1],g[0],g[1]) for g in groups.values()).items()):
        print(mode,*tri,n,sep=',')
