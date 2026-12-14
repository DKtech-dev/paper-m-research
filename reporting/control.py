import runpy
from collections import defaultdict
if not __debug__:raise SystemExit('assertions required')
t=runpy.run_path('reporting/paired.py')
count=0
for n in range(1,8):
    values=defaultdict(set)
    for a in range(1<<n):
        for b in range(1<<n):
            values[a.bit_count(),b.bit_count()].add((a&~b).bit_count())
            count+=1
    for (a,b),v in values.items():
        l=max(a-b,0)
        assert v==set(range(l,min(a,n-b)+1))
        assert len(v)-1==min(a,b,n-a,n-b)
p=('x','PASS');q=('y','FAIL')
for entries,code in [([], 'entry'),([[p,q],[p,q]],'entry'),([[p,p]],'duplicate'),([[p,('y','TIMEOUT')]],'nonbinary'),([[p,('y','PASS')]],'mismatch'),([[p,('z','FAIL')]],'names'),([[q,p]],'keep')]:
    assert t['eligibility']([0,1],[{'f':(1,2)}]*2,[{'f':[[p,q]]},{'f':entries}],'f')==code
assert t['result']([('f',2,2,0,0)])[-12:]==[0]*12
print(count,'binary pairs, seven join fixtures and zero-width controls passed')
