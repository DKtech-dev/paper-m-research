from collections import Counter
import csv
rows=list(csv.DictReader(open('joint/results.csv')))
print('panel scope pairs min_n max_n ties determined sign_fixed can_tie can_reverse all_context_only_fixed')
for p in ['strict','file','subtest','privacy','majority']:
    for s in ['all','pair']:
        a=[r for r in rows if r['panel']==p and r['scope']==s and r['variant']=='original']
        n=[int(r['n']) for r in a]
        t=[(abs(int(r['margin'])),int(r['radius']),int(r['row_radius'])) for r in a]
        print(p,s,len(a),min(n),max(n),sum(not b for b,r,w in t),sum(not r for b,r,w in t),sum(b>r for b,r,w in t),sum(b==r and b>0 for b,r,w in t),sum(0<b<r for b,r,w in t),sum(b>w for b,r,w in t))
