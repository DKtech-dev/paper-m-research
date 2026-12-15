import csv,json,sys
from forest import *
from measure import delivery
if not __debug__:raise RuntimeError()
sk=Ed25519PrivateKey.generate()
w=csv.writer(sys.stdout,lineterminator='\n')
w.writerow('collector source mode source_rows attempts persisted distinct_rows body_bytes replies repaired_levels oracle_idempotent'.split())
for path in ['observations.json','vector.json']:
    for src,m,n,c,s,d,t in delivery(path):
        rec=json.load(open(path))[m]
        counts=Counter(b for a,j,b in rec['client'] if a==src)
        good=0
        for i,col in enumerate(json.load(open('data.json'))[src]):
            rows=[bytes.fromhex(x) for x in col]
            r=[v for a,j,l,status,p,h,b in rec['attempts'] if a==src and p for v in rows[j*128:j*128+l]]
            assert len(r)==s
            z,_=send(sk,(src+str(i)).encode(),rows,128,(n+1023)//1024,8)
            good+=restore(sk.public_key(),(src+str(i)).encode(),z,r)==Counter(rows)
        w.writerow([path,src,m,n,c,s,d,t,dict(counts),good,int(d==n)])
