from cost import *
from measure import delivery
def verify():
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('collector source level mode rows absent_values wrong_cells inventory_bytes restored'.split())
    for path in ['observations.json','vector.json']:
        for src,m,n,c,s,d,t in delivery(path):
            for i,col in enumerate(json.load(open('data.json'))[src]):
                rows=[bytes.fromhex(x) for x in col]
                attempts=json.load(open(path))[m]['attempts']
                r=[v for a,j,l,status,p,h,b in attempts if a==src and p for v in rows[j*128:j*128+l]]
                scope=f'{src}/{i}/token/v1'.encode()
                z=emit(sk,scope,rows,(n+1023)//1024)
                H=Counter(rows);F=Counter(r)
                assert decode(pk,scope,z,r[::-1])==H
                out.writerow([path,src,i,m,n,len(set(rows)-set(r)),sum(H[x]!=F[x] for x in H),len(z),1])
if __name__=='__main__':verify()
