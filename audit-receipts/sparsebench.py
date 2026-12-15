from measure import panels,channel,rowtest,delivery
from receipt import *
from sparse import create,prime
import sys,csv,time
if not __debug__:raise RuntimeError()
def faults(source,rows):
    n=len(rows);a=n//3;b=2*n//3
    yield 'clean',rows
    yield 'reverse',rows[::-1]
    yield 'single',rows[:a]+rows[a+1:]
    yield 'absent',rows[:a]+rows[a+128:]
    yield 'repeat',rows+rows[a:a+128]
    yield 'both',rows[:a]+rows[a+128:]+rows[b:b+128]
    if source in ('ssh','cloud'):
        for mode in ('success','retry','ack','disabled'):
            yield mode,channel(source,rows,mode)
def main(path,times):
    prime()
    out=csv.writer(sys.stdout,lineterminator='\n')
    out.writerow('source level tolerance trial rows sink signed_cells bytes accepted'.split())
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    w=csv.writer(times,lineterminator='\n')
    w.writerow('source level tolerance trial make_ms restore_ms'.split())
    for (source,j,rep),rows in panels(path):
        if rep!='token':continue
        k=('/'.join(map(str,(source,j,rep)))+'/v1').encode()
        H=Counter(rows)
        for d in [1,4,8,16]:
            t=time.perf_counter_ns();packet=create(sk,k,rows,d);elapsed=(time.perf_counter_ns()-t)/1e6
            for mode,r in faults(source,rows):
                diff=Counter(H);diff.subtract(r);u=sum(v!=0 for v in diff.values())
                t=time.perf_counter_ns()
                ok=rowtest(pk,k,packet,r,H)
                read=(time.perf_counter_ns()-t)/1e6
                assert u>d or ok
                out.writerow([source,j,d,mode,len(rows),len(r),u,len(packet),ok])
                w.writerow([source,j,d,mode,round(elapsed,3),round(read,3)])
if __name__=='__main__':
    with open(sys.argv[2],'w') as f:main(sys.argv[1],f)
