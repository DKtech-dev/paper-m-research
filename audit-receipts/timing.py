import sys,time,gc,resource,csv,tempfile,subprocess
from compare import *
from inputs import code
def method(sk,scope,rows,name,B):
    if name=='forest':return send(sk,scope,rows,128,B,8)[0]
    if name=='compact':
        X,jobs=demands(rows,B);w,p=size(X,jobs)
        return build(sk,scope,Counter(rows),w,max(1,p.bit_length()),False)
    if name=='choose':
        return min([method(sk,scope,rows,q,B) for q in ['seq','columns','copy','exact','forest']],key=len)
    return base(sk,scope,rows,name)
def operation(file,src,level,kind,name,trial,B):
    rows=list(split(Path(file).read_bytes()));H=Counter(rows);B=int(B)
    scope=('/'.join([src,level,kind])+'/v1').encode()
    sk=Ed25519PrivateKey.generate();pk=sk.public_key()
    view=[x for i,x in enumerate(rows) if i//128%8!=3]
    decoder=read if name=='compact' else restore
    gc.collect()
    t=time.perf_counter_ns
    t0=t();pkt=method(sk,scope,rows,name,B);t1=t()
    out=decoder(pk,scope,pkt,view);t2=t()
    assert out==H
    print(','.join(map(str,(src,level,kind,name,trial,len(rows),len(pkt),round((t1-t0)/1e6,3),round((t2-t1)/1e6,3),resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))))
def run(root,folder):
    for (src,j,f),rows in __import__('itertools').chain(((key,r) for key,r in panels(root) if key[0]!='sqlite' and key[1]==1 and key[-1]=='raw'),native(root)):
        (folder/(src+'-'+str(j)+'-'+f)).write_bytes(sequential(rows))
def bench(folder):
    print('source,level,kind,method,trial,rows,bytes,make_ms,restore_ms,peak_kib',flush=True)
    for file in sorted(folder.iterdir()):
        src,j,f=file.name.split('-')
        rows=list(split(file.read_bytes()));B=(len(rows)+1023)//1024
        sk=Ed25519PrivateKey.generate()
        small=min(['exact','copy','columns','seq'],key=lambda k:len(base(sk,b'',rows,k)))
        options=[small,'forest','choose']+(['compact'] if f=='uuid' else [])
        for trial in range(6):
            for name in (options if trial%2==0 else options[::-1]):
                subprocess.run([sys.executable,'-B',__file__,'child',file,src,j,f,name,str(trial),str(B)],check=True)
if __name__=='__main__':
    if sys.argv[1]=='child':operation(*sys.argv[2:])
    elif sys.argv[1]=='bench':bench(Path(sys.argv[2]))
    else:run(sys.argv[1],Path(sys.argv[2]))
