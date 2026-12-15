from certified import *
import gc,time,resource,subprocess
def seal_all(sk,scope,rows,B,raw):
    opts=[base(sk,scope,rows,k) for k in ['seq','copy','columns','exact']]
    for fn in (lambda:emit(sk,scope,rows,B,raw,'gaps'),lambda:emit(sk,scope,rows,B,raw),lambda:send(sk,scope,rows,128,B,8)[0]):
        try:v=fn()
        except Refusal:continue
        if v:opts.append(v)
    return min(opts,key=len)
def consume(pk,scope,z,sink):
    # dispatch only. Signature verification is performed by chosen decoder.
    k=68+len(enc(len(scope)))+len(scope)-1
    return (decode if z[k:k+1] in (b'I',b'G') else restore)(pk,scope,z,sink)
def child(path,name,i):
    src,j,fmt=Path(path).name.split('-');rows=list(split(Path(path).read_bytes()))
    H=Counter(rows);raw=fmt=='raw';scope=('/'.join((src,j,fmt))+'/v1').encode()
    sk=Ed25519PrivateKey.generate();pk=sk.public_key();B=(len(rows)+1023)//1024
    view=[x for t,x in enumerate(rows) if t//128%8!=3]
    gc.collect()
    t=time.perf_counter_ns;a=t()
    if name=='all':z=seal_all(sk,scope,rows,B,raw)
    elif name=='lean':z=emit(sk,scope,rows,B,raw,factor=-130)
    else:z=emit(sk,scope,rows,B,raw,name)
    b=t()
    if z is None:
        print(",".join(map(str,[src,j,fmt,name,i,len(rows),"NA",round((b-a)/1e6,3),"NA",resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,0])));return
    try:out=consume(pk,scope,z,view)
    except Refusal:
        if name!='lean':raise
        out=None
    c=t();assert out==H or out is None
    print(','.join(map(str,[src,j,fmt,name,i,len(rows),len(z),round((b-a)/1e6,3),round((c-b)/1e6,3),resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,int(out!=None)])))
if __name__=='__main__':
    if len(sys.argv)>2:child(*sys.argv[1:])
    else:
        print('source,level,kind,method,trial,rows,bytes,make_ms,restore_ms,peak_kib,accepted',flush=True)
        for path in sorted(Path(sys.argv[1]).iterdir()):
            methods=['all','table','lean','gaps']
            for i in range(6):
                for m in (methods if i%2==0 else methods[::-1]):
                    subprocess.run([sys.executable,'-B',__file__,path,m,str(i)],check=True)
