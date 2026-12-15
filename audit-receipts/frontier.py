from certified import *
def analyse(key,rows,r,raw):
    N=(len(rows)+127)//128;B=int(r['B'])
    f=alphabet(rows,raw)[2];loc={}
    for t,x in enumerate(rows):
        i=t//128;g=i%8
        l,_,a=loc.get(x,(i,i,g));loc[x]=(l,i,a if a==g else -1)
    h=array.array('I',(y for x in loc for y in rawhash(f[x])))
    pos=array.array('i',(v for p in loc.values() for v in p))
    u=ctypes.c_int
    fn=ctypes.CDLL(os.environ['FRONTIER_LIB']).diagnose
    def profile(w,b):
        m=N-b+1+8
        buf=(u*(3*m))()
        assert fn(N,b,len(loc),w,(u*len(h)).from_buffer(h),(u*len(pos)).from_buffer(pos),buf)==m
        return list(zip(buf[::3],buf[1::3],buf[2::3]))
    def budget(w,bound):
        low=0;high=N+1;reason='all'
        def verdict(b):
            x=profile(w,b)[:-8]
            core=any(a for n,a,d in x)
            over=any(d>=bound for n,a,d in x)
            return ['pass','core','count','both'][core+2*over]
        while high-low>1:
            v=(low+high)//2
            why=verdict(v)
            if why=='pass':low=v
            else:high=v;reason=why
        assert (not low or verdict(low)=='pass') and (high>N or verdict(high)==reason)
        return low,reason
    w=(130*int(r['missing'])+299)//300
    test=profile(w,B);a=test[:-8];d=test[-8:]
    spot=[a[0],a[len(a)//2],a[-1],max(a,key=lambda s:s[0]),max(d,key=lambda s:s[0])]
    na=sum(bool(t[1]) for t in a);nd=sum(bool(t[1]) for t in d)
    assert int(r['pass130'])==int(not (na or nd))
    certified=['NA','NA']
    if r['cert']!='NA':
        certified=budget(int(r['cells'])//3,1<<int(r['degree_bits']))
        assert certified[0]>=B
    return [*key,B,len(a),na,nd,int(not any(t[1] for t in spot)),int(not d[3][1]),*budget(w,1<<32),*certified],test
if __name__=='__main__':
    if not __debug__:raise RuntimeError()
    flags=csv.writer(sys.stdout,lineterminator='\n')
    flags.writerow('source level kind B windows failed_windows failed_lanes spot_pass lane3_pass fixed_budget first_limit certified_budget cert_limit'.split())
    with open(sys.argv[2],'w') as dest:
        cores=csv.writer(dest,lineterminator='\n');cores.writerow('source level kind scenario absent residual_core peak'.split())
        for (key,rows),r in zip(chain(panels(sys.argv[1]),native(sys.argv[1])),csv.DictReader(open('certified.csv')),strict=True):
            assert key==(r['source'],int(r['level']),r['kind'])
            out,tests=analyse(key,rows,r,key[-1]=='raw')
            flags.writerow(out)
            for i,z in enumerate(tests):cores.writerow([*key,i,*z])
