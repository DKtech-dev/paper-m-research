"""Offline prototype. JSONL projected facts, one array of scalar strings, integers or null per line."""
import argparse,os,json,uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cost import *
def lines(file,kind):
    for line in Path(file).read_text().splitlines():
        v=json.loads(line)
        if kind=='raw':
            require(type(v)==list and v and all(type(y) in (int,str,type(None)) for y in v))
            yield code(v)
        elif kind=='uuid':
            require(str(uuid.UUID(v))==v);yield uuid.UUID(v).bytes
        else:
            x=bytes.fromhex(v);require(len(x)==16 and v==x.hex());yield x
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=['issue','restore'])
    for name in ('scope','key','rows','packet'):p.add_argument('--'+name,required=True)
    p.add_argument('--kind',required=True,choices=['raw','token','uuid'])
    p.add_argument('--output');p.add_argument('--burst',type=int,required=True)
    args=p.parse_args()
    os.umask(0o077)
    rows=list(lines(args.rows,args.kind));B=args.burst
    require(args.scope and B>0)
    scope=code(['pm1',args.scope,args.kind,128,B,8])
    if args.mode=='issue':
        require(0<B<=(len(rows)+127)//128 and len(rows)<=150000)
        if args.kind=='raw':require(len({len(json.loads(x)) for x in set(rows)})==1)
        sk=Ed25519PrivateKey.from_private_bytes(Path(args.key).read_bytes())
        z=seal_all(sk,scope,rows,B,args.kind=='raw')
        require(consume(sk.public_key(),scope,z,rows)==Counter(rows))
        with open(args.packet,'xb') as out:out.write(z)
    else:
        require(args.output)
        pk=Ed25519PublicKey.from_public_bytes(Path(args.key).read_bytes())
        h=consume(pk,scope,Path(args.packet).read_bytes(),rows)
        with open(args.output,'xb') as out:
            for x,c in sorted(h.items()):
                v=json.loads(x) if args.kind=='raw' else str(uuid.UUID(bytes=x)) if args.kind=='uuid' else x.hex()
                out.write(code([v,c])+b'\n')
if __name__=='__main__':
    try:main()
    except Exception as e:raise SystemExit('Refused: '+type(e).__name__)
