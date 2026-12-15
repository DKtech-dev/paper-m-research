"""Local test sink, received sequence contains only projected anonymous facts."""
import sys,json,threading,tempfile,subprocess,time,socket,http.server,urllib.request,urllib.error,gzip,hashlib
from pathlib import Path
from collections import Counter
if not __debug__:raise RuntimeError()
CONFIG="""data_dir: {tmp}
sources:
  local:
    type: http_server
    address: 127.0.0.1:{port}
    decoding:
      codec: json
    framing:
      method: newline_delimited
sinks:
  out:
    type: http
    acknowledgements:
      enabled: true
    inputs: [local]
    uri: http://127.0.0.1:{sink}/
    method: post
    encoding:
      codec: json
    framing:
      method: newline_delimited
    compression: none
    batch:
      max_events: 1
      timeout_secs: 0.1
    request:
      concurrency: 1
      retry_attempts: {retry}
      retry_initial_backoff_secs: 1
"""
def trial(binary,data,mode,tmp):
    attempts=Counter();seen=[]
    values={a:['.'.join(r) for r in zip(*cols)] for a,cols in data.items()}
    chunks={tuple(rows[i:i+128]):(a,i//128) for a,rows in values.items() for i in range(0,len(rows),128)}
    assert len(chunks)==sum((len(r)+127)//128 for r in values.values())
    class Sink(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            payload=self.rfile.read(int(self.headers['content-length']))
            if self.headers.get('Content-Encoding')=='gzip':payload=gzip.decompress(payload)
            items=json.loads(payload)['message'].splitlines()
            key=chunks[tuple(items)]
            attempts[key]+=1
            retry=mode!='success' and key[1]%8==3 and attempts[key]==1
            persist=not retry or mode=='ack'
            status=503 if retry else 200
            seen.append([*key,len(items),status,int(persist),hashlib.sha256(chr(10).join(items).encode()).hexdigest(),len(payload)])
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.end_headers()
            self.wfile.write(b'{}')
    with http.server.HTTPServer(('127.0.0.1',0),Sink) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        config=Path(tmp)/'fixture.yaml'
        config.write_text(CONFIG.format(port=port,sink=server.server_port,tmp=tmp,retry=0 if mode=='disabled' else 1))
        path=Path(tmp)/'collector.txt';client=[]
        with path.open('w') as f:
            p=subprocess.Popen([binary,'--config',str(config)],stdout=f,stderr=f)
            try:
                for _ in range(100):
                    if p.poll()!=None:raise RuntimeError(path.read_text()[-1300:])
                    try:socket.create_connection(('127.0.0.1',port),timeout=.5).close();break
                    except OSError:time.sleep(.08)
                for c,rows in values.items():
                    n=len(rows)
                    for pos in range(0,n,128):
                        msg=dict(message=chr(10).join(rows[pos:pos+128]))
                        rq=urllib.request.Request(f'http://127.0.0.1:{port}/',json.dumps(msg).encode(),{'Content-Type':'application/json'})
                        try:
                            with urllib.request.urlopen(rq,timeout=10) as res:code=res.status
                        except urllib.error.HTTPError as ex:code=ex.code
                        client.append([c,pos//128,code])
            finally:
                p.terminate();p.wait(timeout=15);server.shutdown()
    if not seen:raise ValueError(path.read_text()[-1200:])
    return dict(client=client,attempts=seen)
if __name__=='__main__':
    bin=sys.argv[1]
    assert hashlib.sha256(Path(bin).read_bytes()).hexdigest()==sys.argv[2]
    data=json.load(open('projection.json'))
    data.pop('sqlite')
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps({m:trial(bin,data,m,tmp) for m in ['success','retry','ack','disabled']}))
