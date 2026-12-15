"""Local test sink, received sequence contains only projected anonymous facts."""
import sys,json,threading,tempfile,subprocess,time,socket,http.server,urllib.request,urllib.error,gzip,hashlib
from pathlib import Path
from collections import Counter
if not __debug__:raise RuntimeError()
CONFIG="""receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:{port}
exporters:
  otlp_http:
    endpoint: http://127.0.0.1:{sink}
    encoding: json
    compression: none
    timeout: 4s
    sending_queue:
      enabled: false
    retry_on_failure:
      enabled: {retry}
      initial_interval: 200ms
      max_interval: 400ms
      max_elapsed_time: 3s
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp_http]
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
            items=[x['body']['stringValue'] for r in json.loads(payload)['resourceLogs'] for g in r['scopeLogs'] for x in g['logRecords']]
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
        config.write_text(CONFIG.format(port=port,sink=server.server_port,retry='false' if mode=='disabled' else 'true'))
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
                        group=[dict(body=dict(stringValue=rows[i])) for i in range(pos,min(n,pos+128))]
                        msg=dict(resourceLogs=[dict(scopeLogs=[dict(logRecords=group)])])
                        rq=urllib.request.Request(f'http://127.0.0.1:{port}/v1/logs',json.dumps(msg).encode(),{'Content-Type':'application/json'})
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
