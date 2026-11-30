"""Loopback-only offline dashboard. Python serves/validates;C++ predicts."""
import argparse,csv,hashlib,io,json,math,re,subprocess,time
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from dashboard.build import BINARY,ROOT
HERE=Path(__file__).resolve().parent
FIELDS=json.loads((HERE/'fields.json').read_text())
EVIDENCE=json.loads((HERE/'evidence.json').read_text())
EXAMPLES=json.loads((HERE/'examples.json').read_text())
MAX_BODY=32768


def unique_object(items):
    result={}
    for key,value in items:
        if key in result:raise ValueError('Duplicate JSON key: '+key)
        result[key]=value
    return result


def validate(data):
    if not isinstance(data,dict) or set(data)!={'features'} or not isinstance(data['features'],dict):raise ValueError('Send an object containing only features.')
    values=data['features'];expected={f['key'] for f in FIELDS}
    if set(values)!=expected:
        missing=sorted(expected-set(values));extra=sorted(set(values)-expected)
        raise ValueError('Supply exactly27 fields. Missing: '+', '.join(missing)+'. Unexpected: '+', '.join(extra))
    clean={}
    for field in FIELDS:
        key=field['key'];v=values[key]
        if field['type']=='category':
            if not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9_.+\-]{1,64}',v):raise ValueError(field['name']+':use1–64 letters,digits,dashes,dots,underscores or plus signs.')
        else:
            if type(v) not in (int,float) or not field['min']<=v<=field['max'] or not math.isfinite(v) or (field['integer'] and int(v)!=v):
                raise ValueError(field['name']+':enter a finite '+('whole number' if field['integer'] else 'number')+' between '+str(field['min'])+' and '+str(field['max'])+'.')
        clean[key]=v
    return clean


class NativeEngine:
    def __init__(self,binary=BINARY):
        self.binary=Path(binary).resolve()
        for filename,pin in EVIDENCE['inference_source_sha256'].items():
            if hashlib.sha256((ROOT/'inference'/filename).read_bytes()).hexdigest()!=pin:raise RuntimeError('Frozen inference source changed:'+filename)
        if not self.binary.is_file():raise RuntimeError('Build the native adapter first:python3 -m dashboard.build')
        manifest=self.binary.with_suffix('.build.json')
        if not manifest.is_file() or hashlib.sha256(self.binary.read_bytes()).hexdigest()!=json.loads(manifest.read_text())['binary_sha256']:raise RuntimeError('Native build receipt missing or executable changed;rebuild the adapter.')
        result=subprocess.run([str(self.binary),'--info'],capture_output=True,text=True,check=True,timeout=5).stdout.splitlines()
        if result!=[EVIDENCE['model']['model_sha256'],format(EVIDENCE['model']['threshold'],'.17g')]:raise RuntimeError('Native model identity/threshold mismatch')
    def predict(self,features):
        values=validate({'features':features});stream=io.StringIO();writer=csv.writer(stream,lineterminator='\n');writer.writerow([f['key'] for f in FIELDS]);writer.writerow([format(values[f['key']],'.17g') if f['type']=='number' else values[f['key']] for f in FIELDS])
        begin=time.perf_counter_ns()
        result=subprocess.run([str(self.binary)],input=stream.getvalue(),capture_output=True,text=True,timeout=5)
        wall=(time.perf_counter_ns()-begin)/1e6
        if result.returncode:raise RuntimeError('Native inference rejected this record.')
        rows=list(csv.reader(result.stdout.splitlines()))
        if len(rows)!=1 or len(rows[0])!=5:raise RuntimeError('Invalid native output')
        p0,p1=float(rows[0][0]),float(rows[0][1]);label,leaf,ns=map(int,rows[0][2:])
        if not all(math.isfinite(v) and 0<=v<=1 for v in (p0,p1)) or label not in (0,1) or not 0<=leaf<179 or ns<0:raise RuntimeError('Invalid native result')
        return {'classification':'Malicious' if label else 'Normal','label':label,'p_malicious':p1,'p_normal':p0,'leaf':leaf,'inference_ns':ns,'native_process_ms':wall,'threshold':EVIDENCE['model']['threshold'],'model_sha256':EVIDENCE['model']['model_sha256'],'timing_scope':'C++ single-call preprocessing + tree traversal;launch,CSV parsing,HTTP and browser excluded. native_process_ms includes launch and IPC.'}


class Server(HTTPServer):
    request_queue_size=8
    def __init__(self,address,engine):self.engine=engine;super().__init__(address,Handler)


class Handler(BaseHTTPRequestHandler):
    server_version='SENTINEL-Demo'
    def setup(self):super().setup();self.connection.settimeout(5)
    def log_message(self,*args):pass
    def same_origin(self):
        port=self.server.server_port;allowed={f'127.0.0.1:{port}',f'localhost:{port}'}
        return self.headers.get('Host') in allowed and self.headers.get('Origin') in {None,*('http://'+h for h in allowed)}
    def send(self,status,body,kind='application/json; charset=utf-8'):
        if not isinstance(body,bytes):body=json.dumps(body,allow_nan=False).encode()
        self.send_response(status);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'self';script-src 'self';style-src 'self';img-src 'self' data:;connect-src 'self';frame-ancestors 'none';base-uri 'none'");self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if not self.same_origin():self.send(403,{'error':'Use the local dashboard origin.'});return
        if self.path=='/api/meta':self.send(200,{'fields':FIELDS,'evidence':EVIDENCE});return
        if self.path=='/api/examples':self.send(200,EXAMPLES);return
        assets={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','application/javascript; charset=utf-8'),'/styles.css':('styles.css','text/css; charset=utf-8')}
        if self.path not in assets:self.send(404,{'error':'Not found'});return
        name,kind=assets[self.path];self.send(200,(HERE/'static'/name).read_bytes(),kind)
    def do_POST(self):
        if not self.same_origin():self.send(403,{'error':'Cross-origin requests are not allowed.'});return
        if self.path!='/api/predict':self.send(404,{'error':'Not found'});return
        if self.headers.get('Content-Type','').split(';')[0]!='application/json':self.send(415,{'error':'Use application/json.'});return
        try:
            text=self.headers.get('Content-Length','')
            if not text.isdecimal() or not 0<int(text)<=MAX_BODY or self.headers.get('Transfer-Encoding'):self.send(413,{'error':'A JSON request up to32KiB is required.'});return
            raw=self.rfile.read(int(text))
            if len(raw)!=int(text):raise ValueError('Incomplete request')
            data=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_object,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('Nonfinite JSON number')))
            features=validate(data);result=self.server.engine.predict(features);self.send(200,result)
        except (ValueError,UnicodeError) as e:self.send(400,{'error':str(e)})
        except (RuntimeError,OSError,subprocess.SubprocessError):self.send(503,{'error':'Native inference unavailable. No prediction was produced.'})
    def do_OPTIONS(self):self.send(403,{'error':'Cross-origin access disabled.'})


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port',type=int,default=8765);p.add_argument('--binary',type=Path,default=BINARY);a=p.parse_args()
    if not 1024<=a.port<=65535:p.error('port must be1024..65535')
    with Server(('127.0.0.1',a.port),NativeEngine(a.binary)) as server:
        print(f'SENTINEL offline prototype: http://127.0.0.1:{a.port}',flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
if __name__=='__main__':main()
