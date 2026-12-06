import gzip,hashlib,json,time,urllib.request,shutil,os,sys,argparse
from pathlib import Path
ROOT=None
LIMIT=2*1024**3
REV='811c007f08d693a8a8b4226c197c138391806ce6'
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'hf-pilot'))
from pcapng import records

def fetch(path,start,size):
 name=f'{Path(path).stem}-{start}-{size}.gz';dest=ROOT/name
 ledger=json.loads((ROOT/'ranges.json').read_text()) if (ROOT/'ranges.json').exists() else []
 if dest.exists():
  r=next(r for r in ledger if r['cache_file']==name)
  with gzip.open(dest,'rb') as cached:b=cached.read(size+1)
  if r['path']!=path or r['revision']!=REV or r['start']!=start or r['bytes']!=size or len(b)!=size or hashlib.sha256(b).hexdigest()!=r['sha256']:raise RuntimeError('cache mismatch')
  return b
 if sum(r['bytes'] for r in ledger)+size>LIMIT:raise RuntimeError('2 GiB new response budget exceeded')
 if shutil.disk_usage(ROOT).free<256*1024**2+size:raise RuntimeError('disk reserve reached')
 url=f'https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/{REV}/{path}'
 req=urllib.request.Request(url,headers={'Range':f'bytes={start}-{start+size-1}'})
 begin=time.monotonic()
 with urllib.request.urlopen(req,timeout=25) as f:
  if f.status!=206 or not f.headers.get('Content-Range','').startswith(f'bytes {start}-{start+size-1}/'):raise RuntimeError('range not honored')
  b=f.read(size+1)
 if len(b)!=size:raise RuntimeError('short/extra response')
 zipped=gzip.compress(b,compresslevel=1,mtime=0)
 dest.with_suffix('.tmp').write_bytes(zipped);dest.with_suffix('.tmp').rename(dest)
 ledger.append(dict(path=path,revision=REV,start=start,bytes=size,sha256=hashlib.sha256(b).hexdigest(),cache_file=name,compressed_bytes=len(zipped),seconds=time.monotonic()-begin))
 (ROOT/'ranges.json').write_text(json.dumps(ledger,indent=2)+'\n')
 print('received',path,start,size,'cached',len(zipped),flush=True)
 return b

def seek(path,size,target):
 lo=0;hi=size-65536
 for _ in range(20):
  mid=((lo+hi)//8)*4;b=fetch(path,mid,65536);t=next(records(b,mid))['timestamp_us']
  if hi-lo<131072 or abs(t-target)<500000: return mid
  if t<target:lo=mid+4
  else:hi=mid-4
 raise RuntimeError('seek did not converge')

if __name__=='__main__':
 import datetime
 parser=argparse.ArgumentParser(description='One bounded Wednesday context acquisition; immutable source, compressed resume cache')
 parser.add_argument('--cache',type=Path,required=True)
 args=parser.parse_args();ROOT=args.cache;ROOT.mkdir(parents=True,exist_ok=True)
 path='pcaps/Wednesday-workingHours.pcap';size=13420789612
 target=int(datetime.datetime(2017,7,5,13,47,50,tzinfo=datetime.timezone.utc).timestamp()*1e6)
 start=seek(path,size,target);pos=start;chunks=[]
 end=int(datetime.datetime(2017,7,5,13,52,10,tzinfo=datetime.timezone.utc).timestamp()*1e6)
 while True:
  b=fetch(path,pos,8*1024**2);r=list(records(b,pos));chunks.append(dict(start=pos,bytes=len(b),first_us=r[0]['timestamp_us'],last_us=r[-1]['timestamp_us']))
  (ROOT/'Wednesday-context.json').write_text(json.dumps(dict(path=path,start=start,chunks=chunks),indent=2)+'\n')
  print('span',chunks[0]['first_us'],chunks[-1]['last_us'],len(chunks),flush=True)
  pos+=len(b)
  if r[-1]['timestamp_us']>=end:break
  if pos-start>640*1024**2:raise RuntimeError('Wednesday context ceiling reached')
