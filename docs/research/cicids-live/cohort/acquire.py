import sys,os,json,struct,zlib,binascii,hashlib,datetime,argparse
from pathlib import Path
parser=argparse.ArgumentParser(description='Bounded pinned CIC cohort ranges')
parser.add_argument('--cache',type=Path,required=True)
args=parser.parse_args()
os.environ['SENTINEL_CIC_PILOT_DIR']=str(args.cache)
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'hf-pilot'))
import ranges
ranges.ROOT=args.cache
ranges.LIMIT=256*1024*1024
from pcapng import records
root=ranges.ROOT
members=json.loads((Path(__file__).resolve().parents[1]/'hf-pilot/zip-members.json').read_text())
def table(day):
 m=next(x for x in members if '/'+day+'-' in x['name'])
 dest=root/(day+'.csv')
 if dest.exists():
  receipt=json.loads((root/(day+'-table.json')).read_text());sha=hashlib.sha256()
  with dest.open('rb') as source:
   for chunk in iter(lambda:source.read(4194304),b''):sha.update(chunk)
  if dest.stat().st_size!=receipt['bytes'] or sha.hexdigest()!=receipt['sha256']:raise RuntimeError('Cached table hash mismatch')
  return
 h=ranges.fetch('bencorn','csvs/GeneratedLabelledFlows.zip',m['offset'],200,day+'-header.bin')
 f=struct.unpack_from('<4s5H3L2H',h);start=m['offset']+30+f[-2]+f[-1]
 crc=0;total=0;d=zlib.decompressobj(-15);sha=hashlib.sha256()
 with dest.with_suffix('.tmp').open('wb') as out:
  for i in range(0,m['compressed_size'],4194304):
   b=ranges.fetch('bencorn','csvs/GeneratedLabelledFlows.zip',start+i,min(4194304,m['compressed_size']-i),f'{day}-deflate-{i}.bin')
   x=d.decompress(b);total+=len(x);assert total<=m['uncompressed_size'];out.write(x);crc=binascii.crc32(x,crc);sha.update(x)
 assert d.eof and total==m['uncompressed_size'] and crc==m['crc32']
 dest.with_suffix('.tmp').rename(dest)
 (root/(day+'-table.json')).write_text(json.dumps({'member':m,'sha256':sha.hexdigest(),'bytes':total},indent=2))
 print('table verified',day,total,flush=True)
def slice(day,size,utc,tag):
 path=f'pcaps/{day}-WorkingHours.pcap' if day!='Wednesday' else 'pcaps/Wednesday-workingHours.pcap'
 header=ranges.fetch('bencorn',path,0,92,day+'-global.bin')
 lo=0;hi=size-65536;target=int(datetime.datetime.fromisoformat(utc).timestamp()*1e6)
 for i in range(18):
  mid=((lo+hi)//8)*4;b=ranges.fetch('bencorn',path,mid,65536,f'{day}-seek-{mid}.bin');r=list(records(b,mid));t=r[0]['timestamp_us']
  if abs(t-target)<2000000 or hi-lo<131072:break
  if t<target:lo=mid+4
  else:hi=mid-4
 start=max(0,mid-2097152);start-=start%4
 b=ranges.fetch('bencorn',path,start,16777216,tag+'.bin')
 info={'day':day,'source_path':path,'start':start,'bytes':len(b),'target':utc,'header':header.hex()}
 (root/(tag+'.json')).write_text(json.dumps(info,indent=2));print('slice',tag,info,flush=True)
if __name__=='__main__':
 table('Wednesday')
 table('Thursday')
 slice('Wednesday',13420789612,'2017-07-05T13:50:00+00:00','wednesday-slowloris')
 slice('Thursday',8302500180,'2017-07-06T12:40:00+00:00','thursday-web')
 slice('Tuesday',11048283608,'2017-07-04T17:30:00+00:00','tuesday-ssh')
