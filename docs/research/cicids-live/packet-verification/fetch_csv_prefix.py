"""Fetch only the pinned64KiB CSV prefix for research;no packet-parity claim."""
import argparse,hashlib,urllib.request
from pathlib import Path
URL='https://media.githubusercontent.com/media/puneetdixit200/flowguard/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/data/cicids2017/Monday-WorkingHours.pcap_ISCX.csv'
EXPECTED='feb2fa5d957cc95775155cb0ad4edc42034825bcbd1914bd48b578868c835161'
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 req=urllib.request.Request(URL,headers={'Range':'bytes=0-65535','User-Agent':'SENTINEL bounded academic compatibility audit'})
 with urllib.request.urlopen(req,timeout=15) as response:
  if response.status!=206 or response.headers.get('Content-Range')!='bytes 0-65535/176927918':raise RuntimeError('Expected bounded range unavailable;no full-download fallback.')
  data=response.read(65536)
 if len(data)!=65536 or hashlib.sha256(data).hexdigest()!=EXPECTED:raise RuntimeError('Pinned prefix bytes differ;do not use this evidence.')
 # Avoid accidental overwriting of existing cached data.
 with a.output.open('xb') as out:out.write(data)
 print('Saved pinned64KiB mirrored CSV prefix;not a publisher-authenticated full file.')
if __name__=='__main__':main()
