"""Fetch only the two pinned author-hosted Mirai pilot files; reuse matching files.
Observed hashes pin this inspected distribution, not publisher-signed authenticity.
Raw captures and labels must remain outside Git. No credentials are used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import time
import urllib.parse
import urllib.request

FILES=(
    ('Mirai_pcap.pcap','Mirai Botnet/Mirai_pcap.pcap',75075844,'3bebe40dbf24546be36880f89908e315f8f858c8256aa00de0b3bbab8c3c69e6'),
    ('mirai_labels.csv','Mirai Botnet/mirai_labels.csv',2292409,'190d5cc70c35e11000f98f5e508d0d5e50eed82c0ea3acd1abefda8d18a95817'),
)
BASE='https://www.kaggle.com/api/v1/datasets/download/ymirsky/network-attack-dataset-kitsune'


def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as src:
        for b in iter(lambda:src.read(1024**2),b''):h.update(b)
    return h.hexdigest()


def acquire(directory):
    directory.mkdir(parents=True,exist_ok=True);result=[]
    for name,key,size,pin in FILES:
        path=directory/name;url=BASE+'?'+urllib.parse.urlencode({'fileName':key,'raw':'true'});cached=path.exists()
        if not cached:
            partial=directory/(name+'.part');started=time.monotonic()
            # Refuse an existing partial;do not delete another operation's work.
            with partial.open('xb') as out:
                try:
                    with urllib.request.urlopen(url,timeout=15) as src:
                        if src.status!=200:raise ValueError('complete HTTP200 response required')
                        while True:
                            data=src.read(1024**2)
                            if not data:break
                            if out.tell()+len(data)>size or time.monotonic()-started>90:raise ValueError('byte/time budget exceeded')
                            out.write(data)
                    out.flush()
                    if partial.stat().st_size!=size or sha256(partial)!=pin:raise ValueError('download hash/size mismatch')
                    # Hard-link then unlink provides no-clobber publication on this filesystem.
                    path.hardlink_to(partial)
                finally:
                    partial.unlink(missing_ok=True)
        if path.stat().st_size!=size or sha256(path)!=pin:raise ValueError('existing file differs;preserved without overwrite: '+str(path))
        result.append({'file':name,'bytes':size,'sha256':pin,'source_url':url,'reused_cache':cached})
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path,required=True);a=p.parse_args();print(json.dumps(acquire(a.directory),indent=2))

if __name__=='__main__':main()
