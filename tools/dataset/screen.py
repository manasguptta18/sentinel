"""Screen full source framing with C++; retain exact failures, never repair captures."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from common import load_manifest, sha256, write_json


def screen(manifest_path, engine, output, report):
    manifest_path=Path(manifest_path).resolve();output=Path(output).resolve();report=Path(report)
    if output.exists() or report.exists():raise ValueError('screening outputs must be new')
    original=json.loads(manifest_path.read_text());checked=load_manifest(manifest_path)
    selected=[];records=[]
    for raw,resolved in zip(original['sessions'],checked['sessions']):
        with tempfile.TemporaryFile() as diagnostics:
            result=subprocess.run([str(Path(engine).resolve()),'--offline',resolved['pcap']['resolved_path']],
                                  stdout=subprocess.DEVNULL,stderr=diagnostics,timeout=60)
            size=diagnostics.tell()
            if size>64*1024**2:raise ValueError('screening diagnostics exceed64MiB budget')
            diagnostics.seek(0);summary=None;errors=[]
            for line in diagnostics:
                try:item=json.loads(line)
                except json.JSONDecodeError:
                    if len(errors)<8:errors.append(line.decode(errors='replace').strip())
                    continue
                if item.get('type')=='summary':summary=item
        accepted=result.returncode==0 and summary and summary['read_complete'] and summary['output_complete']
        records.append({'session':raw['id'],'accepted':bool(accepted),'pcap_sha256':raw['pcap']['sha256'],
                        'exit_code':result.returncode,'errors':errors,'summary':summary})
        if accepted:
            entry=json.loads(json.dumps(raw))
            for kind in ('pcap','labels','readme'):
                if kind in entry:
                    entry[kind]['path']=os.path.relpath(manifest_path.parent/raw[kind]['path'],output.parent)
            selected.append(entry)
    write_json(output,{**original,'sessions':selected})
    write_json(report,{'schema':'sentinel.capture-screening.v1','manifest_sha256':sha256(manifest_path),
                       'engine_sha256':sha256(engine),'captures':records})
    return records


def main():
    p=argparse.ArgumentParser()
    for name in ('manifest','engine','output','report'):p.add_argument('--'+name,required=True)
    a=p.parse_args();print(json.dumps(screen(a.manifest,a.engine,a.output,a.report)))


if __name__=='__main__':main()
