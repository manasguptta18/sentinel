"""Verify and lift an audited v1 pilot's window labels onto C++ full28 exports.

Pilot only: no model fitting, split assignment, feature formulas or relaxed labels.
The frozen v1 builder remains unchanged. Raw evidence stays outside Git.
"""
import argparse
from collections import Counter
from copy import deepcopy
import csv
import hashlib
from itertools import zip_longest
import json
import math
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import time

from common import FEATURES, feature_key, load_manifest, sha256, write_json

NAMES = tuple(('protocol packets ip_bytes min_ip_bytes max_ip_bytes mean_ip_bytes span_ms mean_gap_ms '
              'minor_direction_fraction is_bidirectional ip_version packets_a packets_b ip_bytes_a ip_bytes_b '
              'ip_bytes_stddev gap_stddev_ms gap_min_ms gap_max_ms syn_count ack_count fin_count rst_count '
              'psh_count urg_count ece_count cwr_count syn_without_ack_count').split())
IDS = (0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,20,21,22,34,35,36,37,38,39,40,41,42)
PLAN = 'sentinel.features.v2' + ''.join('/'+str(x) for x in IDS)
META = ('row_id','session','device_group','capture_group','capture_sha256','label')


def diagnostics(path):
    with path.open() as source:
        for line in iter(lambda:source.readline(65537),''):
            if len(line)>65536:raise ValueError('diagnostic line budget exceeded')
            yield json.loads(line)


def without_work(records,work):
    for record in records:
        if record['type']=='feature_work':
            if work:raise ValueError('duplicate feature work record')
            work.update(record)
        else:yield record


def bridge(manifest_path, legacy_path, engine, output, seconds=180):
    if not 1 <= seconds <= 300:
        raise ValueError('deadline must be1..300 seconds')
    deadline=time.monotonic()+seconds
    manifest_path=Path(manifest_path).resolve()
    if manifest_path.stat().st_size>1024*1024:raise ValueError('manifest byte budget exceeded')
    header=json.loads(manifest_path.read_text())
    if not 1<=len(header['sessions'])<=4:raise ValueError('pilot is limited to1..4 sessions')
    for kind,budget in (('pcap',256*1024*1024),('labels',64*1024*1024)):
        if sum((manifest_path.parent/s[kind]['path']).stat().st_size for s in header['sessions'])>budget:
            raise ValueError('pilot artifact byte budget exceeded')
    manifest=load_manifest(manifest_path)
    legacy_path=Path(legacy_path).resolve();engine=Path(engine).resolve();output=Path(output).resolve()
    if any((legacy_path/name).stat().st_size>1024*1024 for name in ('quality.json','manifest.json')):
        raise ValueError('legacy metadata byte budget exceeded')
    quality=json.loads((legacy_path/'quality.json').read_text())
    if quality['manifest_sha256']!=sha256(legacy_path/'manifest.json') or quality['dataset_sha256']!=sha256(legacy_path/'dataset.csv'):
        raise ValueError('legacy audited artifact hash mismatch')
    if quality['engine_sha256']!=sha256(engine):
        raise ValueError('v1 and v2 must use the same C++ executable')
    previous=json.loads((legacy_path/'manifest.json').read_text())
    serializable=deepcopy(manifest)
    for session in serializable['sessions']:
        for kind in ('pcap','labels'):session[kind].pop('resolved_path',None)
    if serializable!=previous:
        raise ValueError('manifest differs from audited legacy run')
    if output.exists():
        raise ValueError('output must be new')
    output.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.sentinel-v2-pilot-',dir=output.parent))
    counts=Counter();sessions={}
    try:
        db=sqlite3.connect((legacy_path/'audit.sqlite').as_uri()+'?mode=ro',uri=True)
        db.execute('PRAGMA cache_size=-16384');db.execute('PRAGMA mmap_size=0')
        db.set_progress_handler(lambda:int(time.monotonic()>deadline),10000)
        with (stage/'dataset.csv').open('w',newline='') as out,(legacy_path/'dataset.csv').open() as trusted:
            writer=csv.writer(out,lineterminator='\n');writer.writerow((*META,*NAMES))
            old_dataset=csv.DictReader(trusted)
            if tuple(old_dataset.fieldnames)!=(*META,*FEATURES):
                raise ValueError('unexpected v1 dataset header')
            for index,session in enumerate(manifest['sessions']):
                sid=session['id'];folder=stage/f'session-{index:03d}';folder.mkdir()
                events=folder/'packets.csv';features=folder/'features.csv';diag=folder/'coverage.jsonl'
                with features.open('wb') as rows,diag.open('wb') as logs:
                    subprocess.run([str(engine),'--offline',session['pcap']['resolved_path'],'--features','all',
                                    '--packet-events',str(events)],stdout=rows,stderr=logs,check=True,
                                   timeout=max(.01,min(60,deadline-time.monotonic())))
                records=diagnostics(diag);config=next(records)
                if (config['feature_schema']!='sentinel.flow-window.v2' or config['packet_schema']!='sentinel.packet.v2'
                    or config['plan_id']!=PLAN or tuple(x['name'] for x in config['features'])!=NAMES
                    or tuple(x['id'] for x in config['features'])!=IDS or config['window_ns']!=1_000_000_000
                    or config['lateness_ns']!=100_000_000 or config['capture_profile']!='classic-pcap.ethernet.ip-length.v2'):
                    raise ValueError('unexpected v2 contract')
                oldfolder=legacy_path/f'session-{index:03d}'
                reference=diagnostics(oldfolder/'coverage.jsonl');old_config=next(reference)
                if any(config[k]!=old_config[k] for k in ('window_ns','lateness_ns','flow_slots','reorder_slots','capture_profile')):
                    raise ValueError('v1/v2 configuration differs')
                work={};summary=None
                for current,old in zip_longest(without_work(records,work),reference):
                    if current!=old or current is None or current['type'] not in ('summary','coverage_correction'):
                        raise ValueError('v1/v2 coverage diagnostics differ')
                    if current['type']=='summary':
                        if summary is not None:raise ValueError('duplicate summary')
                        summary=current
                if summary is None or not summary['read_complete'] or not summary['output_complete'] or not work:
                    raise ValueError('incomplete v2 processing')
                versions=Counter();event_count=0
                with events.open() as a,(oldfolder/'packets.csv').open() as b:
                    new_events=csv.DictReader(a);old_events=csv.DictReader(b)
                    if new_events.fieldnames!=old_events.fieldnames+['tcp_flags']:
                        raise ValueError('unexpected packet sidecar header')
                    for p,q in zip_longest(new_events,old_events):
                        if p is None or q is None or any(p[k]!=q[k] for k in q):
                            raise ValueError('packet membership changed')
                        if (p['protocol']=='6' and (p['tcp_flags']=='' or not 0<=int(p['tcp_flags'])<=255)) or (p['protocol']=='17' and p['tcp_flags']!=''):
                            raise ValueError('invalid observed TCP flag availability')
                        versions[p['ip_version']]+=1;event_count+=1
                        if event_count%10000==0 and time.monotonic()>deadline:raise TimeoutError('pilot deadline')
                if event_count!=summary['decoded']:raise ValueError('packet totals differ')
                accepted=Counter();states=Counter();row_count=0
                with features.open() as a,(oldfolder/'features.csv').open() as b:
                    new_rows=csv.DictReader(a);old_rows=csv.DictReader(b)
                    expected=('schema','window_start_ns','domain','flow_ip_version','endpoint_a','port_a','endpoint_b','port_b','complete','plan_id',*NAMES)
                    if tuple(new_rows.fieldnames)!=expected:raise ValueError('unexpected v2 feature order')
                    for v2,v1 in zip_longest(new_rows,old_rows):
                        if v2 is None or v1 is None:raise ValueError('window membership changed')
                        if v2['schema']!='sentinel.flow-window.v2' or v1['schema']!='sentinel.flow-window.v1' or v2['plan_id']!=PLAN:
                            raise ValueError('mixed row schema/plan')
                        if v2['flow_ip_version']!=v2['ip_version'] or v2['flow_ip_version']!=v1['ip_version']:
                            raise ValueError('IP version metadata mismatch')
                        if any(v2[k]!=v1[k] for k in ('window_start_ns','domain','endpoint_a','port_a','endpoint_b','port_b','complete',*FEATURES)):
                            raise ValueError('shared feature/window projection changed')
                        if not all(math.isfinite(float(v2[k])) for k in NAMES):raise ValueError('nonfinite feature')
                        flow=feature_key(v1);start=int(v1['window_start_ns'])
                        row_id=hashlib.sha256(f'{sid}|{flow}|{start}'.encode()).hexdigest()
                        found=db.execute('SELECT status,label FROM windows WHERE row_id=? AND session=? AND flow=? AND window_ns=?',
                                         (row_id,sid,flow,start)).fetchone()
                        if found is None:raise ValueError('missing audited label decision')
                        status,label=found;states[status]+=1;row_count+=1
                        if status=='accepted':
                            labelled=next(old_dataset,None)
                            expected_meta=(row_id,sid,session['device_group'],session['capture_group'],session['pcap']['sha256'],str(label))
                            if (label not in (0,1) or v2['complete']!='1' or labelled is None
                                or tuple(labelled[k] for k in META)!=expected_meta or any(labelled[k]!=v1[k] for k in FEATURES)):
                                raise ValueError('trusted source label/feature provenance mismatch')
                            writer.writerow((*expected_meta,*(v2[k] for k in NAMES)));accepted[str(label)]+=1;counts[str(label)]+=1
                        if row_count%10000==0 and time.monotonic()>deadline:raise TimeoutError('pilot deadline')
                if row_count!=summary['rows'] or dict(accepted)!=quality['sessions'][sid]['accepted_classes']:
                    raise ValueError('accepted/window totals changed')
                sessions[sid]={'accepted_classes':dict(accepted),'windows':dict(states),'decoded_ip_versions':dict(versions),
                    'records':summary['records'],'decoded':summary['decoded'],'rejected':summary['rejected'],'excluded':summary['excluded'],
                    'feature_csv_sha256':sha256(features),'packet_csv_sha256':sha256(events),'exact_projection_and_membership':True}
            if next(old_dataset,None) is not None:raise ValueError('extra trusted rows')
        db.close()
        report={'schema':'sentinel.v2-pilot-bridge.v1','scope':'construction pilot only; no model training or evaluation approval',
                'origin':manifest['origin'],'features':NAMES,'plan_id':PLAN,'engine_sha256':sha256(engine),
                'source_manifest_sha256':quality['manifest_sha256'],'legacy_dataset_sha256':quality['dataset_sha256'],
                'dataset_sha256':sha256(stage/'dataset.csv'),'accepted_classes':dict(counts),'sessions':sessions,
                'label_policy':'unchanged v1 conservative packet interval matcher; v2 labels transferred only after exact packet/window/legacy-feature projection checks',
                'training_readiness':'not established; independent groups/class support/coverage must be audited','models_trained':False}
        write_json(stage/'report.json',report);stage.rename(output);return report
    except BaseException:
        if 'db' in locals():db.close()
        shutil.rmtree(stage);raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',required=True);p.add_argument('--legacy-run',required=True)
    p.add_argument('--engine',required=True);p.add_argument('--output',required=True)
    p.add_argument('--seconds',type=int,default=180)
    a=p.parse_args();report=bridge(a.manifest,a.legacy_run,a.engine,a.output,a.seconds)
    print(json.dumps({'dataset_sha256':report['dataset_sha256'],'accepted_classes':report['accepted_classes']}))


if __name__=='__main__':main()
