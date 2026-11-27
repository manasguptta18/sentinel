"""Combine verified full28 construction batches and audit bias; never fit a model."""
import argparse
from collections import Counter
import csv
import json
import math
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import time

from common import sha256, write_json
from bridge_v2_pilot import NAMES, META, PLAN


def audit(runs, manifests, policy_path, output, seconds=180):
    deadline = time.monotonic() + seconds
    if not 1 <= seconds <= 300 or not 1 <= len(runs) == len(manifests) <= 4:
        raise ValueError('bounded deadline and1..4 matched batches required')
    runs = [Path(p).resolve() for p in runs]
    if sum((p/'dataset.csv').stat().st_size for p in runs) > 256*1024**2:
        raise ValueError('dataset byte budget exceeded')
    if any(Path(p).stat().st_size > 1024**2 for p in [*manifests, policy_path]):
        raise ValueError('metadata byte budget exceeded')
    policy = json.loads(Path(policy_path).read_text())
    sessions = {}; source_hashes = set(); origins = set(); batches = []; engine_hashes = set()
    for run, manifest in zip(runs, manifests):
        m = json.loads(Path(manifest).read_text()); origins.add(m['origin'])
        if (run/'report.json').stat().st_size > 1024**2:
            raise ValueError('report byte budget exceeded')
        report = json.loads((run/'report.json').read_text())
        if report['plan_id'] != PLAN or tuple(report['features']) != NAMES or report['models_trained'] is not False:
            raise ValueError('unverified full28 contract')
        if sha256(run/'dataset.csv') != report['dataset_sha256']:
            raise ValueError('dataset digest differs')
        engine_hashes.add(report['engine_sha256'])
        if len(m['sessions']) > 4 or set(report['sessions']) != {s['id'] for s in m['sessions']}:
            raise ValueError('session membership differs')
        for s in m['sessions']:
            if s['id'] in sessions or s['pcap']['sha256'] in source_hashes:
                raise ValueError('duplicate session or capture digest')
            sessions[s['id']] = s; source_hashes.add(s['pcap']['sha256'])
        batches.append({'dataset_sha256': report['dataset_sha256'], 'manifest_sha256':sha256(manifest),
                        'report_sha256':sha256(run/'report.json')})
    if len(origins) != 1 or len(engine_hashes) != 1 or len(sessions) > 16:
        raise ValueError('mixed origins/engines or session budget exceeded')
    if set(policy['components']) != set(sessions):
        raise ValueError('policy must name every session exactly')
    # A supplied component may merge sources, but cannot separate a known shared device/capture.
    owners = {}
    for sid,s in sessions.items():
        group = policy['components'][sid]
        if not isinstance(group,str) or not group:raise ValueError('component required')
        for token in (('device',s['device_group']),('capture',s['capture_group'])):
            if token in owners and owners[token] != group:raise ValueError('policy splits shared source identity')
            owners[token] = group
    output = Path(output).resolve()
    if output.exists():raise ValueError('output must be new')
    output.parent.mkdir(parents=True,exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.collection-',dir=output.parent))
    db = sqlite3.connect(stage/'patterns.sqlite')
    db.execute('PRAGMA cache_size=-16384'); db.execute('PRAGMA temp_store=FILE'); db.execute('PRAGMA mmap_size=0')
    db.set_progress_handler(lambda: int(time.monotonic()>deadline),10000)
    db.execute('CREATE TABLE rows(row_id TEXT PRIMARY KEY, session TEXT, label INTEGER, vector BLOB, single INTEGER)')
    counts = {sid:Counter() for sid in sessions}; totals = Counter()
    try:
        with (stage/'dataset.csv').open('w',newline='') as stream:
            writer = csv.writer(stream,lineterminator='\n');writer.writerow((*META,*NAMES))
            for run in runs:
                report = json.loads((run/'report.json').read_text()); observed = Counter()
                with (run/'dataset.csv').open() as source:
                    reader = csv.DictReader(source)
                    if tuple(reader.fieldnames) != (*META,*NAMES):raise ValueError('unexpected header')
                    for row in reader:
                        sid=row['session'];s=sessions[sid]
                        if sid not in report['sessions'] or row['label'] not in ('0','1') or len(row['row_id'])!=64:
                            raise ValueError('invalid row provenance')
                        if any(row[k]!=s[k] for k in ('device_group','capture_group')) or row['capture_sha256']!=s['pcap']['sha256']:
                            raise ValueError('row identity differs')
                        values=[float(row[k]) for k in NAMES]
                        if not all(math.isfinite(v) for v in values):raise ValueError('nonfinite feature')
                        vector=struct.pack('!28f',*(0.0 if v==0 else v for v in values))
                        if values[1]<1 or not values[1].is_integer():raise ValueError('invalid packet count')
                        db.execute('INSERT INTO rows VALUES (?,?,?,?,?)',(row['row_id'],sid,int(row['label']),vector,int(values[1]==1)))
                        counts[sid][row['label']]+=1;totals[row['label']]+=1;observed[row['label']]+=1
                        writer.writerow(row[k] for k in (*META,*NAMES))
                        if sum(totals.values())>2_000_000 or time.monotonic()>deadline:raise TimeoutError('row/deadline budget')
                if dict(observed)!=report['accepted_classes']:raise ValueError('batch class totals differ')
        db.commit()
        db.execute('CREATE INDEX feature_patterns ON rows(vector)')
        db.execute('CREATE TABLE patterns AS SELECT vector,COUNT(*) n,COUNT(DISTINCT session) sessions,COUNT(DISTINCT label) classes FROM rows GROUP BY vector')
        unique, duplicate_rows, cross_session, conflicting = db.execute('SELECT COUNT(*),COALESCE(SUM(n-1),0),SUM(sessions>1),SUM(classes>1) FROM patterns').fetchone()
        conflicting_rows = db.execute('SELECT COALESCE(SUM(n),0) FROM patterns WHERE classes>1').fetchone()[0]
        groups = {}
        for sid,s in sessions.items():
            component=policy['components'][sid]
            item=groups.setdefault(component,{'sessions':[],'classes':Counter(),'historically_consumed':False})
            item['sessions'].append(sid);item['classes'].update(counts[sid])
            item['historically_consumed'] |= sid in policy['historically_consumed_sessions']
        support={label:sum(g['classes'][label]>0 for g in groups.values()) for label in ('0','1')}
        reasons=[f'class {label} has {number} conservative independent components; three required' for label,number in support.items() if number<3]
        fresh={label:sum(g['classes'][label]>0 and not g['historically_consumed'] for g in groups.values()) for label in ('0','1')}
        if any(n<1 for n in fresh.values()):reasons.append('no fresh independent component with each class for a new untouched test')
        # No performance experiment is authorized. An audit never silently freezes a ready split.
        split={'status':'blocked' if reasons else 'requires_protocol_freeze','assignments':None,
               'class_component_support':support,'fresh_test_class_component_support':fresh,'reasons':reasons,
               'policy':'group before splitting; never reuse consumed tests or row-split. Audit exact pattern overlap after any future assignment; predeclare training-only removal if required.'}
        per_session={sid:{'classes':dict(counts[sid]),'single_packet_rows':db.execute('SELECT COUNT(*) FROM rows WHERE session=? AND single=1',(sid,)).fetchone()[0]} for sid in sessions}
        report={'schema':'sentinel.collection-audit.v1','origin':next(iter(origins)),'features':NAMES,'models_trained':False,
                'source_batches':batches,'policy_sha256':sha256(policy_path),'dataset_sha256':sha256(stage/'dataset.csv'),
                'classes':dict(totals),'rows':sum(totals.values()),'sessions':per_session,'groups':groups,'split_readiness':split,
                'patterns':{'unique_float32_vectors':unique,'duplicate_rows_beyond_first':duplicate_rows,
                            'vectors_shared_across_sessions':cross_session,'vectors_with_both_labels':conflicting,
                            'rows_in_vectors_with_both_labels':conflicting_rows,
                            'interpretation':'feature equality is not proof of duplicate packets. Conflicts remain original evidence; no deduplication/relabeling is performed.'}}
        write_json(stage/'report.json',report);write_json(stage/'split-readiness.json',split)
        db.close();stage.rename(output);return report
    except BaseException:
        db.close();shutil.rmtree(stage);raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',action='append',required=True);p.add_argument('--manifest',action='append',required=True)
    p.add_argument('--policy',required=True);p.add_argument('--output',required=True);p.add_argument('--seconds',type=int,default=180)
    a=p.parse_args();r=audit(a.run,a.manifest,a.policy,a.output,a.seconds)
    print(json.dumps({'rows':r['rows'],'classes':r['classes'],'split_readiness':r['split_readiness']}))


if __name__=='__main__':main()
