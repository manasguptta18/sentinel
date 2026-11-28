"""Frozen final evaluation and trusted validation-only laptop benchmarks. No fitting."""
from ml import baselines as b  # set thread limits before numpy imports
import argparse
from collections import Counter
import datetime
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import tarfile

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics import (balanced_accuracy_score, f1_score, matthews_corrcoef,
                             roc_auc_score)
from sklearn.neural_network import MLPClassifier  # uniform imports for every benchmark worker
from threadpoolctl import threadpool_limits

from ml.unsw import CATEGORIES, FEATURES, FILES, digest, write_json

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs/ml-research/final'


def manifest():
    return json.loads((DOCS / 'artifact-manifest.json').read_text())


def protocol():
    return json.loads((DOCS / 'protocol.json').read_text())


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def receipt():
    return {'utc': now(), 'python': platform.python_version(), 'platform': platform.platform(),
            'packages': {p: importlib.metadata.version(p) for p in manifest()['versions'] if p != 'python'},
            'cpu_model': next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')),
            'cpu_quota': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
            'memory_limit_bytes': Path('/sys/fs/cgroup/memory.max').read_text().strip()}


def verify_versions():
    for package, version in manifest()['versions'].items():
        if package != 'python' and importlib.metadata.version(package) != version:
            raise ValueError('use pinned package version: ' + package + '==' + version)


def extract_verified(archive, destination, expected, archive_sha256):
    """Verify trusted checksum first; reject unknown/duplicate/path/link/oversize entries."""
    archive, destination = Path(archive), Path(destination)
    if destination.exists():
        raise ValueError('kit destination must be new')
    if archive.stat().st_size > 8 * 2**20 or digest(archive) != archive_sha256:
        raise ValueError('archive checksum/size mismatch; nothing deserialized')
    allowed = set(expected['files']) | {'manifest.json'}
    with tarfile.open(archive, 'r:xz') as tar:
        members = tar.getmembers()
        if len(members) != len(allowed) or {m.name for m in members} != allowed:
            raise ValueError('unknown, missing or duplicate kit member')
        if sum(m.size for m in members) > 32 * 2**20:
            raise ValueError('kit uncompressed size budget exceeded')
        for member in members:
            if not member.isfile() or Path(member.name).name != member.name or member.name in ('.','..'):
                raise ValueError('unsafe kit member')
            limit = 128 * 1024 if member.name == 'manifest.json' else expected['files'][member.name]['bytes']
            if member.size != limit and member.name != 'manifest.json' or member.size > limit:
                raise ValueError('kit member size mismatch')
        destination.mkdir(parents=True)
        try:
            for member in members:
                with tar.extractfile(member) as source, (destination/member.name).open('xb') as target:
                    shutil.copyfileobj(source, target)
            if json.loads((destination/'manifest.json').read_text()) != expected:
                raise ValueError('inner manifest differs from trusted checkout')
            verify_payload(destination, expected)
        except BaseException:
            shutil.rmtree(destination)
            raise


def verify_payload(directory, expected=None):
    expected = manifest() if expected is None else expected
    for filename, record in expected['files'].items():
        if Path(filename).name != filename or filename in ('.','..'):
            raise ValueError('unsafe trusted manifest filename')
        path = directory / filename
        if path.is_symlink() or path.stat().st_size != record['bytes'] or digest(path) != record['sha256']:
            raise ValueError('payload checksum mismatch before deserialization: ' + filename)


def unpack(archive, destination):
    info = json.loads((DOCS/'archive.json').read_text())
    extract_verified(archive, destination, manifest(), info['sha256'])


def all_metrics(target, scores, threshold, weights=None):
    result = b.metrics(target, scores, weights, threshold)
    predicted = scores >= threshold
    result.update({'balanced_accuracy': balanced_accuracy_score(target,predicted,sample_weight=weights),
                   'normal_f1': f1_score(target,predicted,pos_label=0,zero_division=0,sample_weight=weights),
                   'weighted_f1': f1_score(target,predicted,average='weighted',zero_division=0,sample_weight=weights),
                   'fnr': 1-result['recall'], 'specificity': result['normal_recall'],
                   'roc_auc': roc_auc_score(target,scores,sample_weight=weights),
                   'MCC': matthews_corrcoef(target,predicted,sample_weight=weights)})
    return result


def acceptance(metrics):
    criteria = protocol()['acceptance']
    recall = metrics['recall'] >= criteria['minimum_malicious_recall']
    fpr = metrics['fpr'] <= criteria['maximum_false_positive_rate']
    return {'recall_pass': bool(recall), 'FPR_pass': bool(fpr), 'joint_pass': bool(recall and fpr)}


def test_metadata(prepared, data, matrix, target, preprocessor, output):
    """After freeze only: independently align test labels/features to pinned source rows."""
    expected = protocol()
    if digest(prepared/'assignments.csv') != expected['assignments_sha256']:
        raise ValueError('frozen assignments changed')
    rows = pd.read_csv(prepared/'assignments.csv')
    meta = rows.loc[rows.partition.eq('test')].reset_index(drop=True)
    if len(meta) != 50693:
        raise ValueError('incorrect heldout row count')
    pins = json.loads((ROOT/'ml/unsw_sources.json').read_text())
    frames = []
    for filename in FILES:
        record = next(p for p in pins if p['file']==filename)
        if digest(data/filename) != record['sha256']:
            raise ValueError('source CSV changed')
        selected = meta.loc[meta.source_file.eq(filename)]
        wanted = set(selected.source_row.astype(int))
        frame = pd.read_csv(data/filename,encoding='utf-8-sig',keep_default_na=False,
                            skiprows=lambda i:i != 0 and i not in wanted)
        if not np.array_equal(frame.id,selected.id):
            raise ValueError('test source-row identity mismatch')
        frames.append(frame)
    frame = pd.concat(frames,ignore_index=True)
    if not np.array_equal(frame.label,target) or not np.array_equal(frame.attack_cat.ne('Normal'),target==1):
        raise ValueError('test labels do not match pinned original annotations')
    if not frame.attack_cat.isin(CATEGORIES).all():
        raise ValueError('unknown test attack label')
    transformed = preprocessor.transform(frame[list(FEATURES)]).tocsr()
    transformed.eliminate_zeros();transformed.sort_indices()
    if transformed.shape != matrix.shape or (transformed != matrix).nnz:
        raise ValueError('test source transform differs from frozen matrix')
    meta['attack_cat'] = frame.attack_cat
    meta.to_csv(output/'test-metadata.csv',index=False)
    write_json(output/'test-integrity.json',{
        'rows':len(target),'class_counts':{str(c):int(np.sum(target==c)) for c in (0,1)},
        'source_label_alignment':True,'raw_transform_matches_frozen_matrix_exactly':True,
        'labels_sha256_observed_after_freeze':digest(prepared/'test-labels.npy'),
        'feature_matrix_sha256':digest(prepared/'test.npz'),
        'groups':int(meta.feature_group.nunique()),'family_counts':meta.attack_cat.value_counts().to_dict()})
    return meta


def evaluate(prepared, data, archive, output, freeze_commit):
    frozen = protocol()
    if not len(freeze_commit)==40 or any(c not in '0123456789abcdef' for c in freeze_commit):
        raise ValueError('published preregistration commit SHA required')
    if output.exists():
        raise ValueError('evaluation output must be new; never overwrite a consumed-test ledger')
    attestation = json.loads((DOCS/'FREEZE_ATTESTATION.json').read_text())
    if (attestation['freeze_commit'] != freeze_commit or
        attestation['protocol_sha256'] != digest(DOCS/'protocol.json') or
        attestation['evaluation_code_sha256'] != digest(Path(__file__))):
        raise ValueError('published freeze attestation does not match this evaluation')
    if digest(DOCS/'artifact-manifest.json') != frozen['artifact_manifest_sha256']:
        raise ValueError('model manifest changed after freeze')
    if digest(ROOT/'docs/ml-research/unsw-audit/protocol.json') != frozen['dataset_protocol_sha256']:
        raise ValueError('data protocol changed')
    if digest(archive) != frozen['archive_sha256']:
        raise ValueError('benchmark artifact changed after freeze')
    verify_versions()
    output.mkdir(parents=True)
    unpack(archive,output/'kit')
    write_json(output/'freeze-receipt.json',{'published_freeze_commit':freeze_commit,
        'protocol_sha256':digest(DOCS/'protocol.json'),'code_sha256':digest(Path(__file__)),
        'model_manifest_sha256':digest(DOCS/'artifact-manifest.json'),'receipt':receipt()})
    ledger={'status':'started','started_utc':now(),'freeze_commit':freeze_commit,
            'protocol_sha256':digest(DOCS/'protocol.json'),'permanently_consumed':True,
            'unique_model_test_predictions':0,'no_training_or_post_test_selection':True}
    # Conservatively mark consumed before ANY new heldout array access; no reset on error.
    write_json(output/'test-use-ledger.json',ledger)
    try:
        if digest(prepared/'test.npz') != frozen['expected_test']['matrix_sha256']:
            raise ValueError('frozen test matrix checksum mismatch')
        matrix=sparse.load_npz(prepared/'test.npz')
        target=np.load(prepared/'test-labels.npy',allow_pickle=False)
        if matrix.shape != (50693,196) or target.shape != (50693,) or set(target)!={0,1}:
            raise ValueError('test shape/label mismatch')
        if {str(c):int(np.sum(target==c)) for c in (0,1)} != frozen['expected_test']['class_counts_from_prior_QC']:
            raise ValueError('test class support differs from prior QC')
        preprocessor=joblib.load(output/'kit/preprocessor.joblib')
        meta=test_metadata(prepared,data,matrix,target,preprocessor,output)
        counts=Counter(meta.feature_group)
        weights=np.array([1/counts[g] for g in meta.feature_group])
        scores={}
        for name, info in frozen['models'].items():
            model=joblib.load(output/'kit'/info['file'])
            scores[name]=b.probabilities(model,matrix)
            np.save(output/(name+'-test-scores.npy'),scores[name])
            ledger['unique_model_test_predictions']+=1
            write_json(output/'test-use-ledger.json',ledger)
        records={}
        for point in frozen['points']:
            probability=scores[point['model']];th=point['threshold']
            values=all_metrics(target,probability,th)
            item={**point,'is_selected':point['id']=='selected_tree@0.6','metrics':values,
                  'target_check':acceptance(values),'family_detection':b.family_results(meta,probability,th),
                  'inverse_pattern_frequency':all_metrics(target,probability,th,weights),
                  'source_strata':{source:all_metrics(target[mask],probability[mask],th)
                                   for source in FILES if (mask:=meta.source_file.eq(source).to_numpy()).any()},
                  'model_bytes':frozen['models'][point['model']]['bytes'],
                  'model_sha256':frozen['models'][point['model']]['sha256']}
            records[point['id']]=item
        ledger.update({'status':'completed','completed_utc':now(),'rows':len(target),
                       'operating_points':len(records),'model_selection_changed':False,
                       'score_hashes':{name:digest(output/(name+'-test-scores.npy')) for name in scores}})
        write_json(output/'test-use-ledger.json',ledger)
        write_json(output/'results.json',{'schema':'sentinel.final-heldout-results.v1',
            'freeze_commit':freeze_commit,'protocol_sha256':digest(DOCS/'protocol.json'),
            'selected':'selected_tree@0.6','selected_model_changed':False,
            'selected_acceptance':records['selected_tree@0.6']['target_check'],
            'records':records,'test_permanently_consumed':True,'training_performed':False})
        print('Final selected-model acceptance:',records['selected_tree@0.6']['target_check'],flush=True)
    except BaseException as error:
        ledger.update({'status':'failed','error':type(error).__name__+': '+str(error),
                       'permanently_consumed':True,'model_selection_changed':False})
        write_json(output/'test-use-ledger.json',ledger)
        raise


def benchmark(archive,output,all_points):
    if output.exists():
        raise ValueError('benchmark output must be new')
    verify_versions();output.mkdir(parents=True)
    unpack(archive,output/'kit')
    expected=manifest()
    chosen=expected['points'] if all_points else [p for p in expected['points'] if p['id']=='selected_tree@0.6']
    shutil.copy2(output/'kit/benchmark-raw.joblib',output/'benchmark-raw.joblib')
    plan=[]
    for i,point in enumerate(chosen):
        alias='point'+str(i)
        shutil.copy2(output/'kit'/expected['models'][point['model']]['file'],output/(alias+'.joblib'))
        plan.append({**point,'alias':alias})
    write_json(output/'benchmark-plan.json',plan)
    write_json(output/'machine.json',receipt())
    records={}
    for point in plan:
        print('Benchmark',point['id'],flush=True)
        b.run_worker('benchmark-worker',point['alias'],output/'kit',output,
                     module='ml.final_eval',extra_args=('--point',point['id']))
        records[point['id']]=json.loads((output/(point['alias']+'-benchmark.json')).read_text())
    write_json(output/'benchmark-results.json',{'schema':'sentinel.frozen-benchmark-results.v1',
        'artifact_manifest_sha256':digest(DOCS/'artifact-manifest.json'),
        'workload_partition':'validation only','test_access':False,'records':records})


def benchmark_worker(prepared,output,alias,point_id):
    verify_payload(prepared)
    expected=manifest();point=next(p for p in expected['points'] if p['id']==point_id)
    if digest(output/(alias+'.joblib')) != expected['models'][point['model']]['sha256']:
        raise ValueError('benchmark alias is not the frozen model')
    if digest(output/'benchmark-raw.joblib') != expected['files']['benchmark-raw.joblib']['sha256']:
        raise ValueError('benchmark workload changed')
    b.benchmark(alias,prepared,output,expected,threshold=point['threshold'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('evaluate','benchmark','benchmark-worker','verify-kit'))
    parser.add_argument('--prepared',type=Path)
    parser.add_argument('--data',type=Path)
    parser.add_argument('--archive',type=Path,default=ROOT/'repro/sentinel-final-benchmark-kit.tar.xz')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--freeze-commit')
    parser.add_argument('--all',action='store_true')
    parser.add_argument('--model');parser.add_argument('--point')
    args=parser.parse_args()
    if args.action=='evaluate':
        if not args.prepared or not args.data or not args.freeze_commit:
            parser.error('evaluate requires --prepared, --data and --freeze-commit')
        # Match the preregistered inference environment, with no fitting or GPU.
        b.setup_worker()
        with threadpool_limits(limits=1):evaluate(args.prepared,args.data,args.archive,args.output,args.freeze_commit)
    elif args.action=='benchmark':benchmark(args.archive,args.output,args.all)
    elif args.action=='verify-kit':unpack(args.archive,args.output);print('Archive/payload verified; no joblib loaded')
    else:
        b.setup_worker()
        with threadpool_limits(limits=1):benchmark_worker(args.prepared,args.output,args.model,args.point)


if __name__=='__main__':
    main()
