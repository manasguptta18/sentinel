"""Freeze predeclared grouped evaluation and deterministic training sampling."""
import argparse
from collections import Counter
import csv
import hashlib
import heapq
import json
from pathlib import Path

from common import FEATURES, sha256, write_json
from split import plan, PARTITIONS


def validate(dataset, protocol):
    dataset = Path(dataset)
    if protocol['schema'] != 'sentinel.evaluation-protocol.v1':
        raise ValueError('unsupported evaluation protocol')
    quality = json.loads((dataset.parent / 'quality.json').read_text())
    manifest = json.loads((dataset.parent / 'manifest.json').read_text())
    if quality['origin'] != 'public-real' or manifest['origin'] != 'public-real':
        raise ValueError('real provenance required')
    if protocol['dataset_sha256'] != sha256(dataset) or quality['dataset_sha256'] != sha256(dataset):
        raise ValueError('dataset differs from frozen protocol or audit')
    if quality['manifest_sha256'] != sha256(dataset.parent / 'manifest.json'):
        raise ValueError('manifest differs from audit')
    if protocol['quality_sha256'] != sha256(dataset.parent / 'quality.json'):
        raise ValueError('quality report differs from frozen protocol')
    if protocol['features'] != list(FEATURES) or protocol['seed'] != 42 or protocol['threshold'] != 'estimator predict defaults' or protocol['minimum_class_windows'] != 20:
        raise ValueError('feature, seed, threshold or support policy differs from contract')
    groups = plan(dataset, 1)['components']
    if 'components' in protocol and protocol['components'] != groups:
        raise ValueError('frozen components differ from audited groups')
    assignment = protocol['assignments']
    if set(assignment) != set(groups) or set(assignment.values()) != set(PARTITIONS):
        raise ValueError('all sessions must have valid three-way assignments')
    observed = {}
    counts = {p: Counter() for p in PARTITIONS}
    with dataset.open() as source:
        for row in csv.DictReader(source):
            sid = row['session']; group = groups[sid]; part = assignment[sid]
            if group in observed and observed[group] != part:
                raise ValueError('device/session/capture/digest component leaks across partitions')
            observed[group] = part
            if row['label'] not in ('0', '1'):
                raise ValueError('invalid binary label')
            counts[part][row['label']] += 1
    if any(counts[p][c] < protocol['minimum_class_windows'] for p in PARTITIONS for c in ('0','1')):
        raise ValueError('insufficient class support in frozen partitions')
    if not 1 <= protocol['training_cap'] <= 200000:
        raise ValueError('training cap must be 1..200000')
    if protocol['selection'] != 'validation equal-group macro-F1; tie Eco then Dummy, LogisticRegression, DecisionTree, RandomForest':
        raise ValueError('unknown selection rule')
    if protocol['sampling'] != 'training-only lowest SHA256(row_id|42), equal quotas by independent group and class':
        raise ValueError('unknown sampling rule')
    return groups, counts


def sample(dataset, protocol, groups):
    """Two streaming passes, O(cap) retained IDs, no validation/test sampling."""
    strata = Counter()
    with open(dataset) as source:
        for row in csv.DictReader(source):
            if protocol['assignments'][row['session']] == 'train':
                strata[(groups[row['session']], row['label'])] += 1
    quota = protocol['training_cap'] // len(strata)
    if quota == 0:
        raise ValueError('training cap cannot represent every group/class stratum')
    heaps = {s: [] for s in strata}
    with open(dataset) as source:
        for row in csv.DictReader(source):
            if protocol['assignments'][row['session']] != 'train':
                continue
            key = (groups[row['session']], row['label'])
            score = int(hashlib.sha256((row['row_id']+'|42').encode()).hexdigest(),16)
            item = (-score,row['row_id'])
            heap = heaps[key]
            if len(heap) < quota:
                heapq.heappush(heap,item)
            elif item > heap[0]:
                heapq.heapreplace(heap,item)
    selected_classes = Counter()
    for (_, label), heap in heaps.items():
        selected_classes[label] += len(heap)
    if any(selected_classes[label] < protocol['minimum_class_windows'] for label in ('0','1')):
        raise ValueError('sampling cap erases minimum training class support')
    ids = {uid for heap in heaps.values() for _,uid in heap}
    if len(ids) != sum(len(h) for h in heaps.values()):
        raise ValueError('duplicate training row IDs')
    return ids, {'cap': protocol['training_cap'], 'quota_per_group_class': quota,
                 'available': {str(k):v for k,v in sorted(strata.items())},
                 'selected': {str(k):len(v) for k,v in sorted(heaps.items())},
                 'selected_row_ids_sha256': hashlib.sha256('\n'.join(sorted(ids)).encode()).hexdigest()}


def freeze(dataset, assignments, output, cap=200000):
    output = Path(output)
    if output.exists():
        raise ValueError('protocol must be new and immutable')
    protocol = {'schema':'sentinel.evaluation-protocol.v1','dataset_sha256':sha256(dataset),
                'quality_sha256':sha256(Path(dataset).parent/'quality.json'),
                'assignments':assignments, 'minimum_class_windows':20, 'training_cap':cap,
                'sampling':'training-only lowest SHA256(row_id|42), equal quotas by independent group and class',
                'selection':'validation equal-group macro-F1; tie Eco then Dummy, LogisticRegression, DecisionTree, RandomForest',
                'threshold':'estimator predict defaults', 'seed':42, 'test_policy':'one final predeclared comparison after selection is written',
                'features':list(FEATURES)}
    groups, counts = validate(dataset,protocol)
    protocol['components'] = groups
    protocol['partition_classes'] = {p:dict(c) for p,c in counts.items()}
    write_json(output,protocol)
    return protocol


def main():
    p=argparse.ArgumentParser()
    for name in ('dataset','assignments','output'):p.add_argument('--'+name,required=True)
    p.add_argument('--training-cap',type=int,default=200000)
    a=p.parse_args(); print(json.dumps(freeze(a.dataset,json.loads(Path(a.assignments).read_text()),a.output,a.training_cap)))


if __name__ == '__main__':main()
