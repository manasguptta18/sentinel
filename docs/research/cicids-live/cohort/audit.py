"""Audit admitted native measurements; never fit or evaluate a model."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path

NAMES = ('duration_s', 'packets', 'payload_bytes', 'payload_max', 'payload_mean',
         'mean_gap_s', 'minority_packet_fraction', 'payload_bytes_per_s', 'packets_per_s')


def audit(rows):
    groups = collections.defaultdict(list)
    vectors = collections.defaultdict(list)
    identities = collections.Counter()
    annotations = collections.Counter()
    for row in rows:
        if row['day'] not in ('Tuesday', 'Wednesday', 'Thursday'):
            raise ValueError('unknown partition')
        values = row['features']
        if len(values) != 9 or not all(math.isfinite(v) for v in values):
            raise ValueError('invalid feature vector')
        if row['malicious'] not in (0, 1) or (row['family'] == 'BENIGN') != (row['malicious'] == 0):
            raise ValueError('label contradiction')
        groups[row['day']].append(row)
        vectors[tuple(values)].append(row)
        # Source day plus original packet offsets identify reused observations.
        identities[(row['day'], tuple(row['packet_offsets']))] += 1
        if 'row_sha256' in row:
            annotations[(row['day'], row['row_sha256'])] += 1
    partitions = {}
    for day in ('Tuesday', 'Wednesday', 'Thursday'):
        part = groups[day]
        partitions[day] = dict(rows=len(part),
                               classes=dict(collections.Counter(str(x['malicious']) for x in part)),
                               families=dict(collections.Counter(x['family'] for x in part)))
    conflicts = sum(len({r['malicious'] for r in v}) > 1 for v in vectors.values())
    overlap = sum(len({r['day'] for r in v}) > 1 for v in vectors.values())
    repeated = sum(n - 1 for n in identities.values())
    repeated_labels = sum(n - 1 for n in annotations.values())
    support = all(partitions[d]['classes'].get(str(c), 0) >= minimum
                  for d, minimum in [('Tuesday', 500), ('Wednesday', 100), ('Thursday', 100)]
                  for c in (0, 1))
    diverse = len({r['family'] for r in groups['Tuesday'] if r['malicious']}) >= 2
    ready = support and diverse and not (conflicts or overlap or repeated or repeated_labels)
    return dict(total_rows=len(rows), partitions=partitions, unique_vectors=len(vectors),
                extra_duplicate_vectors=len(rows) - len(vectors), conflicting_vector_groups=conflicts,
                cross_partition_equal_vectors=overlap, repeated_packet_observations=repeated, reused_source_annotations=repeated_labels,
                class_counts=dict(collections.Counter(str(r['malicious']) for r in rows)),
                training_ready=ready, class_support_pass=support, training_diversity_pass=diverse,
                test_performance_accessed=False, training_started=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, required=True)
    args = parser.parse_args()
    pilot = Path(__file__).resolve().parents[1] / 'hf-pilot/feature-witnesses.jsonl'
    source = args.cache / 'cohort.jsonl'
    rows = [json.loads(line) for line in source.read_text().splitlines()]
    for line in pilot.read_text().splitlines():
        r = json.loads(line)
        rows.append(dict(day='Tuesday', tag='original-pilot', family=r['label'],
                         malicious=int(r['label'] != 'BENIGN'),
                         features=[r['features'][n] for n in NAMES],
                         packet_offsets=r['packet_offsets'], row_sha256=r['raw_row_sha256']))
    result = audit(rows)
    result['input_sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (source, pilot)}
    (args.cache / 'AUDIT.json').write_text(json.dumps(result, indent=2) + '\n')
    (args.cache / 'all-admitted.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
