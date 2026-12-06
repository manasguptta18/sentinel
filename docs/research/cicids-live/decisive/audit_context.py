"""Audit only the newly admitted Wednesday context; no model or test evaluation."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cohort'))
from audit import audit

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--cache', type=Path, required=True)
args = parser.parse_args()
source = args.cache / 'context-cohort.jsonl'
rows = [json.loads(line) for line in source.read_text().splitlines()]
result = audit(rows)
result.update(scope='expanded Wednesday only; historical cohorts not recertified here',
              source_admission='source-admission-v2',
              feature_schemas=sorted({r['feature_schema'] for r in rows}),
              input_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
              packet_observations=sum(len(r['packet_offsets']) for r in rows),
              protocol_sha256=hashlib.sha256((Path(__file__).resolve().parents[1] / 'cohort/PROTOCOL.md').read_bytes()).hexdigest())
(args.cache / 'context-AUDIT.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
