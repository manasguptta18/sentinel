"""Content-addressed per-session processing checkpoints and atomic assembly."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from common import load_manifest, sha256, write_json
from build import build


def seal(folder):
    inventory={str(p.relative_to(folder)):sha256(p) for p in sorted(folder.rglob('*')) if p.is_file() and p.name!='checkpoint.json'}
    with (folder/'checkpoint.json').open('x') as target:
        target.write(json.dumps(inventory,sort_keys=True,indent=2)+'\n')


def verify(folder):
    inventory=json.loads((folder/'checkpoint.json').read_text())
    actual={str(p.relative_to(folder)) for p in folder.rglob('*') if p.is_file() and p.name!='checkpoint.json'}
    if set(inventory)!=actual or any(sha256(folder/name)!=digest for name,digest in inventory.items()):
        raise ValueError('session checkpoint artifact integrity failure')


def construct(manifest_path, engine, output, cache, session_timeout=120):
    manifest_path = Path(manifest_path).resolve()
    original = json.loads(manifest_path.read_text())
    checked = load_manifest(manifest_path)
    output, cache = Path(output), Path(cache)
    if output.exists():
        raise ValueError("output directory must be new")
    cache.mkdir(parents=True, exist_ok=True)
    code_digest = hashlib.sha256(''.join(sha256(p) for p in [Path(__file__).parent / name for name in ('common.py', 'labels.py', 'build.py')]).encode()).hexdigest()
    completed = []
    for session, resolved in zip(original['sessions'], checked['sessions']):
        one = {**original, 'sessions': [session]}
        portable = json.loads(json.dumps(one))
        for kind in ('pcap', 'labels'):
            portable['sessions'][0][kind]['path'] = resolved[kind]['resolved_path']
        token = hashlib.sha256(json.dumps([one, sha256(engine), code_digest], sort_keys=True).encode()).hexdigest()
        folder = cache / token
        frozen = cache / (token + '.manifest.json')
        if not frozen.exists():
            write_json(frozen, portable)
        if not folder.exists():
            build(frozen, engine, folder, session_timeout, progress=True)
            seal(folder)
        verify(folder)
        if json.loads((folder / "manifest.json").read_text()) != portable:
            raise ValueError("session checkpoint manifest differs from current inputs")
        q = json.loads((folder / 'quality.json').read_text())
        if q['dataset_sha256'] != sha256(folder / 'dataset.csv') or q['engine_sha256'] != sha256(engine):
            raise ValueError("completed session cache failed integrity check")
        print(json.dumps({'checkpoint': session['id'], 'cache': str(folder), 'classes': q['accepted_classes']}), flush=True)
        completed.append((folder, q))
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.sentinel-assemble-', dir=output.parent))
    try:
        classes = Counter()
        quality = {k: v for k, v in completed[0][1].items() if k not in ('sessions', 'accepted_classes', 'dataset_sha256', 'manifest_sha256')}
        quality.update(sessions={}, processing_code_sha256=code_digest, audit_layout='per-session audit.sqlite')
        with (stage / 'dataset.csv').open('w', newline='') as target:
            writer = csv.writer(target, lineterminator='\n')
            for i, (folder, q) in enumerate(completed):
                with (folder / 'dataset.csv').open() as source:
                    reader = csv.reader(source)
                    header = next(reader)
                    if i == 0:
                        writer.writerow(header)
                    for row in reader:
                        writer.writerow(row)
                quality['sessions'].update(q['sessions'])
                classes.update(q['accepted_classes'])
                shutil.copytree(folder, stage / f'session-{i:03d}')
        write_json(stage / 'manifest.json', original)
        quality.update(accepted_classes=dict(sorted(classes.items())), dataset_sha256=sha256(stage / 'dataset.csv'), manifest_sha256=sha256(stage / 'manifest.json'))
        write_json(stage / 'quality.json', quality)
        stage.rename(output)
        return quality
    except BaseException:
        shutil.rmtree(stage)
        raise


def main():
    parser = argparse.ArgumentParser()
    for name in ('manifest', 'engine', 'output', 'cache'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--session-timeout', type=int, default=120)
    args = parser.parse_args()
    result = construct(args.manifest, args.engine, args.output, args.cache, args.session_timeout)
    print(json.dumps({'classes': result['accepted_classes'], 'dataset_sha256': result['dataset_sha256']}))


if __name__ == '__main__':
    main()
