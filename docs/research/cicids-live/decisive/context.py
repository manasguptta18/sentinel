"""Verified, bounded loading of the contiguous Wednesday PCAPng range cache."""
import gzip
import hashlib
import json

REVISION = '811c007f08d693a8a8b4226c197c138391806ce6'
SOURCE = 'pcaps/Wednesday-workingHours.pcap'


def load_context(root):
    manifest = json.loads((root / 'Wednesday-context.json').read_text())
    receipts = json.loads((root / 'ranges.json').read_text())
    if manifest['path'] != SOURCE or not manifest['chunks']:
        raise ValueError('wrong or empty source manifest')
    chunks = manifest['chunks']
    if sum(c['bytes'] for c in chunks) > 640 * 1024**2:
        raise ValueError('context load ceiling exceeded')
    pos = manifest['start']
    pieces = []
    for chunk in chunks:
        if chunk['start'] != pos or chunk['bytes'] <= 0 or chunk['bytes'] > 8 * 1024**2:
            raise ValueError('non-contiguous or invalid range')
        name = f"Wednesday-workingHours-{pos}-{chunk['bytes']}.gz"
        matching = [r for r in receipts if r['cache_file'] == name
                    and r['path'] == SOURCE and r['revision'] == REVISION
                    and r['start'] == pos and r['bytes'] == chunk['bytes']]
        if len(matching) != 1:
            raise ValueError('missing/ambiguous range receipt')
        # A bounded read prevents a corrupt gzip expanding beyond the declaration.
        with gzip.open(root / name, 'rb') as source:
            part = source.read(chunk['bytes'] + 1)
        if len(part) != chunk['bytes'] or hashlib.sha256(part).hexdigest() != matching[0]['sha256']:
            raise ValueError('cached range integrity failure')
        pieces.append(part)
        pos += len(part)
    return b''.join(pieces), manifest
