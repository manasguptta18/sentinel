"""Own-schema pilot plumbing tests; no training or detection claims."""
import csv
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/dataset'))
import build
import common
import bridge_v2_pilot as pilot

ENGINE = Path(sys.argv[1]).resolve()
ENABLED = sys.argv[2] == 'ON'
sys.argv = sys.argv[:1]


@unittest.skipUnless(ENABLED, 'classic-PCAP adapter requires libpcap')
class Pilot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        packet = bytes.fromhex('00000000000000000000000008004500001c00000000401100000a0000010a00000204d2003500080000')
        capture = bytearray(struct.pack('<IHHIIII', 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for timestamp in (0, 1_100_000_000, 1_200_000_000, 2_100_000_000, 3_200_000_000):
            sec, nano = divmod(timestamp, 1_000_000_000)
            capture.extend(struct.pack('<IIII', sec, nano, len(packet), len(packet)) + packet)
        (self.root/'capture.pcap').write_bytes(capture)
        sessions = []
        for sid, label in (('normal', 'Benign'), ('attack', 'Malicious'), ('unknown', 'Unknown')):
            source = self.root / (sid+'.log')
            source.write_text('#separator \\x09\n#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto duration label detailed-label missed_bytes\n'
                              f'0 C1 10.0.0.1 1234 10.0.0.2 53 udp 3.2 {label} - 0\n')
            sessions.append({'id': sid, 'device_group': sid, 'capture_group': sid,
                             'clock_offset_ns': 0, 'tolerance_ns': 0,
                             'pcap': {'path': 'capture.pcap', 'sha256': common.sha256(self.root/'capture.pcap')},
                             'labels': {'path': source.name, 'sha256': common.sha256(source)}})
        # Reused synthetic bytes intentionally test session-isolated labels, not independent real data.
        self.manifest = self.root/'manifest.json'
        common.write_json(self.manifest, {'schema':'sentinel.dataset-manifest.v1', 'origin':'synthetic', 'sessions':sessions})
        self.legacy = self.root/'legacy'
        build.build(self.manifest, str(ENGINE), self.legacy, session_timeout=15)

    def run_bridge(self, output='full'):
        return pilot.bridge(self.manifest, self.legacy, ENGINE, self.root/output, seconds=30)

    def test_exact_projection_labels_quarantine_and_reproducibility(self):
        report = self.run_bridge()
        repeated = self.run_bridge('repeat')
        self.assertEqual(report['dataset_sha256'], repeated['dataset_sha256'])
        self.assertEqual(report['accepted_classes'], {'0':2, '1':2})
        self.assertFalse(report['models_trained'])
        self.assertEqual(report['origin'], 'synthetic')
        self.assertNotIn('accepted', report['sessions']['unknown']['windows'])
        self.assertTrue(all(s['exact_projection_and_membership'] for s in report['sessions'].values()))
        with (self.root/'full/dataset.csv').open() as stream:
            reader = csv.DictReader(stream)
            self.assertEqual(tuple(reader.fieldnames), (*pilot.META, *pilot.NAMES))
            rows = list(reader)
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertEqual(row['ip_version'], '4')
            self.assertEqual(row['packets_a'], row['packets'])
            self.assertEqual(row['packets_b'], '0')
            self.assertTrue(all(row[name]=='0' for name in pilot.NAMES[19:]))
        with self.assertRaisesRegex(ValueError, 'output must be new'):
            self.run_bridge()

    def test_reject_changed_trusted_dataset(self):
        with (self.legacy/'dataset.csv').open('a') as stream:
            stream.write('tampered\n')
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            self.run_bridge()
        self.assertFalse((self.root/'full').exists())

    def test_reject_changed_packet_membership_and_clean_partial_output(self):
        path = self.legacy/'session-000/packets.csv'
        path.write_text(path.read_text().replace('1100000000', '1100000001'))
        with self.assertRaisesRegex(ValueError, 'packet membership changed'):
            self.run_bridge()
        self.assertFalse((self.root/'full').exists())
        self.assertFalse(list(self.root.glob('.sentinel-v2-pilot-*')))

    def test_reject_manifest_and_limits(self):
        manifest = json.loads(self.manifest.read_text())
        manifest['sessions'][0]['device_group'] = 'changed'
        common.write_json(self.manifest, manifest)
        with self.assertRaisesRegex(ValueError, 'manifest differs'):
            self.run_bridge()
        with self.assertRaisesRegex(ValueError, 'deadline'):
            pilot.bridge(self.manifest, self.legacy, ENGINE, self.root/'full', seconds=301)
        manifest['sessions'] *= 2
        common.write_json(self.manifest, manifest)
        with self.assertRaisesRegex(ValueError, 'limited to'):
            self.run_bridge()


class Contract(unittest.TestCase):
    def test_legacy_prefix_and_catalogue(self):
        self.assertEqual(pilot.NAMES[:10], common.FEATURES)
        self.assertEqual(len(pilot.NAMES), 28)
        self.assertEqual(len(set(pilot.IDS)), 28)


if __name__ == '__main__':
    unittest.main(verbosity=2)
