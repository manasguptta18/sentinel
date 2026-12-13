"""Synthetic label-transfer tests against the real one-second C++ sensor."""
import hashlib
import json
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_realtime_iot23 import build_session, flow_identity

SENSOR = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
sys.argv = sys.argv[:1]


def frame():
    packet = bytearray(54)
    packet[12:14] = b"\x08\x00"
    packet[14] = 0x45
    packet[16:18] = (40).to_bytes(2, "big")
    packet[23] = 6
    packet[26:30] = bytes((10, 0, 0, 1))
    packet[30:34] = bytes((10, 0, 0, 2))
    packet[34:38] = struct.pack("!HH", 12345, 80)
    packet[46:48] = bytes((0x50, 0x02))
    return packet


def pcap(path):
    result = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for second in (1700000000, 1700000000, 1700000001):
        packet = frame()
        result += struct.pack("<IIII", second, 0, len(packet), len(packet)) + packet
    path.write_bytes(result)


class LabelTests(unittest.TestCase):
    def test_mixed_window_is_quarantined_and_second_window_admitted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            capture, labels, db, output = (root / "fixture.pcap", root / "labels.log",
                                           root / "audit.sqlite", root / "dataset.csv")
            pcap(capture)
            labels.write_text("synthetic label fixture\n")
            # Build the packet identities with the actual native sensor.
            import subprocess
            observations = root / "obs.jsonl"
            native = subprocess.run([str(SENSOR), "--offline", str(capture),
                                     "--packet-observations", str(observations)],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(native.returncode, 0, native.stderr)
            source = [json.loads(line) for line in observations.read_text().splitlines()]
            self.assertEqual(len(source), 3)
            with sqlite3.connect(db) as connection:
                connection.execute("CREATE TABLE events (sequence INTEGER, timestamp_ns INTEGER, status TEXT, label INTEGER, flow TEXT)")
                for observation, label in zip(source, (0, 1, 0)):
                    connection.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                                       (observation["sequence"], observation["timestamp_ns"],
                                        "matched", label, json.dumps(flow_identity(observation))))
            digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
            receipt = {"capture_sha256": digest(capture), "labels_sha256": digest(labels)}
            result = build_session("synthetic", capture, labels, db, SENSOR, receipt, output)
            self.assertEqual(result["window_status"].get("mixed_labels"), 1)
            self.assertEqual(result["window_status"].get("accepted_0"), 1)
            self.assertEqual(len(output.read_text().splitlines()), 1)

    def test_changed_capture_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            capture, labels = root / "fixture.pcap", root / "labels.log"
            pcap(capture)
            labels.write_text("labels")
            with self.assertRaisesRegex(ValueError, "capture hash"):
                build_session("synthetic", capture, labels, root / "missing.sqlite", SENSOR,
                              {"capture_sha256": "0" * 64, "labels_sha256": "0" * 64},
                              root / "output.csv")


if __name__ == "__main__":
    unittest.main()
