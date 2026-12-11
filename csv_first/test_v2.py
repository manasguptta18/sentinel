"""Contract checks for the separately grouped known-family development study."""
import unittest
import json
import os
import subprocess
import tempfile
from pathlib import Path

import numpy as np

from .v2_prepare import group, split
from .v2_baseline import sampled_indices
from .data import NAMES
from .test_pipeline import BUILD
from .test_live import pcap


class GroupContract(unittest.TestCase):
    def test_reverse_direction_and_tuple_reuse_stay_together(self):
        a = {"Source IP": "192.0.2.1", "Source Port": "12345",
             "Destination IP": "198.51.100.2", "Destination Port": "443"}
        b = {"Source IP": a["Destination IP"], "Source Port": a["Destination Port"],
             "Destination IP": a["Source IP"], "Destination Port": a["Source Port"]}
        self.assertEqual(group("Tuesday", a), group("Tuesday", b))
        self.assertEqual(split(group("Tuesday", a)), split(group("Tuesday", b)))
        self.assertNotEqual(group("Tuesday", a), group("Wednesday", a))

    def test_bad_endpoint_is_rejected(self):
        with self.assertRaises(ValueError):
            group("Tuesday", {"Source IP": "bad", "Source Port": "1",
                              "Destination IP": "192.0.2.2", "Destination Port": "2"})

    def test_training_sample_takes_complete_groups_and_is_stable(self):
        g = np.asarray([b"a", b"a", b"b", b"b", b"c", b"d", b"d", b"e"], dtype="S16")
        y = np.asarray([0, 0, 0, 0, 1, 1, 1, 1], dtype=np.uint8)
        family = np.asarray([0, 0, 0, 0, 1, 1, 1, 2], dtype=np.uint8)
        first = sampled_indices(y, family, g)
        np.testing.assert_array_equal(first, sampled_indices(y, family, g))
        chosen = set(first.tolist())
        for key in np.unique(g):
            members = set(np.flatnonzero(g == key).tolist())
            self.assertIn(members & chosen, (set(), members))


class NativeShadowContract(unittest.TestCase):
    def test_passive_fixture_uses_exported_tree(self):
        binary = BUILD / "sentinel-cic-v2-live-fixture"
        predictor = BUILD / "sentinel-cic-v2-predict"
        if not binary.exists():
            self.skipTest("optional libpcap fixture not built")
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "safe.pcap"
            capture.write_bytes(pcap())
            env = dict(os.environ, SENTINEL_PCAP_FIXTURE="file", SENTINEL_PCAP_FIXTURE_FILE=str(capture))
            result = subprocess.run([str(binary), "--authorized-interface", "fixture", "--seconds", "1", "--packets", "4"],
                                    env=env, text=True, capture_output=True, timeout=10, check=True)
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual(rows[0]["model"], "sentinel.cic.known-family.v2.tree_pruned")
            prediction = [row for row in rows if row["type"] == "shadow_prediction"]
            self.assertEqual(len(prediction), 1)
            self.assertTrue([row for row in rows if row["type"] == "shadow_progress"])
            self.assertEqual(prediction[0]["endpoint_a"], "10.0.0.1")
            self.assertEqual(prediction[0]["port_a"], 1000)
            sample = Path(folder) / "features.csv"
            sample.write_text(",".join(NAMES) + "\n" + ",".join(format(v, ".17g") for v in prediction[0]["features"]) + "\n")
            direct = subprocess.run([str(predictor), str(sample)], text=True, capture_output=True, timeout=10, check=True)
            probability, label = direct.stdout.splitlines()[1].split(",")
            self.assertEqual(prediction[0]["malicious_probability"], float(probability))
            self.assertEqual(prediction[0]["classification"], "unknown" if int(label) < 0 else "malicious" if int(label) else "normal")
            self.assertFalse(json.loads(result.stderr.splitlines()[-1])["coverage_lost"])

    def test_loss_and_incomplete_are_unknown(self):
        binary = BUILD / "sentinel-cic-v2-shadow"
        if not binary.exists():
            self.skipTest("native v2 shadow not built")
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "safe.pcap"
            capture.write_bytes(pcap())
            lost = subprocess.run([str(binary), "--offline", str(capture), "--reported-loss", "5"],
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(lost.returncode, 2)
            self.assertTrue(json.loads(lost.stderr.splitlines()[-1])["coverage_lost"])
            capture.write_bytes(pcap()[:24 + 3 * (16 + 54)])
            unfinished = subprocess.run([str(binary), "--offline", str(capture)],
                                        text=True, capture_output=True, timeout=10)
            self.assertEqual(unfinished.returncode, 0)
            self.assertNotIn("shadow_prediction", unfinished.stdout)
            self.assertGreater(json.loads(unfinished.stderr.splitlines()[-1])["unknown"]["incomplete"], 0)


if __name__ == "__main__":
    unittest.main()
