"""Synthetic correctness fixtures. These tests provide no real detection evidence."""
import csv
from decimal import localcontext
import importlib.util
import io
import lzma
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/dataset"))
import common
import labels
import build as pipeline
import split
import train
import acquire

ENGINE = sys.argv[1] if len(sys.argv) > 1 else None
ENABLED = len(sys.argv) > 2 and sys.argv[2] == "ON"
sys.argv = [sys.argv[0]]

FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto duration label detailed-label missed_bytes"


def log_row(start="0.000000", duration="3.200000", label="Benign", uid="C1", port=1234, missed=0):
    return f"{start} {uid} 10.0.0.1 {port} 10.0.0.2 53 udp {duration} {label} - {missed}\n"


def zeek(path, rows):
    path.write_text("#separator \\x09\n#fields " + FIELDS + "\n" + "".join(rows))


def wire(reverse=False):
    frame = bytearray.fromhex(
        "0000000000000000000000000800"
        "4500001c00000000401100000a0000010a000002"
        "04d2003500080000")
    if reverse:
        frame[26:30], frame[30:34] = frame[30:34], frame[26:30]
        frame[34:36], frame[36:38] = frame[36:38], frame[34:36]
    return frame


def pcap(path, late=False):
    times = [0, 1_100_000_000, 1_200_000_000, 2_100_000_000, 3_200_000_000]
    if late:
        times.append(1_150_000_000)
    data = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    for index, time in enumerate(times):
        packet = wire(index == 2)
        sec, fraction = divmod(time, 1_000_000_000)
        data += struct.pack("<IIII", sec, fraction, len(packet), len(packet)) + packet
    path.write_bytes(data)


def session(root, sid, rows=None, late=False):
    capture, label_file = root / f"{sid}.pcap", root / f"{sid}.log"
    pcap(capture, late)
    zeek(label_file, rows or [log_row()])
    return {"id": sid, "device_group": sid, "capture_group": sid,
            "clock_offset_ns": 0, "tolerance_ns": 0,
            "pcap": {"path": capture.name, "sha256": common.sha256(capture)},
            "labels": {"path": label_file.name, "sha256": common.sha256(label_file)}}


class LabelAlignment(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.db = sqlite3.connect(":memory:")
        labels.create_tables(self.db)

    def tearDown(self):
        self.db.close()
        self.directory.cleanup()

    def load(self, rows, sid="s"):
        source = self.root / (sid + ".log")
        zeek(source, rows)
        entry = {"id": sid, "labels": {"resolved_path": str(source)}}
        labels.import_labels(self.db, entry)
        return entry

    def lookup(self, entry, time, reverse=False, port=1234):
        original = common.address("10.0.0.1")[1]
        responding = common.address("10.0.0.2")[1]
        if reverse:
            original, responding = responding, original
            ports = (53, port)
        else:
            ports = (port, 53)
        flow = common.key(4, 17, 0, original, ports[0], responding, ports[1])
        return labels.match(self.db, entry, flow, time)[0]

    def test_reverse_and_closed_endpoints(self):
        entry = self.load([log_row()])
        for time in (0, 1_000_000_001, 3_200_000_000):
            self.assertEqual(self.lookup(entry, time, True), "matched")
        self.assertEqual(self.lookup(entry, 3_200_000_001), "unmatched")

    def test_tuple_reuse_conflicts_and_sessions(self):
        entry = self.load([log_row(duration="1"), log_row(start="2", duration="1", uid="C2", label="Malicious")])
        self.assertEqual(self.lookup(entry, 1_500_000_000), "unmatched")
        self.assertEqual(self.lookup(entry, 2_500_000_000), "matched")
        other = self.load([log_row(uid="elsewhere", label="Malicious")], sid="other")
        self.assertEqual(self.lookup(other, 500_000_000), "matched")
        self.assertEqual(self.lookup({"id": "absent"}, 500_000_000), "unmatched")
        overlapping = self.load([log_row(), log_row(uid="C2", label="Malicious")], sid="conflict")
        self.assertEqual(self.lookup(overlapping, 500_000_000), "conflicting")

    def test_ambiguity_null_duration_unknown_label_and_missed_bytes(self):
        same = self.load([log_row(), log_row(uid="duplicate")])
        self.assertEqual(self.lookup(same, 1), "ambiguous")
        missing = self.load([log_row(duration="-")], sid="missing")
        self.assertEqual(self.lookup(missing, 1), "ambiguous")
        unknown = self.load([log_row(label="unknown")], sid="unknown")
        self.assertEqual(self.lookup(unknown, 1), "unknown_label")
        incomplete = self.load([log_row(missed=10)], sid="incomplete")
        self.assertEqual(self.lookup(incomplete, 1), "source_incomplete")

    def test_decimal_precision_and_explicit_clock_offset(self):
        entry = self.load([log_row(start="1.000001", duration="0.000001")])
        self.assertEqual(self.lookup(entry, 1_000_000_999), "unmatched")
        self.assertEqual(self.lookup(entry, 1_000_001_000), "matched")
        self.assertEqual(common.ns("1538478769.600293"), 1538478769600293000)
        entry["tolerance_ns"] = 1
        self.assertEqual(self.lookup(entry, 1_000_000_999), "matched")
        source = self.root / "offset.log"
        zeek(source, [log_row(start="1", duration="1")])
        shifted = {"id": "shifted", "clock_offset_ns": 1_000_000_000, "labels": {"resolved_path": str(source)}}
        labels.import_labels(self.db, shifted)
        self.assertEqual(self.lookup(shifted, 1_500_000_000), "unmatched")
        self.assertEqual(self.lookup(shifted, 2_000_000_000), "matched")
        with self.assertRaises(ValueError):
            common.ns("0.0000000001")
        with self.assertRaises(ValueError):
            common.ns("1538478769.60029300000000000001")
        with self.assertRaises(ValueError):
            common.ns("1e1000000000")
        with localcontext() as context:
            context.prec = 6
            self.assertEqual(common.ns("1538478769.600293"), 1538478769600293000)

    def test_original_evidence_and_invalid_log(self):
        entry = self.load([log_row(label="benign")])
        row = self.db.execute("SELECT original_label,source_line,row_sha256 FROM connections").fetchone()
        self.assertEqual(row[:2], ("benign", 3))
        self.assertEqual(len(row[2]), 64)
        with self.assertRaises(ValueError):
            self.load(["broken row\n"], sid="bad")
        with self.assertRaises(ValueError):
            self.load([log_row(port=-1)], sid="badport")


class Acquisition(unittest.TestCase):
    def test_cached_digest_reuse_and_corruption_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cached"
            path.write_bytes(b"verified")
            artifact = {"url": "https://example.invalid/never-requested",
                        "bytes": 8, "sha256": common.sha256(path)}
            with patch("urllib.request.urlopen", side_effect=AssertionError("cache redownload")):
                acquire.download(artifact, path)
                path.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    acquire.download(artifact, path)

    def test_xz_integrity_expansion_and_framing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = root / "original.pcap"
            pcap(capture)
            compressed = root / "source.xz"
            compressed.write_bytes(lzma.compress(capture.read_bytes()))
            expanded = root / "expanded.pcap"
            acquire.expand(compressed, expanded)
            self.assertEqual(common.sha256(expanded), common.sha256(capture))
            self.assertEqual(acquire.inspect_pcap(expanded)["precision"], "nanoseconds")
            compressed.write_bytes(compressed.read_bytes()[:-8])
            with self.assertRaises((ValueError, lzma.LZMAError)):
                acquire.expand(compressed, root / "incomplete.pcap")
            self.assertFalse((root / "incomplete.pcap").exists())


@unittest.skipUnless(ENABLED, "requires libpcap-enabled C++ reader")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def build(self, rows=None, late=False, suffix="one"):
        entry = session(self.root, "s", rows, late)
        manifest = self.root / "manifest.json"
        common.write_json(manifest, {"schema": "sentinel.dataset-manifest.v1",
                                   "origin": "synthetic-test", "sessions": [entry]})
        destination = self.root / suffix
        report = pipeline.build(manifest, ENGINE, destination)
        return destination, report

    def test_exact_cpp_features_reproducibility_and_provenance(self):
        destination, quality = self.build()
        with (destination / "dataset.csv").open() as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["packets"], "2")
        self.assertEqual(rows[0]["span_ms"], "100")
        self.assertEqual(quality["sessions"]["s"]["packets"], {"matched": 5})
        self.assertTrue(quality["sessions"]["s"]["exact_start_anchors"])
        again, _ = self.build(suffix="again")
        for name in ("dataset.csv", "quality.json", "session-000/features.csv",
                     "session-000/coverage.jsonl", "session-000/packets.csv"):
            self.assertEqual((destination / name).read_bytes(), (again / name).read_bytes())
        db = sqlite3.connect(destination / "audit.sqlite")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM events WHERE uid='C1'").fetchone()[0], 5)
        db.close()
        result = split.plan(destination / "dataset.csv", 1)
        self.assertEqual(result["status"], "blocked")
        common.write_json(destination / "splits.json", result)
        self.assertEqual(train.experiment(destination / "dataset.csv", destination / "splits.json")["status"], "blocked")

    def test_retroactive_coverage(self):
        _, quality = self.build(late=True)
        self.assertEqual(quality["sessions"]["s"]["source_counters"]["late"], 1)
        self.assertEqual(quality["sessions"]["s"]["windows"], {"accepted": 1, "incomplete": 3})

    def test_mixed_and_unmatched_windows(self):
        _, quality = self.build([log_row(duration="1.15"), log_row(start="1.16", duration="3", uid="C2", label="Malicious")])
        self.assertEqual(quality["sessions"]["s"]["windows"].get("mixed"), 1)
        other, q2 = self.build([log_row(port=4000)], suffix="unmatched")
        self.assertEqual(q2["accepted_classes"], {})
        self.assertEqual(q2["sessions"]["s"]["packets"]["unmatched"], 5)

    def test_conflicts_unknown_labels_and_source_gaps(self):
        _, conflict = self.build([log_row(), log_row(uid="C2", label="Malicious")], suffix="conflict")
        self.assertEqual(conflict["accepted_classes"], {})
        self.assertEqual(conflict["sessions"]["s"]["windows"]["conflicting"], 2)
        _, unknown = self.build([log_row(label="other")], suffix="unknown")
        self.assertEqual(unknown["accepted_classes"], {})
        self.assertEqual(unknown["sessions"]["s"]["windows"]["unknown_label"], 2)
        _, missing = self.build([log_row(missed=1)], suffix="missing")
        self.assertEqual(missing["accepted_classes"], {})
        self.assertEqual(missing["sessions"]["s"]["windows"]["source_incomplete"], 2)

    def test_profile_mismatch_aborts_generation(self):
        original = subprocess.run
        def corrupt_profile(*args, **kwargs):
            result = original(*args, **kwargs)
            path = Path(kwargs["stderr"].name)
            entries = [json.loads(line) for line in path.read_text().splitlines()]
            entries[0]["window_ns"] = 2_000_000_000
            path.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
            return result
        with patch.object(pipeline.subprocess, "run", side_effect=corrupt_profile):
            with self.assertRaisesRegex(ValueError, "unsupported/incomplete"):
                self.build()
        self.assertFalse((self.root / "one").exists())

    def test_checksum_guard_and_events_exclusive_creation(self):
        entry = session(self.root, "s")
        manifest = self.root / "manifest.json"
        common.write_json(manifest, {"schema": "sentinel.dataset-manifest.v1", "sessions": [entry]})
        (self.root / "s.log").write_text("tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            common.load_manifest(manifest)
        events = self.root / "already.csv"
        events.write_text("preserve me")
        result = subprocess.run([ENGINE, "--offline", str(self.root / "s.pcap"), "--packet-events", str(events)],
                                capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(events.read_text(), "preserve me")


class Grouping(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def dataset(self, entries):
        sessions = [{"id": sid, "device_group": device, "capture_group": capture,
                     "pcap": {"sha256": digest}} for sid, device, capture, digest in entries]
        common.write_json(self.root / "manifest.json", {"origin": "synthetic-test", "sessions": sessions})
        path = self.root / "dataset.csv"
        with path.open("w", newline="") as destination:
            writer = csv.DictWriter(destination, fieldnames=["session", "label"])
            writer.writeheader()
            for session in sessions:
                for label in (0, 1):
                    writer.writerow({"session": session["id"], "label": label})
        return path

    def test_independent_partitions(self):
        path = self.dataset([(str(i), str(i), str(i), str(i)) for i in range(3)])
        result = split.plan(path, 1)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(set(result["assignments"].values()), set(split.PARTITIONS))
        self.assertEqual(result, split.plan(path, 1))
        self.assertEqual(split.plan(path, 20)["status"], "blocked")

    def test_transitive_device_capture_and_duplicate_leakage(self):
        path = self.dataset([("a", "same", "a", "a"), ("b", "same", "b", "b"),
                             ("c", "c", "b", "c"), ("d", "d", "d", "c")])
        result = split.plan(path, 1)
        self.assertEqual(len(set(result["components"].values())), 1)
        self.assertEqual(result["status"], "blocked")

    def test_frozen_split_and_predictor_whitelist(self):
        # Fake provenance exercises file-contract validation with model fitting mocked.
        # It is not a real-data experiment and produces no performance measurements.
        path = self.dataset([(str(i), str(i), str(i), str(i)) for i in range(3)])
        manifest = json.loads((self.root / "manifest.json").read_text())
        manifest["origin"] = "public-real"
        common.write_json(self.root / "manifest.json", manifest)
        with path.open("w", newline="") as destination:
            writer = csv.writer(destination)
            writer.writerow(["row_id", "session", "label", "ip_address", *common.FEATURES])
            for sid in ("0", "1", "2"):
                for label in (0, 1):
                    writer.writerow([sid + str(label), sid, label, "not-a-numeric-predictor",
                                     17, 2, 56, 28, 28, 28, 100, 100, 0.5, 1])
        common.write_json(self.root / "quality.json", {
            "dataset_sha256": common.sha256(path), "origin": "public-real",
            "manifest_sha256": common.sha256(self.root / "manifest.json")})
        frozen = split.plan(path, 1)
        split_path = self.root / "splits.json"
        common.write_json(split_path, frozen)
        with patch.object(train, "evaluate_models", return_value={"contract_checked": True}) as mocked:
            result = train.experiment(path, split_path)
            self.assertEqual(result["status"], "evaluated")
            partitions = mocked.call_args.args[0]
            for matrix, labels in partitions.values():
                self.assertEqual(len(matrix), 2)
                self.assertEqual(len(matrix[0]), 10)
                self.assertEqual(set(labels), {0, 1})
        frozen["assignments"]["0"] = "train" if frozen["assignments"]["0"] != "train" else "test"
        common.write_json(split_path, frozen)
        with self.assertRaisesRegex(ValueError, "frozen"):
            train.experiment(path, split_path)


@unittest.skipUnless(importlib.util.find_spec("sklearn"), "optional feasibility dependencies unavailable")
class EstimatorSmoke(unittest.TestCase):
    def test_all_estimators_both_feature_tiers_and_metric_contract(self):
        # Synthetic execution test only. No scientific performance assertion is made.
        x = [[6 if i % 2 else 17, i + 1, 100 + i, 28, 60, 40, i, i / 2, 0.1, 1] for i in range(12)]
        y = [i % 2 for i in range(12)]
        result = train.evaluate_models({name: (x, y) for name in split.PARTITIONS})
        json.dumps(result, allow_nan=False)
        self.assertEqual(set(result["experiments"]), {"Eco", "Precision"})
        self.assertEqual(tuple(result["experiments"]["Eco"]["features"]), common.ECO)
        for tier in result["experiments"].values():
            self.assertEqual(len(tier["models"]), 4)
            for model in tier["models"].values():
                metrics = model["test"]
                self.assertEqual(metrics["class_support"], {"0": 6, "1": 6})
                self.assertEqual(sum(map(sum, metrics["confusion_matrix"])), 12)
                self.assertTrue(0 <= metrics["pr_auc_ap"] <= 1)
                self.assertTrue(0 <= metrics["false_positive_rate"] <= 1)


if __name__ == "__main__":
    unittest.main()
