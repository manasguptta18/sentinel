"""End-to-end checks for the bounded passive rule sensor using classic PCAP fixtures."""
import ipaddress
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SENSOR = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
sys.argv = sys.argv[:1]


def frame(version, protocol, source, destination, port=80, flags=0):
    if protocol == 6:
        transport = struct.pack("!HHIIHHHH", 12345, port, 1, 0, (5 << 12) | flags, 2048, 0, 0)
    elif protocol == 17:
        transport = struct.pack("!HHHH", 12345, port, 8, 0)
    else:
        transport = b"\x08\x00\x00\x00"
    if version == 4:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 1, 0, 64,
                         protocol, 0, ipaddress.ip_address(source).packed,
                         ipaddress.ip_address(destination).packed)
        ethernet = b"\x00" * 12 + b"\x08\x00"
    else:
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(transport), protocol, 64,
                         ipaddress.ip_address(source).packed,
                         ipaddress.ip_address(destination).packed)
        ethernet = b"\x00" * 12 + b"\x86\xdd"
    return ethernet + ip + transport


def pcap(path, records, *, partial=False):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for second, packet in records:
            out.write(struct.pack("<IIII", second, 0, len(packet), len(packet)))
            out.write(packet)
        if partial:
            out.write(b"\x00")


class RealtimeTests(unittest.TestCase):
    def run_sensor(self, records, *args, partial=False):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "fixture.pcap"
            pcap(source, records, partial=partial)
            result = subprocess.run([str(SENSOR), "--offline", str(source), *args],
                                    text=True, capture_output=True, timeout=20)
        events = [json.loads(line) for line in result.stdout.splitlines()]
        summary = [json.loads(line) for line in result.stderr.splitlines()
                   if line.startswith('{"type":"shadow_summary"')]
        return result, events, summary[0] if summary else None

    def test_ipv4_ipv6_and_all_supported_transports(self):
        records = [(1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", flags=2)),
                   (1700000000, frame(4, 17, "10.0.0.1", "10.0.0.2")),
                   (1700000000, frame(4, 1, "10.0.0.1", "10.0.0.2")),
                   (1700000000, frame(6, 6, "2001:db8::1", "2001:db8::2", flags=2)),
                   (1700000000, frame(6, 17, "2001:db8::1", "2001:db8::2")),
                   (1700000000, frame(6, 58, "2001:db8::1", "2001:db8::2"))]
        result, events, summary = self.run_sensor(records)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [e for e in events if e["type"] == "traffic_prediction"]
        self.assertEqual({(e["ip_version"], e["protocol"]) for e in rows},
                         {(4, "TCP"), (4, "UDP"), (4, "ICMP"), (6, "TCP"), (6, "UDP"), (6, "ICMPv6")})
        self.assertTrue(all(e["classification"] == "normal" and e["confidence"] is None for e in rows))
        self.assertEqual(summary["decoded"], 6)

    def test_scan_and_flood_are_rule_predictions(self):
        scan = [(1700000000, frame(4, 6, "10.0.0.3", "10.0.0.4", port=port, flags=2))
                for port in range(1000, 1012)]
        flood = [(1700000001, frame(6, 17, "2001:db8::3", "2001:db8::4"))] * 200
        result, events, summary = self.run_sensor(scan + flood)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [e for e in events if e["type"] == "traffic_prediction"]
        self.assertEqual({e["rule_id"] for e in rows}, {"port_scan", "udp_flood"})
        self.assertTrue(all(e["method"] == "rule" and e["confidence"] is None for e in rows))
        self.assertEqual(summary["records"], 212)

    def test_exclusions_and_incomplete_input_are_explicit(self):
        arp = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28
        records = [(1700000000, arp), (1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", flags=2))]
        result, _, summary = self.run_sensor(records)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(summary["unknown"]["excluded"], 1)
        self.assertEqual(summary["decoded"], 1)
        result, _, summary = self.run_sensor(records, "--packets", "1")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(summary["input_complete"])
        result, _, summary = self.run_sensor(records, partial=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("partial PCAP record", result.stderr)

    def test_malformed_frame_invalidates_coverage(self):
        bad = b"\x00" * 12 + b"\x08\x00" + b"\x45"
        result, events, summary = self.run_sensor([(1700000000, bad),
            (1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", flags=2))])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(summary["unknown"]["rejected"], 1)
        self.assertTrue(summary["coverage_lost"])
        self.assertEqual(next(e for e in events if e["type"] == "traffic_prediction")["classification"], "unknown")

    def test_port_capacity_and_late_packet_are_unknown(self):
        ports = [(1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", port=p, flags=2))
                 for p in range(1000, 1257)]
        result, events, summary = self.run_sensor(ports)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(summary["unknown"]["port_capacity"], 1)
        self.assertEqual(next(e for e in events if e["type"] == "traffic_prediction")["classification"], "unknown")
        delayed = [(1700000001, frame(4, 17, "10.0.0.1", "10.0.0.2")),
                   (1700000000, frame(4, 17, "10.0.0.1", "10.0.0.2"))]
        result, _, summary = self.run_sensor(delayed)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(summary["unknown"]["late"], 1)

    def test_flow_capacity_is_bounded_and_reported(self):
        records = [(1700000000, frame(4, 17, f"10.1.{i // 256}.{i % 256}", "10.2.0.1"))
                   for i in range(4097)]
        result, _, summary = self.run_sensor(records)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(summary["unknown"]["capacity"], 1)
        self.assertEqual(summary["peak_flows"], 4096)

    def test_offline_packet_observations_preserve_window_values(self):
        records = [(1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", flags=2)),
                   (1700000000, frame(4, 6, "10.0.0.1", "10.0.0.2", flags=16)),
                   (1700000000, frame(6, 58, "2001:db8::1", "2001:db8::2"))]
        ordinary, events, _ = self.run_sensor(records)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "identities.jsonl"
            exported, exported_events, _ = self.run_sensor(records, "--packet-observations", str(path))
            identities = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual(ordinary.returncode, 0)
        self.assertEqual(exported.returncode, 0)
        self.assertEqual(events, exported_events)
        self.assertEqual([row["sequence"] for row in identities], [0, 1, 2])
        self.assertEqual([row["protocol_number"] for row in identities], [6, 6, 58])
        self.assertTrue(all(row["window_start_ns"] == 1700000000000000000 for row in identities))


if __name__ == "__main__":
    unittest.main()
