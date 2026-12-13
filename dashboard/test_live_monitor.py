"""Controlled sensor fixtures: never open a capture interface."""
import json
import os
import sys
import stat
import struct
import tempfile
import time
import unittest
import threading
import urllib.error
import urllib.request
from unittest.mock import patch
from pathlib import Path

from .live_monitor import LiveMonitor
from .cic_v2_server import Native, ROOT, Server

BUILD = Path(os.environ.get("SENTINEL_CSV_BUILD", ROOT / "build-csv"))


FAKE = '''import json, signal, sys, time
failed = '--fail' in sys.argv
def emit(stream, item):
    print(json.dumps(item), file=stream, flush=True)
emit(sys.stdout, {"type":"shadow_scope", "experimental":True})
emit(sys.stdout, {"type":"shadow_progress", "records":5,"rows":1,"received":5,"reported_drops":0,"coverage_lost":False})
emit(sys.stdout, {"type":"shadow_prediction", "classification":"malicious", "malicious_probability":0.82,
                  "endpoint_a":"192.0.2.1","port_a":1234,"endpoint_b":"192.0.2.2","port_b":80,
                  "first_us":1,"last_us":2})
if failed:
    emit(sys.stderr, {"type":"shadow_summary", "records":5,"rows":1,"reported_lost":2,"coverage_lost":True})
    sys.exit(2)
def stop(*_):
    emit(sys.stderr, {"type":"shadow_summary", "records":5,"rows":1,"reported_lost":0,"coverage_lost":False})
    sys.exit(0)
signal.signal(signal.SIGINT, stop)
while True: time.sleep(.05)
'''

FAKE_RULE = '''import json, signal, sys, time
def emit(stream, item):
    print(json.dumps(item), file=stream, flush=True)
emit(sys.stdout, {"type":"sensor_scope", "method":"rule", "interface":"eth0"})
emit(sys.stdout, {"type":"shadow_progress", "records":212,"rows":2,"received":212,"reported_drops":0,"coverage_lost":False})
emit(sys.stdout, {"type":"traffic_prediction", "method":"rule", "classification":"normal", "confidence":None,
                  "rule_id":"", "window_start_ns":1700000000000000000,"source":"192.0.2.1",
                  "destination":"192.0.2.2","protocol":"TCP","packets":1,"ip_bytes":40})
emit(sys.stdout, {"type":"traffic_prediction", "method":"rule", "classification":"suspicious", "confidence":None,
                  "rule_id":"udp_flood", "window_start_ns":1700000001000000000,"source":"2001:db8::1",
                  "destination":"2001:db8::2","protocol":"UDP","packets":200,"ip_bytes":9600})
def stop(*_):
    emit(sys.stderr, {"type":"shadow_resource","cpu_one_core_percent":1.0,"peak_rss_kib":2048})
    emit(sys.stderr, {"type":"shadow_summary","records":212,"rows":2,"reported_lost":0,
                      "coverage_lost":False,"input_complete":True})
    sys.exit(0)
signal.signal(signal.SIGINT, stop)
while True: time.sleep(.05)
'''


def safe_pcap():
    def frame(flags, reverse=False, seq=10, ack=0):
        packet = bytearray(54)
        packet[12:14] = b"\x08\x00"
        packet[14] = 0x45
        packet[16:18] = (40).to_bytes(2, "big")
        packet[23] = 6
        packet[26:30] = bytes((10, 0, 0, 2 if reverse else 1))
        packet[30:34] = bytes((10, 0, 0, 1 if reverse else 2))
        packet[34:38] = struct.pack("!HH", 80 if reverse else 1000, 1000 if reverse else 80)
        packet[38:46] = struct.pack("!II", seq, ack)
        packet[46:48] = bytes((0x50, flags))
        return packet
    result = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
    for t, packet in ((1, frame(2)), (2, frame(18, True, 30, 11)),
                      (3, frame(16, False, 11, 31)), (10, frame(17, True, 31, 11))):
        result += struct.pack("<4I", 1, t, len(packet), len(packet)) + packet
    return result


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fake = self.root / "fixture.py"
        self.fake.write_text(FAKE)

    def monitor(self):
        return LiveMonitor(self.fake, "fixture0", self.root / "good",
                           command_prefix=[sys.executable, "-u"], seconds=10)

    def test_start_alert_stop_and_bounded_history(self):
        monitor = self.monitor()
        self.addCleanup(monitor.stop)
        self.assertEqual(stat.S_IMODE(monitor.state_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(monitor.db.stat().st_mode), 0o600)
        self.assertEqual(monitor.start()["phase"], "running")
        with self.assertRaises(RuntimeError):
            monitor.start()
        for _ in range(100):
            if monitor.history()["alerts"]:
                break
            time.sleep(.02)
        self.assertEqual(len(monitor.history()["alerts"]), 1)
        self.assertEqual(monitor.history()["alerts"][0]["status"], "provisional")
        self.assertEqual(monitor.stop()["phase"], "complete")
        self.assertEqual(monitor.history()["alerts"][0]["status"], "complete")
        self.assertEqual(monitor.history()["sessions"][0]["records"], 5)
        self.assertEqual(monitor.history(after=999999)["alerts"], [])

    def test_rule_activity_alert_and_automatic_interface(self):
        self.fake.write_text(FAKE_RULE)
        monitor = LiveMonitor(self.fake, "auto", self.root / "rule",
                              command_prefix=[sys.executable, "-u"], seconds=10)
        monitor.start()
        self.addCleanup(monitor.stop)
        for _ in range(100):
            if monitor.history()["alerts"] and len(monitor.snapshot()["recent"]) == 2:
                break
            time.sleep(.02)
        state = monitor.snapshot()
        self.assertEqual(state["interface"], "eth0")
        self.assertEqual([event["classification"] for event in state["recent"]], ["normal", "suspicious"])
        self.assertEqual(state["method"], "rule")
        self.assertEqual(state["class_counts"], {"normal": 1, "suspicious": 1, "unknown": 0})
        self.assertEqual(state["protocol_packets"], {"TCP": 1, "UDP": 200, "ICMP": 0})
        self.assertEqual(monitor.history()["alerts"][0]["rule_id"], "udp_flood")
        self.assertEqual(monitor.stop()["phase"], "complete")
        self.assertEqual(monitor.history()["alerts"][0]["status"], "complete")

    def test_failed_coverage_invalidates_alert(self):
        self.fake.write_text(FAKE.replace("failed = '--fail' in sys.argv", "failed = True"))
        monitor = LiveMonitor(self.fake, "fixture0", self.root / "failed",
                              command_prefix=[sys.executable, "-u"], seconds=10)
        monitor.start()
        self.addCleanup(monitor.stop)
        for _ in range(100):
            if monitor.snapshot()["phase"] == "error":
                break
            time.sleep(.02)
        self.assertEqual(monitor.snapshot()["phase"], "error")
        self.assertEqual(monitor.history()["alerts"][0]["status"], "invalidated")
        self.assertEqual(monitor.history()["sessions"][0]["coverage_lost"], 1)

    def test_rejects_unbounded_or_ambiguous_interface(self):
        for name in ("any", "", "../../x", "a" * 16):
            with self.subTest(name=name), self.assertRaises(ValueError):
                LiveMonitor(self.fake, name, self.root / "rejected", command_prefix=[sys.executable])

    def test_http_start_status_alert_stop_and_origin_guard(self):
        binary = BUILD / "sentinel-cic-v2-predict"
        if not binary.exists():
            self.skipTest("Build native predictor")
        monitor = self.monitor()
        server = Server(("127.0.0.1", 0), Native(binary), None, monitor)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(monitor.stop)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        def request(path, method="GET", headers=None):
            try:
                with urllib.request.urlopen(urllib.request.Request(url + path, method=method,
                                               headers=headers or {}), timeout=5) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read())
        self.assertEqual(request("/api/start", "POST", {"Origin": "http://other.example"})[0], 403)
        self.assertEqual(request("/api/start", "POST")[1]["phase"], "running")
        self.assertEqual(request("/api/start", "POST")[0], 409)
        for _ in range(100):
            if request("/api/history")[1]["alerts"]:
                break
            time.sleep(.02)
        self.assertEqual(request("/api/live")[1]["progress"]["records"], 5)
        self.assertEqual(len(request("/api/history")[1]["alerts"]), 1)
        self.assertEqual(request("/api/history?after=x")[0], 400)
        self.assertEqual(request("/api/history?after=" + "9" * 5000)[0], 400)
        self.assertEqual(request("/api/stop", "POST")[1]["phase"], "complete")
        self.assertEqual(request("/api/history")[1]["alerts"][0]["status"], "complete")

    def test_controller_consumes_actual_native_libpcap_fixture(self):
        binary = BUILD / "sentinel-cic-v2-live-fixture"
        if not binary.exists():
            self.skipTest("Optional native libpcap fixture not built")
        capture = self.root / "safe.pcap"
        capture.write_bytes(safe_pcap())
        monitor = LiveMonitor(binary, "fixture", self.root / "native", seconds=5, packets=4)
        with patch.dict(os.environ, SENTINEL_PCAP_FIXTURE="file", SENTINEL_PCAP_FIXTURE_FILE=str(capture)):
            monitor.start()
        self.addCleanup(monitor.stop)
        for _ in range(100):
            if monitor.snapshot()["phase"] in ("complete", "error"):
                break
            time.sleep(.02)
        state = monitor.snapshot()
        self.assertEqual(state["phase"], "complete", state)
        self.assertEqual(state["summary"]["records"], 4)
        self.assertEqual(state["summary"]["rows"], 1)
        self.assertEqual(state["progress"]["received"], 4)
        self.assertEqual(monitor.history()["alerts"], [])
        self.assertIsNotNone(state["resource"])


if __name__ == "__main__":
    unittest.main()
