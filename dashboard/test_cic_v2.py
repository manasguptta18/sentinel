"""Native-model dashboard regression; only development examples are used."""
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from .cic_v2_server import EXAMPLES, Native, ROOT, Server, validate

BUILD = Path(os.environ.get('SENTINEL_CSV_BUILD', ROOT / 'build-csv'))


class CICTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        binary = BUILD / "sentinel-cic-v2-predict"
        if not binary.exists():
            raise unittest.SkipTest("build the optional v2 predictor first")
        cls.server = Server(("127.0.0.1", 0), Native(binary), None)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def request(self, path, data=None, headers=None):
        encoded = None if data is None else json.dumps(data).encode()
        req = urllib.request.Request(self.url + path, encoded, headers or ({} if encoded is None else {"Content-Type": "application/json"}))
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def test_native_predictions_match_permitted_development_examples(self):
        for example in EXAMPLES:
            with self.subTest(example=example["id"]):
                status, body = self.request("/api/predict", {"features": example["features"]})
                self.assertEqual(status, 200)
                result = json.loads(body)
                self.assertAlmostEqual(result["probability"], example["expected_score"], places=12)
                self.assertEqual(result["model"], "sentinel.cic.known-family.v2.tree_pruned")

    def test_schema_and_measured_status(self):
        status, body = self.request("/api/meta")
        self.assertEqual(status, 200)
        meta = json.loads(body)
        self.assertEqual(len(meta["fields"]), 9)
        self.assertEqual(meta["benchmark"]["workload"]["total_scores"], 65536)
        self.assertIsNone(meta["shadow_summary"])
        for route in ("/", "/manual", "/app.js", "/cic-v2.css"):
            self.assertEqual(self.request(route)[0], 200)

    def test_operator_supplied_capture_summary_is_displayable(self):
        self.server.summary = {"type": "shadow_summary", "records": 3856, "rows": 125,
                               "peak_flows": 24, "reported_lost": 0, "coverage_lost": False,
                               "unknown": {"incomplete": 2}}
        try:
            status, body = self.request("/api/meta")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["shadow_summary"]["unknown"]["incomplete"], 2)
        finally:
            self.server.summary = None

    def test_inconsistent_values_and_cross_origin_rejected(self):
        wrong = dict(EXAMPLES[0]["features"])
        wrong["payload_mean"] += 10
        self.assertEqual(self.request("/api/predict", {"features": wrong})[0], 400)
        self.assertEqual(self.request("/api/predict", {"features": EXAMPLES[0]["features"]},
                                      {"Content-Type": "application/json", "Origin": "https://example.com"})[0], 403)
        self.assertEqual(self.request("/missing")[0], 404)

    def test_local_validator_rejects_missing_fields(self):
        with self.assertRaises(ValueError):
            validate({"packets": 3})


if __name__ == "__main__":
    unittest.main()
