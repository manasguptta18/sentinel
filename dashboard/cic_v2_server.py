"""Loopback demonstration of the frozen v2 native TCP-flow classifier."""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import signal
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .live_monitor import LiveMonitor

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
EVIDENCE = ROOT / "docs/research/cicids-csv-first/v2"
EXAMPLES = json.loads((HERE / "cic_v2_examples.json").read_text())
FIELDS = [
    ("duration_s", "Flow duration", "seconds", "Time from first to last observed packet."),
    ("packets", "Packets", "count", "Packets in both directions."),
    ("payload_bytes", "Payload bytes", "bytes", "TCP payload bytes in both directions; excludes IP/TCP headers."),
    ("payload_max", "Largest payload", "bytes", "Largest observed TCP packet payload."),
    ("payload_mean", "Mean payload", "bytes/packet", "Payload bytes divided by packet count."),
    ("mean_gap_s", "Mean packet gap", "seconds", "Duration divided by packet count minus one."),
    ("minority_packet_fraction", "Smaller direction share", "fraction", "Smaller directional packet count divided by total packets."),
    ("payload_bytes_per_s", "Payload rate", "bytes/second", "Payload bytes divided by duration."),
    ("packets_per_s", "Packet rate", "packets/second", "Packets divided by duration."),
]
NAMES = [field[0] for field in FIELDS]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def validate(features):
    if not isinstance(features, dict) or set(features) != set(NAMES):
        raise ValueError("Supply exactly the nine named features")
    values = []
    for name in NAMES:
        number = features[name]
        if type(number) not in (float, int) or not math.isfinite(number) or number < 0 or number > 2**53:
            raise ValueError(name + ": enter a finite nonnegative number")
        values.append(float(number))
    duration, packets, total, maximum, mean, gap, fraction, byte_rate, packet_rate = values
    if not 0 < duration <= 120 or packets < 2 or packets != int(packets) or maximum > 65495 or maximum > total or not 0 < fraction <= 0.5 or total != int(total) or maximum != int(maximum) or (maximum == 0 and total != 0) or (maximum > 0 and total > packets * maximum):
        raise ValueError("Duration, counts, payload maximum or directional share is outside the supported TCP-flow profile")
    def same(actual, expected):
        return math.isclose(actual, expected, rel_tol=1e-8, abs_tol=1e-8)
    if not all((same(mean, total / packets), same(gap, duration / (packets - 1)),
                same(byte_rate, total / duration), same(packet_rate, packets / duration),
                same(fraction * packets, round(fraction * packets)))):
        raise ValueError("Derived fields must agree with the base counts, bytes and duration")
    return values


class Native:
    def __init__(self, binary):
        self.binary = Path(binary).resolve()
        if not self.binary.is_file():
            raise RuntimeError("Build sentinel-cic-v2-predict first")
        receipt = json.loads((EVIDENCE / "EXPORT_V2.json").read_text())
        if hashlib.sha256((ROOT / "csv_first/v2_generated.hpp").read_bytes()).hexdigest() != receipt["header_sha256"]:
            raise RuntimeError("Frozen v2 model header changed")
        # A known development example catches a stale or wrong native executable.
        p = self.predict(EXAMPLES[1]["features"])["probability"]
        if abs(p - EXAMPLES[1]["expected_score"]) > 1e-12:
            raise RuntimeError("Native binary does not match the frozen v2 model")

    def predict(self, features):
        values = validate(features)
        content = io.StringIO()
        writer = csv.writer(content, lineterminator="\n")
        writer.writerow(NAMES)
        writer.writerow([format(x, ".17g") for x in values])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "features.csv"
            path.write_text(content.getvalue())
            begin = time.perf_counter_ns()
            result = subprocess.run([str(self.binary), str(path)], capture_output=True,
                                    text=True, timeout=5)
            elapsed = time.perf_counter_ns() - begin
        if result.returncode:
            raise RuntimeError("Native model rejected the input")
        rows = list(csv.reader(result.stdout.splitlines()))
        if len(rows) != 2 or rows[0] != ["malicious_probability", "prediction"] or len(rows[1]) != 2:
            raise RuntimeError("Unexpected native response")
        probability, classification = float(rows[1][0]), int(rows[1][1])
        if not 0 <= probability <= 1 or classification not in (-1, 0, 1):
            raise RuntimeError("Invalid native score")
        return {"classification": ("unknown", "normal", "malicious")[classification + 1],
                "probability": probability, "native_process_ms": elapsed / 1e6,
                "threshold": 0.7, "model": "sentinel.cic.known-family.v2.tree_pruned"}


class Server(ThreadingHTTPServer):
    request_queue_size = 8
    daemon_threads = True
    def __init__(self, address, model, summary, live=None):
        self.model, self.summary, self.live = model, summary, live
        self.optimization = json.loads((EVIDENCE / "OPTIMIZATION.json").read_text())
        self.benchmark = json.loads((EVIDENCE / "BENCHMARK_V2.json").read_text())
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "SENTINEL-CIC-V2"
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def log_message(self, *_):
        pass
    def origin_ok(self):
        allowed = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
        return self.headers.get("Host") in allowed and self.headers.get("Origin") in {None, *("http://" + h for h in allowed)}
    def send(self, code, payload, content_type="application/json; charset=utf-8"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, allow_nan=False).encode()
        self.send_response(code)
        for key, value in (("Content-Type", content_type), ("Content-Length", str(len(body))),
                           ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                           ("X-Frame-Options", "DENY"),
                           ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'")):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if not self.origin_ok():
            self.send(403, {"error": "Use the local dashboard origin"})
            return
        if self.path == "/api/meta":
            self.send(200, {"fields": [dict(key=k, name=n, unit=u, description=d) for k, n, u, d in FIELDS],
                            "examples": EXAMPLES, "optimization": self.server.optimization,
                            "benchmark": self.server.benchmark, "shadow_summary": self.server.summary})
            return
        if self.path == "/api/live":
            self.send(200, self.server.live.snapshot() if self.server.live else
                      {"phase": "unavailable", "error": "Configure an authorized interface at launch"})
            return
        if urlsplit(self.path).path == "/api/history":
            query = parse_qs(urlsplit(self.path).query, strict_parsing=True)
            cursor = query.get("after", ["0"])
            if set(query) - {"after"} or len(cursor) != 1 or len(cursor[0]) > 18 or not cursor[0].isdecimal():
                self.send(400, {"error": "Invalid history cursor"})
                return
            self.send(200, self.server.live.history(int(cursor[0])) if self.server.live else
                      {"alerts": [], "sessions": []})
            return
        assets = {"/": ("cic-v2.html", "text/html; charset=utf-8"),
                  "/manual": ("cic-v2.html", "text/html; charset=utf-8"),
                  "/app.js": ("cic-v2.js", "application/javascript; charset=utf-8"),
                  "/styles.css": ("styles.css", "text/css; charset=utf-8"),
                  "/cic-v2.css": ("cic-v2.css", "text/css; charset=utf-8")}
        if self.path not in assets:
            self.send(404, {"error": "Not found"})
            return
        name, kind = assets[self.path]
        self.send(200, (HERE / "static" / name).read_bytes(), kind)
    def do_POST(self):
        if not self.origin_ok():
            self.send(403, {"error": "Cross-origin request blocked"})
            return
        if self.path in ("/api/start", "/api/stop"):
            if not self.server.live:
                self.send(503, {"error": "Launch with --interface to enable monitoring"})
                return
            if self.headers.get("Content-Length") not in (None, "0") or self.headers.get("Transfer-Encoding"):
                self.send(400, {"error": "Start and Stop do not accept a request body"})
                return
            try:
                self.send(200, self.server.live.start() if self.path == "/api/start" else self.server.live.stop())
            except (OSError, RuntimeError, ValueError) as error:
                self.send(409, {"error": str(error)[:200]})
            return
        if self.path != "/api/predict" or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            self.send(404, {"error": "Expected JSON prediction request"})
            return
        try:
            length = self.headers.get("Content-Length", "")
            if not length.isdecimal() or not 0 < int(length) <= 4096 or self.headers.get("Transfer-Encoding"):
                self.send(413, {"error": "Request must contain at most 4 KiB"})
                return
            raw = self.rfile.read(int(length))
            if len(raw) != int(length):
                raise ValueError("Incomplete body")
            data = json.loads(raw.decode(), object_pairs_hook=unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON number")))
            if not isinstance(data, dict) or set(data) != {"features"}:
                raise ValueError("Send only a features object")
            self.send(200, self.server.model.predict(data["features"]))
        except (ValueError, UnicodeError) as error:
            self.send(400, {"error": str(error)})
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.send(503, {"error": "Native inference unavailable; no prediction produced"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--binary", type=Path, default=ROOT / "build-csv/sentinel-cic-v2-predict")
    parser.add_argument("--shadow-summary", type=Path, help="Optional local JSON shadow summary from a recorded or authorized passive run")
    parser.add_argument("--interface", default="auto", help="Automatic active interface by default; explicit authorized interface optional")
    parser.add_argument("--sensor", type=Path, default=Path("/usr/local/libexec/sentinel/sentinel-realtime"))
    parser.add_argument("--manual-only", action="store_true", help="Run the optional offline classifier without capture")
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/sentinel")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be 1024..65535")
    summary = None
    if args.shadow_summary:
        lines = args.shadow_summary.read_text().splitlines()
        matches = [json.loads(line) for line in lines if line.startswith('{"type":"shadow_summary"')]
        if len(matches) != 1:
            parser.error("shadow summary must contain exactly one shadow_summary record")
        summary = matches[0]
    if not args.manual_only and os.geteuid() == 0:
        parser.error("Run the dashboard as your regular user; grant capture capability only to the native sensor")
    live = None if args.manual_only else LiveMonitor(args.sensor, args.interface, args.state_dir)
    def terminate(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    with Server(("127.0.0.1", args.port), Native(args.binary), summary, live) as server:
        print(f"SENTINEL experimental CIC dashboard: http://127.0.0.1:{args.port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if live:
                live.stop()


if __name__ == "__main__":
    main()
