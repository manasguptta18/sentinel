"""Bounded local controller for native rule and preserved CIC shadow sensors."""
import json
import os
import signal
import sqlite3
import subprocess
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from pathlib import Path


class LiveMonitor:
    def __init__(self, sensor, interface, state_dir, *, seconds=300, packets=100000,
                 flow_capacity=4096, command_prefix=None):
        if not interface or interface == "any" or len(interface) > 15 or not all(
                c.isascii() and (c.isalnum() or c in "_.:-") for c in interface):
            raise ValueError("Choose one authorized Ethernet interface")
        self.sensor = Path(sensor).resolve()
        if not self.sensor.is_file():
            raise FileNotFoundError("Install or build the configured native sensor first")
        if not 1 <= seconds <= 300 or not 1 <= packets <= 10000000 or not 1 <= flow_capacity <= 65536:
            raise ValueError("Sensor limits are outside the native bounds")
        self.interface, self.seconds, self.packets, self.flow_capacity = interface, seconds, packets, flow_capacity
        self.realtime = interface == "auto"
        self.actual_interface = None
        self.recent = deque(maxlen=100)
        self.class_counts = {"normal": 0, "suspicious": 0, "unknown": 0}
        self.protocol_packets = {"TCP": 0, "UDP": 0, "ICMP": 0}
        self.command_prefix = list(command_prefix or [])
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self.db = self.state_dir / "history.sqlite3"
        self.lock = threading.RLock()
        self.process = None
        self.thread = None
        self.session_id = None
        self.phase = "idle"
        self.error = None
        self.summary = None
        self.resource = None
        self.progress = {"records": 0, "rows": 0, "received": 0, "reported_drops": 0,
                         "coverage_lost": False}
        self.alert_count = 0
        self.started = None
        self.last_cpu = None
        self.cpu_percent = 0.0
        self.rss_kib = 0
        self._init_db()

    @contextmanager
    def _database(self):
        connection = sqlite3.connect(self.db, timeout=5)
        connection.execute("PRAGMA busy_timeout=5000")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _init_db(self):
        with self._database() as db:
            db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, started REAL NOT NULL, "
                       "ended REAL, interface TEXT NOT NULL, state TEXT NOT NULL, error TEXT, "
                       "records INTEGER NOT NULL DEFAULT 0, rows INTEGER NOT NULL DEFAULT 0, "
                       "reported_drops INTEGER NOT NULL DEFAULT 0, coverage_lost INTEGER NOT NULL DEFAULT 0)")
            db.execute("CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, "
                       "created REAL NOT NULL, endpoint_a TEXT, port_a INTEGER, endpoint_b TEXT, "
                       "port_b INTEGER, probability REAL NOT NULL, first_us INTEGER, last_us INTEGER, "
                       "status TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS rule_alerts (id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, "
                       "created REAL NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, "
                       "protocol TEXT NOT NULL, window_start_ns INTEGER NOT NULL, packets INTEGER NOT NULL, "
                       "rule_id TEXT NOT NULL, status TEXT NOT NULL)")
        os.chmod(self.db, 0o600)

    def start(self):
        with self.lock:
            if self.process is not None or self.phase in ("starting", "running", "stopping"):
                raise RuntimeError("A sensor session is already active")
            self.phase, self.error = "starting", None
            self.progress = {"records": 0, "rows": 0, "received": 0, "reported_drops": 0,
                             "coverage_lost": False}
            self.summary, self.resource, self.alert_count = None, None, 0
            self.actual_interface = None
            self.recent.clear()
            self.class_counts = {"normal": 0, "suspicious": 0, "unknown": 0}
            self.protocol_packets = {"TCP": 0, "UDP": 0, "ICMP": 0}
            self.started, self.last_cpu = time.time(), None
            self.session_id = uuid.uuid4().hex
            command = [*self.command_prefix, str(self.sensor),
                       *(["--auto-interface"] if self.realtime else ["--authorized-interface", self.interface]),
                       "--seconds", str(self.seconds), "--packets", str(self.packets)]
            if not self.realtime:
                command += ["--flow-capacity", str(self.flow_capacity)]
            try:
                self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                text=True, bufsize=1, start_new_session=True,
                                                close_fds=True)
                with self._database() as db:
                    db.execute("INSERT INTO sessions (id, started, interface, state) VALUES (?, ?, ?, ?)",
                               (self.session_id, self.started, self.interface, "running"))
                    db.execute("DELETE FROM sessions WHERE id NOT IN "
                               "(SELECT id FROM sessions ORDER BY started DESC LIMIT 100)")
                    db.execute("DELETE FROM alerts WHERE session_id NOT IN (SELECT id FROM sessions)")
                    db.execute("DELETE FROM rule_alerts WHERE session_id NOT IN (SELECT id FROM sessions)")
            except Exception:
                if self.process is not None:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=5)
                    self.process.stdout.close()
                    self.process.stderr.close()
                self.process = None
                self.phase = "error"
                raise
            self.phase = "running"
            self.thread = threading.Thread(target=self._monitor, args=(self.process, self.session_id),
                                           daemon=True)
            self.thread.start()
            return self.snapshot()

    def _read_stream(self, stream, session_id, stderr):
        try:
            while True:
                line = stream.readline(65537)
                if not line:
                    return
                if len(line) > 65536 or not line.endswith("\n"):
                    with self.lock:
                        self.error = "Sensor emitted an overlong or incomplete event"
                    self._signal(signal.SIGTERM)
                    return
                try:
                    event = json.loads(line)
                except (ValueError, TypeError):
                    if stderr and line.startswith("unknown capture_error:"):
                        with self.lock:
                            self.error = line.strip()[:300]
                    continue
                if not isinstance(event, dict):
                    continue
                with self.lock:
                    if self.session_id != session_id:
                        return
                    kind = event.get("type")
                    if kind == "sensor_scope":
                        self.actual_interface = event.get("interface")
                    elif kind == "traffic_prediction":
                        self.recent.append(event)
                        classification = event.get("classification")
                        if classification in self.class_counts:
                            self.class_counts[classification] += 1
                        protocol = event.get("protocol")
                        bucket = "ICMP" if protocol in ("ICMP", "ICMPv6") else protocol
                        packets = event.get("packets")
                        if bucket in self.protocol_packets and type(packets) is int and packets >= 0:
                            self.protocol_packets[bucket] += packets
                        if event.get("classification") == "suspicious":
                            with self._database() as db:
                                db.execute("INSERT INTO rule_alerts (session_id, created, source, destination, "
                                           "protocol, window_start_ns, packets, rule_id, status) "
                                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'provisional')",
                                           (session_id, time.time(), event["source"], event["destination"],
                                            event["protocol"], event["window_start_ns"], event["packets"],
                                            event["rule_id"]))
                                db.execute("DELETE FROM rule_alerts WHERE id NOT IN "
                                           "(SELECT id FROM rule_alerts ORDER BY id DESC LIMIT 5000)")
                            self.alert_count += 1
                    elif kind == "shadow_progress" and self.summary is None:
                        for key in self.progress:
                            if key in event:
                                self.progress[key] = (self.progress[key] or event[key]) if key == "coverage_lost" else max(self.progress[key], event[key])
                    elif kind == "shadow_summary":
                        self.summary = event
                        for key in self.progress:
                            if key in event:
                                self.progress[key] = (self.progress[key] or event[key]) if key == "coverage_lost" else max(self.progress[key], event[key])
                    elif kind == "shadow_resource":
                        self.resource = event
                    elif kind == "pcap_stats":
                        self.progress["received"] = max(self.progress["received"], event.get("received", 0))
                        self.progress["reported_drops"] = max(self.progress["reported_drops"], event.get("reported_drops", 0))
                    elif kind == "shadow_prediction" and event.get("classification") == "malicious":
                        with self._database() as db:
                            db.execute("INSERT INTO alerts (session_id, created, endpoint_a, port_a, "
                                       "endpoint_b, port_b, probability, first_us, last_us, status) "
                                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'provisional')",
                                       (session_id, time.time(), event.get("endpoint_a"), event.get("port_a"),
                                        event.get("endpoint_b"), event.get("port_b"),
                                        event["malicious_probability"], event.get("first_us"), event.get("last_us")))
                            db.execute("DELETE FROM alerts WHERE id NOT IN "
                                       "(SELECT id FROM alerts ORDER BY id DESC LIMIT 5000)")
                        self.alert_count += 1
        except (OSError, KeyError, TypeError, ValueError, sqlite3.Error) as error:
            with self.lock:
                self.error = ("Sensor event processing failed: " + str(error))[:300]
                self._signal(signal.SIGTERM)
        finally:
            stream.close()

    def _monitor(self, process, session_id):
        readers = [threading.Thread(target=self._read_stream, args=(stream, session_id, is_err), daemon=True)
                   for stream, is_err in ((process.stdout, False), (process.stderr, True))]
        for reader in readers:
            reader.start()
        code = process.wait()
        for reader in readers:
            reader.join(timeout=3)
        with self.lock:
            if self.session_id != session_id:
                return
            valid = code == 0 and self.summary is not None and not self.summary.get("coverage_lost") and self.summary.get("input_complete", True) and not self.error
            self.phase = "complete" if valid else "error"
            if not valid and not self.error:
                self.error = ("Sensor stopped without a complete coverage summary" if self.summary is None
                              else "Capture coverage lost or sensor failed")
            try:
                with self._database() as db:
                    db.execute("UPDATE alerts SET status=? WHERE session_id=?",
                               ("complete" if valid else "invalidated", session_id))
                    db.execute("UPDATE rule_alerts SET status=? WHERE session_id=?",
                               ("complete" if valid else "invalidated", session_id))
                    db.execute("UPDATE sessions SET ended=?, state=?, error=?, records=?, rows=?, "
                               "reported_drops=?, coverage_lost=? WHERE id=?",
                               (time.time(), self.phase, self.error, int(self.progress["records"]),
                                int(self.progress["rows"]), int(self.progress["reported_drops"]),
                                int(bool(self.progress["coverage_lost"])), session_id))
            except sqlite3.Error as error:
                self.phase = "error"
                self.error = ("Could not save capture history: " + str(error))[:300]
            finally:
                self.process = None

    def _signal(self, sig):
        process = self.process
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass

    def stop(self):
        with self.lock:
            thread = self.thread
            if self.process is not None:
                self.phase = "stopping"
                self._signal(signal.SIGINT)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)
            if thread.is_alive():
                with self.lock:
                    self._signal(signal.SIGTERM)
                thread.join(timeout=2)
            if thread.is_alive():
                with self.lock:
                    self._signal(signal.SIGKILL)
                thread.join(timeout=2)
        return self.snapshot()

    def _resource(self):
        if self.process is None or self.process.poll() is not None:
            return
        try:
            value = (Path("/proc") / str(self.process.pid) / "stat").read_text().rsplit(") ", 1)[1].split()
            cpu = (int(value[11]) + int(value[12])) / os.sysconf("SC_CLK_TCK")
            now = time.monotonic()
            if self.last_cpu is not None:
                old_cpu, old_time = self.last_cpu
                self.cpu_percent = max(0, 100 * (cpu - old_cpu) / max(now - old_time, 1e-6))
            self.last_cpu = cpu, now
            for line in (Path("/proc") / str(self.process.pid) / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    self.rss_kib = int(line.split()[1])
                    break
        except (FileNotFoundError, IndexError, ValueError, ProcessLookupError):
            pass

    def snapshot(self):
        with self.lock:
            self._resource()
            return {"phase": self.phase, "session_id": self.session_id,
                    "interface": self.actual_interface or self.interface,
                    "method": "rule" if self.realtime else "ml", "recent": list(self.recent),
                    "class_counts": dict(self.class_counts),
                    "protocol_packets": dict(self.protocol_packets),
                    "progress": dict(self.progress), "alert_count": self.alert_count,
                    "cpu_one_core_percent": self.cpu_percent if self.process else None,
                    "rss_kib": self.rss_kib if self.process else None,
                    "summary": self.summary, "resource": self.resource, "error": self.error}

    def history(self, after=0):
        with self.lock, self._database() as db:
            db.row_factory = sqlite3.Row
            table = "rule_alerts" if self.realtime else "alerts"
            alerts = [dict(row) for row in db.execute(
                f"SELECT * FROM {table} WHERE id>? ORDER BY id DESC LIMIT 100", (after,))]
            sessions = [dict(row) for row in db.execute(
                "SELECT * FROM sessions ORDER BY started DESC LIMIT 20")]
            return {"alerts": list(reversed(alerts)), "sessions": sessions}
