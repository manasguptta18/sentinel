"""Build labelled flow windows using C++ features and disk-backed packet evidence."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import math
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from common import FEATURES, event_key, feature_key, load_manifest, sha256, write_json
from labels import create_tables, import_labels, match


def build(manifest_path, engine, output, session_timeout=120, progress=False):
    if not 1 <= session_timeout <= 3600:
        raise ValueError("session timeout must be 1..3600 seconds")
    manifest = load_manifest(manifest_path)
    output = Path(output).resolve()
    if output.exists():
        raise ValueError("output directory must be new")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".sentinel-build-", dir=output.parent))
    try:
        db = sqlite3.connect(stage / "audit.sqlite")
        db.execute("PRAGMA cache_size=-16384")
        db.execute("PRAGMA temp_store=FILE")
        db.execute("PRAGMA mmap_size=0")
        create_tables(db)
        db.executescript("""
            CREATE TABLE events(session TEXT, sequence INTEGER, flow TEXT, window_ns INTEGER,
                timestamp_ns INTEGER, status TEXT, uid TEXT, label INTEGER, source_line INTEGER,
                PRIMARY KEY(session,sequence));
            CREATE INDEX event_windows ON events(session,flow,window_ns);
            CREATE INDEX event_sources ON events(session,source_line,status);
            CREATE TABLE corrections(session TEXT,start_ns INTEGER,end_ns INTEGER, UNIQUE(session,start_ns,end_ns));
            CREATE TABLE eligible(flow TEXT,window_ns INTEGER,PRIMARY KEY(flow,window_ns));
            CREATE INDEX correction_windows ON corrections(session,start_ns,end_ns);
            CREATE TABLE windows(row_id TEXT PRIMARY KEY,session TEXT,flow TEXT,window_ns INTEGER,
                status TEXT,label INTEGER,packets INTEGER);
        """)
        report = {"schema": "sentinel.dataset-quality.v1", "origin": manifest["origin"],
                  "matching_policy": "zeek-interval.v2.single-packet-point",
                  "engine_sha256": sha256(engine), "sessions": {}, "accepted_classes": {},
                  "feature_names": FEATURES, "label_mapping": {"Benign": 0, "benign": 0, "Malicious": 1}}
        accepted = Counter()
        with open(stage / "dataset.csv", "w", newline="") as destination:
            writer = csv.writer(destination, lineterminator="\n")
            writer.writerow(["row_id", "session", "device_group", "capture_group",
                             "capture_sha256", "label", *FEATURES])
            for index, session in enumerate(manifest["sessions"]):
                sid = session["id"]
                deadline = time.monotonic() + session_timeout
                db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
                folder = stage / f"session-{index:03d}"
                folder.mkdir()
                label_counts = import_labels(db, session)
                db.commit()
                with open(folder / "features.csv", "wb") as features, open(folder / "coverage.jsonl", "wb") as diagnostics:
                    invocation = [str(Path(engine).resolve()), "--offline", session["pcap"]["resolved_path"],
                                  "--packet-events", str(folder / "packets.csv")]
                    completed = subprocess.run(invocation, stdout=features, stderr=diagnostics, check=False,
                                               timeout=max(1, deadline - time.monotonic()))
                if completed.returncode:
                    raise ValueError(f"C++ extraction failed for {sid}; incomplete exports are quarantined")
                config = summary = None
                capture_invalid = False
                with open(folder / "coverage.jsonl") as source:
                    for line in source:
                        item = json.loads(line)
                        if item["type"] == "config":
                            config = item
                        elif item["type"] == "summary":
                            summary = item
                        elif item["type"] == "coverage_correction":
                            if item["scope"] == "capture":
                                capture_invalid = True
                            else:
                                if item["window_end_ns"] != item["window_start_ns"] + 1_000_000_000 or item["window_start_ns"] % 1_000_000_000:
                                    raise ValueError("unsupported correction interval")
                                db.execute("INSERT OR IGNORE INTO corrections VALUES (?,?,?)",
                                           (sid, item["window_start_ns"], item["window_end_ns"]))
                if (not config or not summary or not summary["read_complete"] or not summary["output_complete"]
                        or capture_invalid or config["feature_schema"] != "sentinel.flow-window.v1"
                        or config["diagnostics_schema"] != "sentinel.offline-diagnostics.v2"
                        or config["packet_schema"] != "sentinel.packet.v1"
                        or config["capture_profile"] != "classic-pcap.ethernet.ip-length.v2"
                        or config["window_ns"] != 1_000_000_000 or config["lateness_ns"] != 100_000_000):
                    raise ValueError(f"unsupported/incomplete C++ export for {sid}")
                db.execute("DELETE FROM eligible")
                with open(folder / "features.csv") as source:
                    for row in csv.DictReader(source):
                        if row["complete"] == "1" and not db.execute(
                                "SELECT 1 FROM corrections WHERE session=? AND start_ns=? LIMIT 1",
                                (sid, int(row["window_start_ns"])) ).fetchone():
                            db.execute("INSERT INTO eligible VALUES (?,?)", (feature_key(row), int(row["window_start_ns"])))
                match_counts = Counter()
                previous_sequence = -1
                with open(folder / "packets.csv") as source:
                    for row in csv.DictReader(source):
                        if time.monotonic() > deadline:
                            raise TimeoutError(f"session processing deadline exceeded for {sid}")
                        flow = event_key(row)
                        timestamp = int(row["timestamp_ns"])
                        sequence = int(row["source_sequence"])
                        start = int(row["window_start_ns"])
                        if not previous_sequence < sequence < summary["records"]:
                            raise ValueError("invalid packet source ordinal/order")
                        if start < 0 or start % config["window_ns"] or not start <= timestamp < start + config["window_ns"]:
                            raise ValueError("packet window metadata violates C++ profile")
                        previous_sequence = sequence
                        if db.execute("SELECT 1 FROM eligible WHERE flow=? AND window_ns=?", (flow, start)).fetchone():
                            status, evidence = match(db, session, flow, timestamp)
                        else:
                            status, evidence = "coverage_incomplete", None
                        match_counts[status] += 1
                        if progress and sum(match_counts.values()) % 50000 == 0:
                            print(json.dumps({'type':'packet_progress','session':sid,'labelled_packets':sum(match_counts.values())}), file=sys.stderr, flush=True)
                        db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                                   (sid, sequence, flow, start,
                                    timestamp, status, evidence[0] if evidence else None,
                                    evidence[3] if evidence else None, evidence[4] if evidence else None))
                # A source explicitly recording one packet cannot label multiple
                # capture observations, even with an identical timestamp/tuple.
                db.execute("""UPDATE events SET status='ambiguous',label=NULL
                    WHERE session=? AND status='matched' AND source_line IN (
                        SELECT e.source_line FROM events e JOIN connections c
                        ON c.session=e.session AND c.source_line=e.source_line
                        WHERE e.session=? AND e.status='matched' AND c.point_packet=1
                        GROUP BY e.source_line HAVING COUNT(*)!=1)""", (sid, sid))
                match_counts = Counter(dict(db.execute(
                    "SELECT status,COUNT(*) FROM events WHERE session=? GROUP BY status", (sid,))))
                if sum(match_counts.values()) != summary["decoded"]:
                    raise ValueError("packet sidecar does not reconcile with C++ decoded count")
                rejected = sum(summary["rejected"].values())
                excluded = sum(summary["excluded"].values())
                if summary["records"] != summary["decoded"] + rejected + excluded:
                    raise ValueError("C++ record counters do not reconcile")
                if summary["decoded"] != sum(summary[k] for k in
                        ("aggregated", "late", "reorder_dropped", "flow_dropped", "overflow")):
                    raise ValueError("C++ disposition counters do not reconcile")
                statuses, classes = Counter(), Counter()
                with open(folder / "features.csv") as source:
                    reader = csv.DictReader(source)
                    if tuple(reader.fieldnames[-10:]) != FEATURES:
                        raise ValueError("C++ feature order differs from contract")
                    for row in reader:
                        if row["schema"] != config["feature_schema"]:
                            raise ValueError("feature row schema differs from export config")
                        flow, start = feature_key(row), int(row["window_start_ns"])
                        counts = db.execute("""
                            SELECT COUNT(*),SUM(status!='matched'),COUNT(DISTINCT label),
                                   MIN(label),SUM(status='conflicting'),SUM(status='ambiguous'),
                                   SUM(status='unmatched'),SUM(status='unknown_label'),SUM(status='source_incomplete')
                            FROM events WHERE session=? AND flow=? AND window_ns=?
                            """, (sid, flow, start)).fetchone()
                        corrected = db.execute("""SELECT 1 FROM corrections
                            WHERE session=? AND start_ns=? LIMIT 1""",
                            (sid, start)).fetchone()
                        status = "accepted"
                        if row["complete"] != "1" or corrected:
                            status = "incomplete"
                        elif not counts[0] or counts[0] > 2**24 or float(row["packets"]) != counts[0]:
                            status = "packet_count_mismatch"
                        elif counts[4]:
                            status = "conflicting"
                        elif counts[5]:
                            status = "ambiguous"
                        elif counts[6]:
                            status = "unmatched"
                        elif counts[8]:
                            status = "source_incomplete"
                        elif counts[7]:
                            status = "unknown_label"
                        elif counts[1] or counts[2] != 1:
                            status = "mixed"
                        values = [row[name] for name in FEATURES]
                        if not all(math.isfinite(float(v)) for v in values):
                            raise ValueError("non-finite C++ feature")
                        row_id = hashlib.sha256(f"{sid}|{flow}|{start}".encode()).hexdigest()
                        label = counts[3] if status == "accepted" else None
                        db.execute("INSERT INTO windows VALUES (?,?,?,?,?,?,?)",
                                   (row_id, sid, flow, start, status, label, counts[0]))
                        statuses[status] += 1
                        if status == "accepted":
                            classes[str(label)] += 1
                            accepted[str(label)] += 1
                            writer.writerow([row_id, sid, session["device_group"], session["capture_group"],
                                             session["pcap"]["sha256"], label, *values])
                if sum(statuses.values()) != summary["rows"]:
                    raise ValueError("feature rows do not reconcile")
                # Reproducible evidence audit of up to 30 accepted windows per class.
                audited = {}
                for label in (0, 1):
                    sample = db.execute("""SELECT row_id,flow,window_ns,packets FROM windows
                        WHERE session=? AND status='accepted' AND label=? ORDER BY row_id LIMIT 30""",
                        (sid, label)).fetchall()
                    for _, flow, start, count in sample:
                        entries = db.execute("""SELECT timestamp_ns,uid,label,source_line FROM events
                            WHERE session=? AND flow=? AND window_ns=? ORDER BY sequence""",
                            (sid, flow, start))
                        reviewed = 0
                        for timestamp, uid, observed_label, line in entries:
                            reviewed += 1
                            if observed_label != label:
                                raise ValueError("sampled packet/window class mismatch")
                            status, evidence = match(db, session, flow, timestamp)
                            if status != "matched" or evidence[0] != uid or evidence[4] != line:
                                raise ValueError("sampled original label evidence mismatch")
                        if reviewed != count:
                            raise ValueError("sampled packet/window count mismatch")
                    audited[str(label)] = len(sample)
                anchors = []
                for label in (0, 1):
                    for order in ("ASC", "DESC"):
                        anchors.extend(db.execute(f"""
                            SELECT MIN(e.sequence),e.timestamp_ns,e.uid,e.source_line,e.label
                            FROM events e JOIN connections c
                            ON c.session=e.session AND c.source_line=e.source_line
                            WHERE e.session=? AND e.label=? AND e.status='matched' AND e.timestamp_ns=c.start_ns
                            GROUP BY e.timestamp_ns,e.uid,e.source_line,e.label
                            ORDER BY MIN(e.sequence) {order} LIMIT 4""", (sid, label)).fetchall())
                source_classes = db.execute("""
                    SELECT original_label,detailed_label,COUNT(*) FROM connections
                    WHERE session=? GROUP BY original_label,detailed_label
                    ORDER BY original_label,detailed_label LIMIT 257""", (sid,)).fetchall()
                if len(source_classes) > 256:
                    raise ValueError("label taxonomy exceeds 256-class report limit")
                ambiguity_causes = {}
                for timestamp, flow in db.execute(
                        "SELECT timestamp_ns,flow FROM events WHERE session=? AND status='ambiguous'", (sid,)):
                    number, null_durations = db.execute("""
                        SELECT COUNT(*),SUM(end_ns IS NULL) FROM connections WHERE session=? AND flow=?
                        AND start_ns<=? AND (end_ns IS NULL OR end_ns>=?)""",
                        (sid, flow, timestamp + session.get("tolerance_ns", 0),
                         timestamp - session.get("tolerance_ns", 0))).fetchone()
                    reason = "missing_duration" if number == 1 and null_durations else "overlapping_or_unbounded_intervals"
                    ambiguity_causes[reason] = ambiguity_causes.get(reason, 0) + 1
                report["sessions"][sid] = {
                    "exact_start_anchors": [dict(zip(("sequence","timestamp_ns","uid","source_line","label"), row)) for row in anchors],
                    "label_rows": label_counts,
                    "source_class_distribution": [dict(zip(("label","detail","connections"), row)) for row in source_classes],
                    "ambiguity_causes": ambiguity_causes,
                    "source_exclusion_rate": excluded / summary["records"] if summary["records"] else None,
                    "window_quarantine_rate": 1 - statuses["accepted"] / summary["rows"] if summary["rows"] else None, "packets": dict(sorted(match_counts.items())),
                    "packet_match_rate": match_counts["matched"] / summary["decoded"] if summary["decoded"] else None,
                    "windows": dict(sorted(statuses.items())), "accepted_classes": dict(classes),
                    "source_counters": summary, "config": config, "audited_windows": audited,
                    "capture_sha256": session["pcap"]["sha256"], "labels_sha256": session["labels"]["sha256"],
                    "device_group": session["device_group"], "capture_group": session["capture_group"],
                    "clock_offset_ns": session.get("clock_offset_ns", 0),
                    "tolerance_ns": session.get("tolerance_ns", 0),
                }
                db.commit()
                if progress:
                    print(json.dumps({"type":"session_complete","session":sid,
                                      "decoded":summary["decoded"],"accepted_windows":statuses["accepted"]}),
                          file=sys.stderr, flush=True)
        report["accepted_classes"] = dict(sorted(accepted.items()))
        report["dataset_sha256"] = sha256(stage / "dataset.csv")
        # Snapshot original acquisition metadata. Artifact paths retain their acquisition-root base.
        portable = json.loads(Path(manifest_path).read_text())
        write_json(stage / "manifest.json", portable)
        report["manifest_sha256"] = sha256(stage / "manifest.json")
        write_json(stage / "quality.json", report)
        db.close()
        stage.rename(output)
        return report
    except BaseException:
        if "db" in locals():
            db.close()
        shutil.rmtree(stage)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--session-timeout", type=int, default=120)
    args = parser.parse_args()
    report = build(args.manifest, args.engine, args.output, args.session_timeout, progress=True)
    print(json.dumps({"dataset_sha256": report["dataset_sha256"], "classes": report["accepted_classes"]}))


if __name__ == "__main__":
    main()
