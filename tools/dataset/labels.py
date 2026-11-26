"""Original Zeek label import and conservative packet-to-connection matching."""
import hashlib

from common import address, key, ns


def create_tables(db):
    db.executescript("""
        CREATE TABLE connections (
            session TEXT, flow TEXT, start_ns INTEGER, end_ns INTEGER,
            uid TEXT, original_label TEXT, detailed_label TEXT, binary_label INTEGER,
            source_line INTEGER, row_sha256 TEXT, source_complete INTEGER, point_packet INTEGER);
        CREATE INDEX connection_lookup ON connections(session, flow, start_ns);
        CREATE UNIQUE INDEX connection_source ON connections(session, source_line);
    """)


def import_labels(db, session):
    fields = None
    counts = {"rows": 0, "outside_profile": 0, "missing_duration": 0, "source_incomplete": 0, "single_packet_intervals": 0}
    with open(session["labels"]["resolved_path"], encoding="utf-8", newline="") as source:
        for line_number, raw in enumerate(iter(lambda: source.readline(1024 * 1024 + 1), ""), 1):
            if len(raw) > 1024 * 1024:
                raise ValueError("Zeek line exceeds 1 MiB budget")
            if raw.startswith("#fields"):
                fields = raw.split()[1:]
                # Publisher scenario 34 uses det_label instead of detailed-label.
                # Only this observed alias is normalized; raw source hashes remain intact.
                fields = ["detailed-label" if name == "det_label" else name for name in fields]
                if len(fields) != len(set(fields)):
                    raise ValueError("duplicate Zeek field names")
                required = {"ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","proto",
                            "duration","label","detailed-label","missed_bytes"}
                if not required.issubset(fields):
                    raise ValueError("missing required original Zeek label fields")
                continue
            if raw.startswith("#") or not raw.strip():
                continue
            if fields is None:
                raise ValueError("Zeek #fields header required")
            values = raw.split()
            if len(values) != len(fields):
                raise ValueError(f"Zeek row field count mismatch at line {line_number}")
            row = dict(zip(fields, values))
            counts["rows"] += 1
            protocol = {"tcp": 6, "udp": 17}.get(row["proto"])
            if protocol is None:
                counts["outside_profile"] += 1
                continue
            version, original = address(row["id.orig_h"])
            other_version, responding = address(row["id.resp_h"])
            if version != other_version:
                raise ValueError("mixed IP versions in Zeek connection")
            start = ns(row["ts"]) + session.get("clock_offset_ns", 0)
            if start < 0:
                raise ValueError("negative aligned label time")
            point_packet = False
            end = None if row["duration"] == "-" else start + ns(row["duration"])
            if end is None:
                counts["missing_duration"] += 1
                # Conn::Info.ts is the first packet time. A source explicitly
                # counting exactly one packet has a point interval, not an
                # indefinitely active connection. Missing counters remain unknown.
                if "orig_pkts" in row and "resp_pkts" in row:
                    packet_counts = [int(row[name]) for name in ("orig_pkts", "resp_pkts")]
                    if any(n < 0 for n in packet_counts):
                        raise ValueError("negative Zeek packet count")
                    if sum(packet_counts) == 1:
                        end = start
                        point_packet = True
                        counts["single_packet_intervals"] += 1
            if start > 2**63 - 1 or (end is not None and end > 2**63 - 1):
                raise ValueError("aligned interval exceeds signed 64-bit range")
            missed_bytes = int(row["missed_bytes"])
            if missed_bytes < 0:
                raise ValueError("negative Zeek missed_bytes")
            if missed_bytes:
                counts["source_incomplete"] += 1
            label = row["label"]
            binary = {"Benign": 0, "benign": 0, "Malicious": 1}.get(label)
            flow = key(version, protocol, session.get("label_domain", 0), original,
                       row["id.orig_p"], responding, row["id.resp_p"])
            db.execute("INSERT INTO connections VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (session["id"], flow, start, end, row["uid"], label, row["detailed-label"],
                        binary, line_number, hashlib.sha256(raw.encode()).hexdigest(), int(missed_bytes == 0), int(point_packet)))
    if fields is None:
        raise ValueError("Zeek #fields header required")
    return counts


def match(db, session, flow, timestamp):
    tolerance = session.get("tolerance_ns", 0)
    parameters = (session["id"], flow, timestamp + tolerance, timestamp - tolerance)
    predicate = "session=? AND flow=? AND start_ns<=? AND (end_ns IS NULL OR end_ns>=?)"
    count, distinct_labels = db.execute(
        f"SELECT COUNT(*),COUNT(DISTINCT binary_label) FROM connections WHERE {predicate}",
        parameters).fetchone()
    if not count:
        return "unmatched", None
    if count > 1:
        return ("conflicting" if distinct_labels > 1 else "ambiguous"), None
    row = db.execute(f"""
        SELECT uid,original_label,detailed_label,binary_label,source_line,row_sha256,end_ns,source_complete
        FROM connections WHERE {predicate}""", parameters).fetchone()
    if not row[7]:
        return "source_incomplete", None
    if row[6] is None:
        return "ambiguous", None
    if row[3] is None:
        return "unknown_label", None
    return "matched", row
