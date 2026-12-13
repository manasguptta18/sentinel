"""Build conservative labels for the current native one-second window schema.

Requires cached, hash-pinned IoT-23 v1 captures and prior packet-level Zeek audits.
The sensor alone calculates model inputs; this file only verifies identities and labels.
"""
import argparse
import collections
import csv
import hashlib
import ipaddress
import json
import sqlite3
import subprocess
import tempfile
from pathlib import Path

FEATURES = ("ip_version", "protocol_number", "packets", "ip_bytes", "syn", "rst",
            "unique_destination_ports")
PROTOCOL = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPv6": 58}
SESSIONS = (
    "CTU-Honeypot-Capture-4-1",
    "CTU-Honeypot-Capture-7-1_Somfy-01",
    "CTU-IoT-Malware-Capture-20-1",
    "CTU-IoT-Malware-Capture-21-1",
    "CTU-IoT-Malware-Capture-34-1",
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def endpoint(address, port):
    return [ipaddress.ip_address(address).packed.ljust(16, b"\0").hex(), port]


def flow_identity(observation):
    endpoints = sorted((endpoint(observation["source"], observation["source_port"]),
                        endpoint(observation["destination"], observation["destination_port"])))
    return [observation["ip_version"], observation["protocol_number"],
            observation["observation_domain"], *endpoints]


def window_identity(event, protocol):
    return (event["window_start_ns"], event["ip_version"], protocol,
            event["source"], event["destination"])


def audit_index(directory):
    mapping = {}
    for db in sorted(directory.glob("session-*/audit.sqlite")):
        with sqlite3.connect(db) as connection:
            sessions = connection.execute("SELECT DISTINCT session FROM events").fetchall()
        if len(sessions) != 1 or sessions[0][0] in mapping:
            raise ValueError("audit database has ambiguous session identity")
        mapping[sessions[0][0]] = db
    return mapping


def build_session(name, capture, labels, audit_db, sensor, receipt, output):
    if sha256(capture) != receipt["capture_sha256"]:
        raise ValueError(f"{name}: cached capture hash differs from audit")
    if sha256(labels) != receipt["labels_sha256"]:
        raise ValueError(f"{name}: cached label-log hash differs from audit")
    with tempfile.TemporaryDirectory(prefix="sentinel-window-", dir=output.parent) as temporary:
        root = Path(temporary)
        observations, windows, stderr = (root / "observations.jsonl", root / "windows.jsonl",
                                          root / "stderr.txt")
        with windows.open("w") as out, stderr.open("w") as err:
            result = subprocess.run(
                [str(sensor), "--offline", str(capture), "--packet-observations", str(observations)],
                stdout=out, stderr=err, timeout=60, check=False)
        summaries = [json.loads(line) for line in stderr.read_text().splitlines()
                     if line.startswith('{"type":"shadow_summary"')]
        if result.returncode or len(summaries) != 1:
            raise ValueError(f"{name}: native sensor failed or emitted no unique summary: {stderr.read_text()[-500:]}")
        summary = summaries[0]
        if summary["coverage_lost"] or not summary["input_complete"] or summary["unknown"]["rejected"]:
            raise ValueError(f"{name}: incomplete native capture coverage")
        with sqlite3.connect(audit_db) as connection:
            original = {sequence: (ts, status, label, json.loads(flow)) for sequence, ts, status, label, flow
                        in connection.execute("SELECT sequence,timestamp_ns,status,label,flow FROM events")}
        membership = {}
        packet_reasons = collections.Counter()
        observations_seen = 0
        for line in observations.open():
            event = json.loads(line)
            observations_seen += 1
            key = window_identity(event, event["protocol_number"])
            group = membership.setdefault(key, {"count": 0, "label": None, "bad": set()})
            group["count"] += 1
            source = original.get(event["sequence"])
            if source is None:
                group["bad"].add("missing_audit")
                packet_reasons["missing_audit"] += 1
                continue
            ts, status, label, flow = source
            if ts != event["timestamp_ns"] or flow != flow_identity(event):
                raise ValueError(f"{name}: packet identity mismatch at ordinal {event['sequence']}")
            packet_reasons[status] += 1
            if status != "matched" or label not in (0, 1):
                group["bad"].add(status)
            elif group["label"] is None:
                group["label"] = label
            elif group["label"] != label:
                group["bad"].add("mixed_labels")
        if observations_seen != summary["decoded"]:
            raise ValueError(f"{name}: observation/decoder count mismatch")
        counts = collections.Counter()
        windows_seen = 0
        with output.open("a", newline="") as destination:
            writer = csv.writer(destination)
            for line in windows.open():
                event = json.loads(line)
                if event["type"] != "traffic_prediction":
                    continue
                windows_seen += 1
                key = window_identity(event, PROTOCOL[event["protocol"]])
                group = membership.pop(key, None)
                if group is None or group["count"] != event["packets"]:
                    raise ValueError(f"{name}: C++ window/packet membership mismatch")
                if event["classification"] == "unknown":
                    counts["engine_unknown"] += 1
                elif group["bad"] or group["label"] is None:
                    for reason in group["bad"] or {"missing_label"}:
                        counts[reason] += 1
                else:
                    values = (event["ip_version"], PROTOCOL[event["protocol"]], event["packets"],
                              event["ip_bytes"], event["syn"], event["rst"],
                              event["unique_destination_ports"])
                    writer.writerow((name, group["label"], *values))
                    counts[f"accepted_{group['label']}"] += 1
        if membership or windows_seen != summary["rows"]:
            raise ValueError(f"{name}: unaccounted window observations")
    return {"capture_sha256": receipt["capture_sha256"],
            "labels_sha256": receipt["labels_sha256"],
            "packet_audit_sha256": sha256(audit_db),
            "records": summary["records"], "decoded": summary["decoded"], "windows": windows_seen,
            "packet_status": dict(sorted(packet_reasons.items())),
            "window_status": dict(sorted(counts.items()))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, required=True)
    parser.add_argument("--audits", type=Path, required=True)
    parser.add_argument("--sensor", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    quality = json.loads((args.audits / "quality.json").read_text())
    mapping = audit_index(args.audits)
    if set(SESSIONS) - set(mapping):
        parser.error("required cached packet audits are missing")
    if args.output.exists():
        parser.error("refusing to overwrite existing dataset")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="") as stream:
        csv.writer(stream).writerow(("session", "label", *FEATURES))
    report = {"schema": "sentinel.realtime.window-label-audit.v1",
              "feature_names": FEATURES, "source_audit_sha256": sha256(args.audits / "quality.json"),
              "sessions": {}}
    try:
        for name in SESSIONS:
            files = list((args.captures / name).glob("*.pcap"))
            logs = list((args.captures / name).glob("*labeled"))
            if len(files) != 1 or len(logs) != 1:
                raise ValueError(f"{name}: expected one PCAP and labelled log")
            report["sessions"][name] = build_session(
                name, files[0], logs[0], mapping[name], args.sensor.resolve(),
                quality["sessions"][name], args.output)
    except Exception:
        args.output.unlink(missing_ok=True)
        raise
    report["dataset_sha256"] = sha256(args.output)
    report_path = args.output.with_suffix(".quality.json")
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"dataset": str(args.output), "quality": str(report_path),
                      "sessions": {name: values["window_status"]
                                   for name, values in report["sessions"].items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
