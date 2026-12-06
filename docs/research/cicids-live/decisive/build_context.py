"""Packet-backed cohort audit using cached source ranges and sentinel-cic."""
import argparse
import collections
import csv
import datetime
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--cache", type=Path, required=True)
parser.add_argument("--binary", type=Path, required=True)
parser.add_argument("--table-cache", type=Path, required=True)
args = parser.parse_args()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hf-pilot"))
from pcapng import build, key, records
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cohort"))
from admission import candidate
from context import load_context
root = args.cache
binary = args.binary.resolve()
names = ["duration_s", "packets", "payload_bytes", "payload_max", "payload_mean",
         "mean_gap_s", "minority_packet_fraction", "payload_bytes_per_s", "packets_per_s"]
outputs = []
summaries = []
mismatches = []
for tag in ["Wednesday-context"]:
    data, meta = load_context(root)
    meta["day"] = "Wednesday"
    # Reconstruct full legacy state before selecting any initial-SYN segment.
    flows, diagnostics = build(data, meta["start"])
    selected = [f for f in flows if candidate(f, diagnostics["first_us"], diagnostics["last_us"])]
    wanted = {key(f[0]) for f in selected}
    lookup = collections.defaultdict(list)
    table = args.table_cache / "Wednesday.csv"
    if meta["day"] == "Tuesday":
        raise ValueError("Only Wednesday is authorized for this bounded context replay")
    family_counts = collections.Counter()
    table_exclusions = collections.Counter()
    with table.open("rb") as source:
        header = [x.strip() for x in next(csv.reader([next(source).decode("cp1252")]))]
        for ordinal, raw in enumerate(source, 1):
            values = next(csv.reader([raw.decode("cp1252")]))
            if len(values) != len(header):
                raise ValueError("source CSV width mismatch")
            if not any(value.strip() for value in values):
                table_exclusions["empty_rows"] += 1
                continue
            row = dict(zip(header, values))
            family_counts[row["Label"]] += 1
            try:
                identity = (int(row["Protocol"]), tuple(sorted((
                    (row["Source IP"], int(row["Source Port"])),
                    (row["Destination IP"], int(row["Destination Port"])),
                ))))
            except (ValueError, KeyError):
                table_exclusions["missing_or_invalid_identity"] += 1
                continue
            if identity in wanted:
                lookup[identity].append((ordinal, row, hashlib.sha256(raw).hexdigest()))
    wanted_offsets = {p["offset"] for f in selected for p in f}
    source_records = {}
    fragments = []
    for r in records(data, meta["start"]):
        if r["offset"] in wanted_offsets:
            source_records[r["offset"]] = r
        frame = r["frame"]
        if len(frame) >= 34 and frame[12:14] == b"\x08\x00" and int.from_bytes(frame[20:22], "big") & 0x3fff:
            import ipaddress
            fragments.append(dict(time=r["timestamp_us"], offset=r["offset"], protocol=frame[23],
                                  addresses=sorted([str(ipaddress.IPv4Address(frame[26:30])), str(ipaddress.IPv4Address(frame[30:34]))])))
    diagnostics["fragment_events"] = fragments
    del data, flows
    exclusions = collections.Counter()
    role_exclusions = collections.Counter()
    role_counts = collections.Counter()
    join_diagnostics = collections.Counter()
    admitted = []
    corrections = collections.Counter()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "segment.pcap"
        for flow in selected:
            role = "attack_pair" if flow[0]["source"][0] == "172.16.0.1" and flow[0]["dest"][0] == "192.168.10.50" else "other"
            role_counts[role] += 1
            if any(event["protocol"] == 6 and event["addresses"] == sorted([flow[0]["source"][0], flow[0]["dest"][0]])
                   and flow[0]["time"] <= event["time"] <= flow[-1]["time"] for event in fragments):
                exclusions["potential_tcp_fragment_overlap"] += 1
                continue
            candidates = []
            for ordinal, row, digest in lookup[key(flow[0])]:
                if (row["Source IP"], int(row["Source Port"])) != flow[0]["source"]:
                    continue
                try:
                    stamp = datetime.datetime.strptime(row["Timestamp"], "%d/%m/%Y %H:%M")
                except ValueError:
                    exclusions["invalid_timestamp"] += 1
                    continue
                start = int(stamp.replace(tzinfo=datetime.timezone.utc).timestamp()) + 10800
                if any((start + shift) * 1000000 <= flow[0]["time"] < (start + shift + 60) * 1000000 for shift in (0, 43200)):
                    candidates.append((ordinal, row, digest))
            if len(candidates) != 1:
                exclusions["ambiguous_or_unmatched"] += 1
                role_exclusions[role + ":ambiguous_or_unmatched"] += 1
                join_diagnostics[role + (":unmatched" if not candidates else ":ambiguous")] += 1
                continue
            ordinal, row, digest = candidates[0]
            with path.open("wb") as out:
                out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
                for packet in flow:
                    r = source_records[packet["offset"]]
                    t = r["timestamp_us"]
                    out.write(struct.pack("<4I", t // 1000000, t % 1000000, r["caplen"], r["wirelen"]) + r["frame"])
            result = subprocess.run([str(binary), str(path)], capture_output=True, text=True, timeout=10)
            native = list(csv.DictReader(io.StringIO(result.stdout)))
            if result.returncode or len(native) != 1:
                exclusions["engine_unknown"] += 1
                continue
            nf = int(row["Total Fwd Packets"])
            nb = int(row["Total Backward Packets"])
            n = nf + nb
            total = float(row["Total Length of Fwd Packets"]) + float(row["Total Length of Bwd Packets"])
            duration = int(row["Flow Duration"]) / 1e6
            if n <= 1 or duration <= 0:
                exclusions["invalid_statistics"] += 1
                continue
            expected = [duration, n, total, float(row["Max Packet Length"]), total / n,
                        duration / (n - 1), min(nf, nb) / n, total / duration, n / duration]
            features = [float(native[0][name]) for name in names]
            corrected_padding = False
            if any(struct.pack("d", a) != struct.pack("d", b) for a, b in zip(features, expected)):
                padded = [p["payload"] + max(0, p["frame_bytes"] - p["ip_bytes"] - 14) for p in flow]
                padded_total = sum(padded)
                padded_vector = [features[0], features[1], padded_total, max(padded),
                                 padded_total / features[1], features[5], features[6],
                                 padded_total / features[0], features[8]]
                if all(struct.pack("d", a) == struct.pack("d", b) for a,b in zip(padded_vector,expected)):
                    corrections["verified_frame_padding_source_difference"] += 1
                    corrected_padding = True
                else:
                    exclusions["feature_mismatch"] += 1
                    role_exclusions[role + ":feature_mismatch"] += 1
                    if sum(x["tag"] == tag for x in mismatches) < 10:
                        mismatches.append(dict(tag=tag, ordinal=ordinal, label=row["Label"],
                                               different={name: {"packet":a, "csv":b} for name,a,b in zip(names,features,expected) if struct.pack("d",a)!=struct.pack("d",b)}))
                    continue
            label = row["Label"]
            known = label in {"BENIGN", "FTP-Patator", "SSH-Patator", "DoS Hulk", "DoS slowloris", "DoS Slowhttptest", "DoS GoldenEye", "Heartbleed", "Infiltration"}
            known = known or (label.startswith("Web Attack") and label.endswith(("Brute Force", "XSS", "Sql Injection")))
            if not known:
                exclusions["unknown_label"] += 1
                continue
            item = dict(source_admission="source-admission-v2", feature_schema=native[0]["schema"], tag=tag, day=meta["day"], csv_ordinal=ordinal, row_sha256=digest,
                        family=label, malicious=int(label != "BENIGN"), features=features,
                        packet_offsets=[p["offset"] for p in flow], padding_source_difference_verified=corrected_padding)
            outputs.append(item)
            admitted.append(label)
    summaries.append(dict(tag=tag, source_label_counts=dict(family_counts), table_exclusions=dict(table_exclusions), diagnostics=diagnostics,
                          eligible=len(selected), eligible_roles=dict(role_counts), join_diagnostics=dict(join_diagnostics), role_exclusions=dict(role_exclusions), corrections=dict(corrections), admitted=dict(collections.Counter(admitted)),
                          exclusions=dict(exclusions)))
    print(tag, summaries[-1]["admitted"], dict(exclusions), flush=True)
(root / "context-cohort.jsonl").write_text("".join(json.dumps(x) + "\n" for x in outputs))
(root / "context-cohort-summary.json").write_text(json.dumps(summaries, indent=2) + "\n")

(root / "context-mismatches.json").write_text(json.dumps(mismatches, indent=2) + "\n")
