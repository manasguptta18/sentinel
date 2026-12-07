"""Version-two, session-grouped known-family development cohort. Never reads Friday."""
import collections
import csv
import hashlib
import ipaddress
import json
import re
import subprocess
from pathlib import Path

import numpy as np

from .data import FAMILIES, NAMES, integer

SOURCE = (
    ("Tuesday", "/workspace/work/hf-cic-parity/Tuesday-labels.csv", "ae9c88e10c41a8eb1ff454ae98bc513454925097d0b0b57180f94e79de445815"),
    ("Wednesday", "/workspace/work/cic-cohort/Wednesday.csv", "ed538e85b84181e8897dedb3d37d365982f44b27eccd67c477581a8b65f3d170"),
    ("Thursday morning", "/workspace/work/cic-cohort/Thursday.csv", "e3deaff483d18b53b100a441dff9b8919416df8876b4edcc0f0d1e4bf48397d0"),
)
EXT = ("fwd_packets", "bwd_packets", "fwd_payload_bytes", "bwd_payload_bytes", "fwd_payload_max", "bwd_payload_max")
TIME = re.compile(r"\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?$", re.I)


def group(day, row):
    src = ipaddress.IPv4Address(row["Source IP"].strip()).packed
    dst = ipaddress.IPv4Address(row["Destination IP"].strip()).packed
    sport = integer(row["Source Port"])
    dport = integer(row["Destination Port"])
    if not 0 < sport <= 65535 or not 0 < dport <= 65535:
        raise ValueError("invalid port")
    endpoints = sorted((src + sport.to_bytes(2, "big"), dst + dport.to_bytes(2, "big")))
    key = day.encode() + b"\0" + b"".join(endpoints) + b"\x06"
    return hashlib.sha256(key).digest()[:16]


def split(key):
    bucket = int.from_bytes(key[:8], "big") % 10000
    return 0 if bucket < 7000 else 1 if bucket < 8500 else 2


def prepare(out, native, sources=SOURCE):
    if out.exists() and any(out.iterdir()):
        raise RuntimeError("v2 output already exists; preserve it")
    out.mkdir(parents=True, exist_ok=True)
    counts = collections.Counter()
    by_member = {}
    vectors, groups, labels, families = [], [], [], []
    group_labels = collections.defaultdict(set)
    for day, filename, expected in sources:
        path = Path(filename)
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"missing or changed cached source: {day}")
        member = collections.Counter()
        pending, meta = [], []

        def flush():
            if not pending:
                return
            process = subprocess.run([str(native)], input="\n".join(pending) + "\n",
                                     text=True, capture_output=True, timeout=30, check=True)
            output = process.stdout.splitlines()
            if len(output) != len(meta):
                raise ValueError("native output count mismatch")
            for answer, (key, family, extra) in zip(output, meta):
                if answer == "unknown":
                    member["native_rejected"] += 1
                    continue
                base = [float(v) for v in answer.split(",")]
                row = base + extra
                if len(row) != 15 or not np.isfinite(row).all():
                    raise ValueError("invalid native result")
                vectors.append(row)
                groups.append(key)
                labels.append(int(family != 0))
                families.append(family)
                group_labels[key].add(family)
                member["eligible_before_group_audit"] += 1
            pending.clear()
            meta.clear()

        with path.open(encoding="cp1252", newline="") as stream:
            reader = csv.reader(stream)
            header = [h.strip() for h in next(reader)]
            if len(header) != 85:
                raise ValueError("original 85-column schema required")
            for values in reader:
                member["source_rows"] += 1
                if len(values) != 85:
                    member["bad_width"] += 1
                    continue
                row = dict(zip(header, values))
                label = row["Label"].strip()
                if label not in FAMILIES:
                    member["unknown_label"] += 1
                    continue
                try:
                    if integer(row["Protocol"]) != 6:
                        member["unsupported_protocol"] += 1
                        continue
                    if not TIME.fullmatch(row["Timestamp"].strip()):
                        member["missing_or_invalid_timestamp"] += 1
                        continue
                    key = group(day, row)
                    f = integer(row["Total Fwd Packets"])
                    b = integer(row["Total Backward Packets"])
                    fb = integer(row["Total Length of Fwd Packets"])
                    bb = integer(row["Total Length of Bwd Packets"])
                    fm = integer(row["Fwd Packet Length Max"])
                    bm = integer(row["Bwd Packet Length Max"])
                    mx = integer(row["Max Packet Length"])
                    dur = integer(row["Flow Duration"])
                    if mx != max(fm, bm) or fm > 65495 or bm > 65495 or \
                       (not f and (fb or fm)) or (not b and (bb or bm)) or \
                       fm > fb or bm > bb or \
                       (fm and f <= 2**53 // fm and fb > f * fm) or \
                       (bm and b <= 2**53 // bm and bb > b * bm):
                        raise ValueError("inconsistent directional size")
                except (ValueError, KeyError, OverflowError):
                    member["invalid_identity_or_measurement"] += 1
                    continue
                pending.append(f"{f},{b},{fb+bb},{mx},{dur}")
                meta.append((key, FAMILIES.index(label), [float(f), float(b), float(fb), float(bb), float(fm), float(bm)]))
                if len(pending) == 4096:
                    flush()
            flush()
        by_member[day] = dict(member)
        counts.update(member)
        print(day, dict(member), flush=True)

    x = np.asarray(vectors, dtype=np.float64)
    g = np.asarray(groups, dtype="S16")
    y = np.asarray(labels, dtype=np.uint8)
    fam = np.asarray(families, dtype=np.uint8)
    mixed = {key for key, values in group_labels.items() if len(values) != 1}
    good = np.asarray([key not in mixed for key in groups], dtype=bool)
    excluded_mixed = int((~good).sum())
    x, g, y, fam = x[good], g[good], y[good], fam[good]
    assignment = np.fromiter((split(key) for key in g), dtype=np.uint8, count=len(g))
    support = {}
    for code, name in enumerate(FAMILIES):
        support[name] = [{"rows": int(((fam == code) & (assignment == part)).sum()),
                          "groups": int(len(np.unique(g[(fam == code) & (assignment == part)])))}
                         for part in range(3)]
    admitted = [name for name, parts in support.items() if name != "BENIGN" and
                all(p["rows"] >= 100 and p["groups"] >= 30 for p in parts)]
    readiness = bool(admitted and all(p["rows"] >= 1000 and p["groups"] >= 30 for p in support["BENIGN"]))
    if readiness:
        keep = np.isin(fam, [0] + [FAMILIES.index(name) for name in admitted])
        x, g, y, fam, assignment = x[keep], g[keep], y[keep], fam[keep], assignment[keep]
        for i, name in enumerate(("train", "validation", "holdout")):
            selected = assignment == i
            np.savez_compressed(out / f"{name}.npz", X=x[selected], y=y[selected], family=fam[selected], group=g[selected])
    audit = {"protocol": "sentinel.cic.known-family.v2", "source": by_member,
             "eligible_before_group_audit": len(vectors), "excluded_mixed_label_tuple_rows": excluded_mixed,
             "support_before_rare_family_exclusion": support, "target_families": admitted,
             "readiness": readiness, "feature_names": NAMES + list(EXT),
             "friday_accessed": False, "independent_recording_groups": False}
    (out / "AUDIT.json").write_text(json.dumps(audit, indent=2) + "\n")
    print(json.dumps({k: audit[k] for k in ("excluded_mixed_label_tuple_rows", "target_families", "readiness")}), flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--tuesday", type=Path, default=Path(SOURCE[0][1]))
    parser.add_argument("--wednesday", type=Path, default=Path(SOURCE[1][1]))
    parser.add_argument("--thursday", type=Path, default=Path(SOURCE[2][1]))
    args = parser.parse_args()
    sources = tuple((name, str(path), expected) for (name, _, expected), path in
                    zip(SOURCE, (args.tuesday, args.wednesday, args.thursday)))
    prepare(args.out, args.native.resolve(), sources)
