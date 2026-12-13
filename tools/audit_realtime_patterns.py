"""Audit repeated native window vectors without fitting or changing a model."""
import argparse
import collections
import csv
import json
from pathlib import Path

FEATURES = ("ip_version", "protocol_number", "packets", "ip_bytes", "syn", "rst",
            "unique_destination_ports")
TRAIN = {"CTU-IoT-Malware-Capture-34-1", "CTU-Honeypot-Capture-4-1",
         "CTU-Honeypot-Capture-7-1_Somfy-01"}
VALIDATION = {"CTU-IoT-Malware-Capture-20-1"}
TEST = {"CTU-IoT-Malware-Capture-21-1"}


def audit(dataset):
    per_session = collections.defaultdict(lambda: collections.Counter())
    global_vectors = collections.defaultdict(collections.Counter)
    per_split = collections.defaultdict(lambda: collections.Counter())
    profile_support = collections.Counter()
    with dataset.open(newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != ("session", "label", *FEATURES):
            raise ValueError("unexpected feature schema")
        for row in reader:
            session, label = row["session"], int(row["label"])
            split = ("train" if session in TRAIN else "validation" if session in VALIDATION
                     else "test" if session in TEST else None)
            if split is None or label not in (0, 1):
                raise ValueError("unassigned or invalid row")
            vector = tuple(int(row[name]) for name in FEATURES)
            per_session[session][(label, vector)] += 1
            per_split[split][(label, vector)] += 1
            global_vectors[vector][label] += 1
            profile_support[(vector[0], vector[1], label)] += 1
    heldout = per_split["validation"] + per_split["test"]
    positive = collections.Counter({vector: count for (label, vector), count in heldout.items()
                                    if label == 1})
    dominant, count = positive.most_common(1)[0]
    rows = sum(sum(counts.values()) for counts in per_session.values())
    result = {
        "schema": "sentinel.realtime.vector-audit.v1",
        "rows": rows,
        "unique_vectors": len(global_vectors),
        "repeated_rows_beyond_first": rows - len(global_vectors),
        "vectors_with_both_labels": sum(len(counts) > 1 for counts in global_vectors.values()),
        "heldout_malicious_windows": sum(positive.values()),
        "heldout_malicious_unique_vectors": len(positive),
        "dominant_heldout_malicious_vector": dict(zip(FEATURES, dominant)),
        "dominant_heldout_malicious_count": count,
        "dominant_heldout_malicious_fraction": count / sum(positive.values()),
        "dominant_vector_training_benign": per_split["train"][(0, dominant)],
        "dominant_vector_training_malicious": per_split["train"][(1, dominant)],
        "ip_protocol_class_support": {f"IPv{version}/protocol-{protocol}/class-{label}": count
                                      for (version, protocol, label), count in sorted(profile_support.items())},
        "sessions": {session: {"normal": sum(n for (label, _), n in counts.items() if label == 0),
                               "malicious": sum(n for (label, _), n in counts.items() if label == 1),
                               "malicious_unique_vectors": len({vector for (label, vector), n in counts.items()
                                                                 if label == 1 and n})}
                     for session, counts in sorted(per_session.items())}}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("refusing to overwrite an earlier audit")
    result = audit(args.dataset)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
