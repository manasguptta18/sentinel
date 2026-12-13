"""One frozen Random Forest check for the native one-second window protocol."""
import argparse
import collections
import csv
import hashlib
import json
import pickle
import resource
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

FEATURES = ("ip_version", "protocol_number", "packets", "ip_bytes", "syn", "rst",
            "unique_destination_ports")
TRAIN = {"CTU-IoT-Malware-Capture-34-1", "CTU-Honeypot-Capture-4-1",
         "CTU-Honeypot-Capture-7-1_Somfy-01"}
VALIDATION = {"CTU-IoT-Malware-Capture-20-1"}
TEST = {"CTU-IoT-Malware-Capture-21-1"}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def metrics(y, prediction):
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {"support": {"normal": int(tn + fp), "malicious": int(fn + tp)},
            "accuracy": float(accuracy_score(y, prediction)),
            "precision": float(precision_score(y, prediction, zero_division=0)),
            "recall": float(recall_score(y, prediction, zero_division=0)),
            "f1": float(f1_score(y, prediction, zero_division=0)),
            "false_positive_rate": float(fp / (tn + fp)) if tn + fp else None,
            "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists():
        parser.error("refusing to overwrite a prior result")
    quality = json.loads(args.dataset.with_suffix(".quality.json").read_text())
    if sha256(args.dataset) != quality["dataset_sha256"]:
        parser.error("dataset no longer matches the audited native export")
    partitions = {"train": ([], []), "validation": ([], []), "test": ([], [])}
    patterns = collections.defaultdict(set)
    cross = collections.defaultdict(set)
    with args.dataset.open(newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != ("session", "label", *FEATURES):
            parser.error("unexpected dataset feature schema")
        for row in reader:
            session = row["session"]
            split = ("train" if session in TRAIN else "validation" if session in VALIDATION
                     else "test" if session in TEST else None)
            if split is None:
                parser.error("unassigned recording")
            label = int(row["label"])
            if label not in (0, 1):
                parser.error("unknown class admitted")
            features = tuple(float(row[name]) for name in FEATURES)
            partitions[split][0].append(features)
            partitions[split][1].append(label)
            patterns[features].add(label)
            cross[features].add(split)
    for name, (_, labels) in partitions.items():
        counts = collections.Counter(labels)
        if counts[0] < 20 or counts[1] < 20:
            parser.error(f"{name} has fewer than 20 samples in a class")
    x_train, y_train = partitions["train"]
    model = RandomForestClassifier(n_estimators=100, max_depth=8, min_samples_leaf=5,
                                   class_weight="balanced_subsample", random_state=2026,
                                   n_jobs=1)
    begin = time.perf_counter()
    model.fit(np.asarray(x_train, dtype=np.float64), np.asarray(y_train, dtype=np.int8))
    training_seconds = time.perf_counter() - begin
    result = {"schema": "sentinel.realtime.rf-feasibility.v1",
              "dataset_sha256": quality["dataset_sha256"],
              "feature_names": FEATURES,
              "split_sessions": {"train": sorted(TRAIN), "validation": sorted(VALIDATION),
                                 "test": sorted(TEST)},
              "parameters": {"n_estimators": 100, "max_depth": 8, "min_samples_leaf": 5,
                             "class_weight": "balanced_subsample", "random_state": 2026,
                             "n_jobs": 1, "threshold": 0.5},
              "training_seconds": training_seconds,
              "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              "serialized_model_bytes": len(pickle.dumps(model, protocol=5)),
              "unique_feature_vectors": len(patterns),
              "conflicting_feature_vectors": sum(len(v) > 1 for v in patterns.values()),
              "feature_vectors_shared_across_splits": sum(len(v) > 1 for v in cross.values())}
    for name in ("train", "validation", "test"):
        values, labels = partitions[name]
        begin = time.perf_counter()
        probability = model.predict_proba(np.asarray(values, dtype=np.float64))[:, 1]
        elapsed = time.perf_counter() - begin
        result[name] = {**metrics(labels, probability >= 0.5),
                        "inference_seconds": elapsed,
                        "inference_us_per_row": 1e6 * elapsed / len(values)}
    result["deployment_guard_passed"] = all(
        result[name]["support"]["malicious"] >= 20 and
        result[name]["recall"] >= .9 and result[name]["false_positive_rate"] <= .1
        for name in ("validation", "test"))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"report": str(args.report), "validation": result["validation"],
                      "test": result["test"], "deployment_guard_passed": result["deployment_guard_passed"]},
                     sort_keys=True))


if __name__ == "__main__":
    main()
