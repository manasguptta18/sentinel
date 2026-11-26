"""Predeclared feasibility baselines on frozen independent real-data splits."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

from common import ECO, FEATURES, sha256, write_json
from split import PARTITIONS, plan


def make_models():
    from sklearn.dummy import DummyClassifier
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.tree import DecisionTreeClassifier
    return {
        "Dummy": DummyClassifier(strategy="prior", random_state=42),
        "LogisticRegression": make_pipeline(StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)),
        "DecisionTree": DecisionTreeClassifier(max_depth=8, min_samples_leaf=2,
            class_weight="balanced", random_state=42),
        "RandomForest": RandomForestClassifier(n_estimators=100, max_depth=12,
            min_samples_leaf=2, class_weight="balanced", n_jobs=1, random_state=42),
    }


def evaluate_models(partitions):
    import numpy as np
    import sklearn
    from sklearn.dummy import DummyClassifier
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (average_precision_score, classification_report,
                                 confusion_matrix, f1_score)
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.tree import DecisionTreeClassifier

    results = {"sklearn_version": sklearn.__version__, "numpy_version": np.__version__,
               "seed": 42, "pr_auc_definition": "average precision, positive class Malicious",
               "threshold_policy": "estimator predict defaults, no test tuning", "experiments": {}}
    for tier, names in (("Eco", ECO), ("Precision", FEATURES)):
        indices = [FEATURES.index(name) for name in names]
        x_train = np.asarray(partitions["train"][0], dtype=np.float32)[:, indices]
        y_train = np.asarray(partitions["train"][1], dtype=np.int64)
        models = make_models()
        tier_results = {"features": names, "models": {}}
        for name, model in models.items():
            model.fit(x_train, y_train)
            metrics = {}
            for partition in ("validation", "test"):
                x = np.asarray(partitions[partition][0], dtype=np.float32)[:, indices]
                y = np.asarray(partitions[partition][1], dtype=np.int64)
                prediction = model.predict(x)
                scores = model.predict_proba(x)[:, list(model.classes_).index(1)]
                matrix = confusion_matrix(y, prediction, labels=[0, 1])
                tn, fp, fn, tp = (int(v) for v in matrix.ravel())
                metrics[partition] = {
                    "classification_report": classification_report(y, prediction, labels=[0, 1],
                        target_names=["Benign", "Malicious"], output_dict=True, zero_division=0),
                    "macro_f1": float(f1_score(y, prediction, average="macro")),
                    "pr_auc_ap": float(average_precision_score(y, scores)),
                    "confusion_matrix": matrix.tolist(),
                    "confusion_order": ["Benign", "Malicious"],
                    "false_positive_rate": fp / (tn + fp), "class_support": dict(Counter(map(str, y))),
                }
            tier_results["models"][name] = metrics
        results["experiments"][tier] = tier_results
    return results


def experiment(dataset, splits_path):
    dataset = Path(dataset)
    quality = json.loads((dataset.parent / "quality.json").read_text())
    manifest = json.loads((dataset.parent / "manifest.json").read_text())
    splits = json.loads(Path(splits_path).read_text())
    digest = sha256(dataset)
    if digest != quality["dataset_sha256"] or digest != splits["dataset_sha256"]:
        raise ValueError("dataset changed after quality audit or split freeze")
    if sha256(dataset.parent / "manifest.json") != quality["manifest_sha256"]:
        raise ValueError("manifest changed after quality audit")
    result = {"schema": "sentinel.ml-feasibility.v1", "dataset_sha256": digest,
              "split_sha256": sha256(splits_path), "origin": quality["origin"],
              "class_group_support": splits["class_group_support"]}
    if quality["origin"] != "public-real" or manifest["origin"] != "public-real":
        return {**result, "status": "blocked", "reasons": ["real independently grouped data is required"]}
    if splits["status"] != "ready":
        return {**result, "status": "blocked", "reasons": splits["reasons"]}
    # Recompute the metadata-only plan to detect modified/leaking assignments.
    expected = plan(dataset, splits["minimum_class_windows"])
    if expected != splits:
        raise ValueError("split assignment differs from the frozen deterministic grouping policy")
    partitions = {name: ([], []) for name in PARTITIONS}
    row_count = 0
    with open(dataset) as source:
        reader = csv.DictReader(source)
        for row in reader:
            row_count += 1
            if row_count > 200000:
                return {**result, "status": "blocked", "reasons": ["offline feasibility cap of 200000 rows exceeded"]}
            partition = splits["assignments"][row["session"]]
            partitions[partition][0].append([float(row[name]) for name in FEATURES])
            partitions[partition][1].append(int(row["label"]))
    return {**result, "status": "evaluated", **evaluate_models(partitions)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--splits", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    path = Path(args.output)
    if path.exists():
        raise ValueError("experiment output must be new")
    if json.loads(Path(args.splits).read_text())["status"] == "ready":
        raise ValueError("ready real-data evaluation requires a frozen protocol; use protocol.py then evaluate.py")
    result = experiment(args.dataset, args.splits)
    write_json(path, result)
    print(json.dumps({"status": result["status"], "reasons": result.get("reasons", [])}))


if __name__ == "__main__":
    main()
