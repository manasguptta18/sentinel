"""One frozen, development-only optimization comparison for v2."""
import argparse
import copy
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from .train import metrics
from .v2_baseline import SEED

THRESHOLDS = (0.3, 0.5, 0.7)


def run(root):
    if (root / "OPTIMIZATION.json").exists() or any(root.glob("optimized_*.joblib")):
        raise RuntimeError("v2 optimization already exists; preserve it")
    baseline = json.loads((root / "BASELINE.json").read_text())
    if not baseline["gate_passed"]:
        raise RuntimeError("baseline gate failed")
    selected = baseline["models"]["forest500_nine"]
    path = root / "forest500_nine.joblib"
    if hashlib.sha256(path.read_bytes()).hexdigest() != selected["artifact_sha256"]:
        raise ValueError("baseline artifact changed")
    reference = joblib.load(path)
    data = {n: np.load(root / f"{n}.npz") for n in ("train", "validation", "holdout")}
    ix = np.load(root / "baseline_sample_indices.npy")
    if hashlib.sha256(ix.tobytes()).hexdigest() != baseline["training_sample_sha256"]:
        raise ValueError("sample changed")
    x = data["train"]["X"][ix, :9]
    y = data["train"]["y"][ix]
    importance = reference.feature_importances_
    top8 = sorted(np.argsort(-importance, kind="stable")[:8].tolist())
    candidates = {}
    for size in (100, 250):
        forest = copy.copy(reference)
        forest.estimators_ = reference.estimators_[:size]
        forest.n_estimators = size
        candidates[f"prefix{size}"] = (forest, list(range(9)), False)
    candidates["tree_depth12"] = (DecisionTreeClassifier(max_depth=12, min_samples_leaf=5,
                                                           class_weight="balanced", random_state=SEED), list(range(9)), True)
    candidates["tree_pruned"] = (DecisionTreeClassifier(max_depth=20, min_samples_leaf=5,
                                                          ccp_alpha=0.0001, class_weight="balanced",
                                                          random_state=SEED), list(range(9)), True)
    candidates["top8_prefix100"] = (RandomForestClassifier(n_estimators=100, max_depth=20,
                                                              min_samples_leaf=5, max_features="sqrt",
                                                              bootstrap=True, class_weight="balanced_subsample",
                                                              random_state=SEED, n_jobs=2), top8, True)
    report = {"protocol": "sentinel.cic.known-family.v2", "reference": "forest500_nine",
              "reference_bytes": selected["artifact_bytes"], "top8_indices": top8,
              "training_importance": list(map(float, importance)), "candidates": {},
              "thresholds": list(THRESHOLDS), "friday_accessed": False,
              "independent_test": False}
    base_recall = {part: selected["scores"][part]["recall"] for part in ("validation", "holdout")}
    for name, (model, columns, fit) in candidates.items():
        start_wall = time.perf_counter()
        start_cpu = time.process_time()
        if fit:
            model.fit(x[:, columns], y)
        fit_wall = time.perf_counter() - start_wall
        fit_cpu = time.process_time() - start_cpu
        val = data["validation"]
        val_probability = model.predict_proba(val["X"][:, columns])[:, 1]
        options = [(threshold, metrics(val["y"], val_probability, threshold, val["family"]))
                   for threshold in THRESHOLDS]
        allowed = [(threshold, score) for threshold, score in options
                   if score["recall"] >= base_recall["validation"] - 0.02 and score["fpr"] <= 0.1]
        threshold, validation = max(allowed, key=lambda entry: (entry[1]["f1"], -entry[1]["fpr"])) if allowed else options[1]
        scores = {"validation": validation}
        for part in ("train", "holdout"):
            batch = data[part]
            indices = ix if part == "train" else slice(None)
            probability = model.predict_proba(batch["X"][indices][:, columns])[:, 1]
            scores[part] = metrics(batch["y"][indices], probability, threshold, batch["family"][indices])
        dest = root / f"optimized_{name}.joblib"
        joblib.dump(model, dest, compress=3)
        size = dest.stat().st_size
        passed = (size <= selected["artifact_bytes"] * 0.3 and
                  all(scores[part]["recall"] >= base_recall[part] - 0.02 and
                      scores[part]["fpr"] <= 0.1 for part in ("validation", "holdout")))
        report["candidates"][name] = {"features": columns, "threshold": threshold,
                                       "fit_wall_s": fit_wall, "fit_cpu_s": fit_cpu,
                                       "artifact_bytes": size,
                                       "artifact_sha256": hashlib.sha256(dest.read_bytes()).hexdigest(),
                                       "scores": scores, "passed": passed}
        print(name, size, threshold, {part: (round(s["recall"], 4), round(s["fpr"], 4)) for part, s in scores.items()}, passed, flush=True)
    passing = [(name, record) for name, record in report["candidates"].items() if record["passed"]]
    report["selected"] = min(passing, key=lambda item: item[1]["artifact_bytes"])[0] if passing else "forest500_nine"
    report["gate_passed"] = bool(passing)
    (root / "OPTIMIZATION.json").write_text(json.dumps(report, indent=2) + "\n")
    print("selected", report["selected"], "gate", report["gate_passed"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    run(parser.parse_args().cache)
