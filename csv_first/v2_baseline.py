"""Single predeclared 500-tree known-family comparison; no Friday/test access."""
import argparse
import collections
import hashlib
import json
import os
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from .data import FAMILIES
from .train import metrics

SEED = 1729
CONFIG = dict(n_estimators=500, max_depth=20, min_samples_leaf=5,
              max_features="sqrt", bootstrap=True,
              class_weight="balanced_subsample", random_state=SEED, n_jobs=2)


def sampled_indices(y, family, group):
    """Take complete hashed groups; cap each supported attack family at 12k rows."""
    chosen = []
    for code in sorted(set(family) - {0}):
        available = np.flatnonzero(family == code)
        by_group = collections.defaultdict(list)
        for index in available:
            by_group[group[index]].append(int(index))
        budget = min(12000, sum(map(len, by_group.values())))
        for key in sorted(by_group):
            rows = by_group[key]
            if len(rows) <= budget:
                chosen.extend(rows)
                budget -= len(rows)
            if budget == 0:
                break
    malicious = len(chosen)
    by_group = collections.defaultdict(list)
    for index in np.flatnonzero(y == 0):
        by_group[group[index]].append(int(index))
    budget = malicious
    for key in sorted(by_group):
        rows = by_group[key]
        if len(rows) <= budget:
            chosen.extend(rows)
            budget -= len(rows)
        if budget == 0:
            break
    return np.asarray(sorted(chosen), dtype=np.int64)


def run(root):
    if (root / "BASELINE.json").exists() or any(root.glob("forest500_*.joblib")):
        raise RuntimeError("v2 baseline already exists; preserve it")
    audit = json.loads((root / "AUDIT.json").read_text())
    if not audit["readiness"]:
        raise RuntimeError("group/family readiness gate failed")
    data = {name: np.load(root / f"{name}.npz") for name in ("train", "validation", "holdout")}
    for a in data:
        for b in data:
            if a < b and np.intersect1d(np.unique(data[a]["group"]), np.unique(data[b]["group"])).size:
                raise ValueError("session group crosses partitions")
    sample = sampled_indices(data["train"]["y"], data["train"]["family"], data["train"]["group"])
    if len(sample) > 200000 or len(sample) == 0:
        raise ValueError("training sample budget")
    if np.count_nonzero(data["train"]["y"][sample]) == 0 or np.count_nonzero(data["train"]["y"][sample] == 0) == 0:
        raise ValueError("sample lost a class")
    result = {"protocol": "sentinel.cic.known-family.v2", "config": CONFIG,
              "training_sample_rows": len(sample),
              "training_sample_family": dict(collections.Counter(FAMILIES[i] for i in data["train"]["family"][sample])),
              "training_sample_sha256": hashlib.sha256(sample.tobytes()).hexdigest(),
              "source_npz_sha256": {n: hashlib.sha256((root / f"{n}.npz").read_bytes()).hexdigest() for n in data},
              "models": {}, "friday_accessed": False, "independent_test": False}
    np.save(root / "baseline_sample_indices.npy", sample)
    for name, width in (("forest500_nine", 9), ("forest500_directional15", 15)):
        model = RandomForestClassifier(**CONFIG)
        start_wall = time.perf_counter()
        start_cpu = time.process_time()
        model.fit(data["train"]["X"][sample, :width], data["train"]["y"][sample])
        fit_wall = time.perf_counter() - start_wall
        fit_cpu = time.process_time() - start_cpu
        scores = {}
        for part, batch in data.items():
            indices = sample if part == "train" else slice(None)
            proba = model.predict_proba(batch["X"][indices, :width])[:, 1]
            scores[part] = metrics(batch["y"][indices], proba, 0.5, batch["family"][indices])
        path = root / f"{name}.joblib"
        joblib.dump(model, path, compress=3)
        status = Path("/proc/self/status").read_text().splitlines()
        peak = next(int(s.split()[1]) for s in status if s.startswith("VmHWM:"))
        result["models"][name] = {"features": audit["feature_names"][:width],
                                  "fit_wall_s": fit_wall, "fit_cpu_s": fit_cpu,
                                  "peak_process_rss_kib_at_save": peak,
                                  "artifact_bytes": path.stat().st_size,
                                  "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                  "scores": scores}
        print(name, {part: (round(s["recall"], 4), round(s["fpr"], 4))
                     for part, s in scores.items()}, flush=True)
    result["gate_passed"] = any(all(result["models"][name]["scores"][part]["recall"] >= 0.9 and
                                    result["models"][name]["scores"][part]["fpr"] <= 0.1 and
                                    all(v["predicted_malicious_rate"] >= 0.5 for k, v in result["models"][name]["scores"][part]["families"].items() if k != "BENIGN")
                                    for part in ("validation", "holdout")) for name in result["models"])
    (root / "BASELINE.json").write_text(json.dumps(result, indent=2) + "\n")
    print("gate_passed", result["gate_passed"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    run(parser.parse_args().cache)
