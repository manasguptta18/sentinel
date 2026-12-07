"""Development-only Python/native parity for the frozen v2 tree."""
import argparse
import hashlib
import io
import json
import subprocess
import tempfile
from pathlib import Path

import joblib
import numpy as np

from .data import NAMES


def verify(root, binary):
    frozen = json.loads((root / "OPTIMIZATION.json").read_text())
    record = frozen["candidates"]["tree_pruned"]
    artifact = root / "optimized_tree_pruned.joblib"
    if hashlib.sha256(artifact.read_bytes()).hexdigest() != record["artifact_sha256"]:
        raise ValueError("frozen v2 artifact changed")
    model = joblib.load(artifact)
    train = np.load(root / "train.npz")
    index = np.load(root / "baseline_sample_indices.npy")
    if hashlib.sha256(index.tobytes()).hexdigest() != json.loads((root / "BASELINE.json").read_text())["training_sample_sha256"]:
        raise ValueError("fit sample changed")
    real = np.concatenate((train["X"][index, :9],
                           np.load(root / "validation.npz")["X"][:, :9],
                           np.load(root / "holdout.npz")["X"][:, :9]))
    probes = []
    for feature, split in zip(model.tree_.feature, model.tree_.threshold):
        if feature < 0 or split < 0:
            continue
        center = np.float32(split)
        for direction in (-np.inf, np.inf):
            row = np.zeros(9, dtype=np.float64)
            row[int(feature)] = max(0.0, float(np.nextafter(center, np.float32(direction))))
            probes.append(row)
    synthetic = np.asarray(probes, dtype=np.float64).reshape(-1, 9)
    all_rows = np.concatenate((real, synthetic))
    with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", dir=root, delete=True) as stream:
        np.savetxt(stream, all_rows, delimiter=",", header=",".join(NAMES), comments="", fmt="%.17g")
        stream.flush()
        native = subprocess.run([str(binary), stream.name], capture_output=True, text=True, check=True, timeout=120)
    answer = np.loadtxt(io.StringIO(native.stdout), delimiter=",", skiprows=1)
    if answer.shape != (len(all_rows), 2):
        raise ValueError("native output count or shape mismatch")
    python = model.predict_proba(all_rows)[:, 1]
    delta = np.abs(answer[:, 0] - python)
    allowed_unknown = np.abs(python - record["threshold"]) <= 1e-12
    labels = np.where(allowed_unknown, -1, (python >= record["threshold"]).astype(int))
    disagreements = int(np.count_nonzero(answer[:, 1].astype(int) != labels))
    if float(np.max(delta)) > 1e-12 or disagreements:
        raise ValueError(f"native parity failed: {float(np.max(delta))}, {disagreements}")
    result = {"real_development_rows": len(real), "synthetic_float32_branch_probes": len(synthetic),
              "max_absolute_probability_error": float(np.max(delta)), "guarded_label_mismatches": disagreements,
              "boundary_unknown": int(np.count_nonzero(answer[:, 1] == -1)),
              "model_sha256": record["artifact_sha256"], "friday_accessed": False}
    (root / "PARITY_V2.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    verify(args.cache, args.binary.resolve())
