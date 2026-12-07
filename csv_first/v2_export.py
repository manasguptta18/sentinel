"""Export only the v2 development-selected tree; never opens Friday data."""
import argparse
import hashlib
import json
from pathlib import Path

import joblib

from .export import header


def export(root, destination):
    frozen = json.loads((root / "OPTIMIZATION.json").read_text())
    if not frozen["gate_passed"] or frozen["selected"] != "tree_pruned":
        raise ValueError("unexpected or unselected v2 model")
    record = frozen["candidates"][frozen["selected"]]
    path = root / "optimized_tree_pruned.joblib"
    if hashlib.sha256(path.read_bytes()).hexdigest() != record["artifact_sha256"]:
        raise ValueError("selected artifact hash changed")
    model = joblib.load(path)
    if model.tree_.node_count != 105 or model.tree_.max_depth != 11 or record["features"] != list(range(9)):
        raise ValueError("unexpected tree or feature schema")
    pack = {"model": model, "features": record["features"], "threshold": record["threshold"]}
    text = header(pack, "sentinel.cic.known-family.v2.tree_pruned")
    if destination.exists() and destination.read_text() != text:
        raise RuntimeError("existing export differs; preserve it")
    destination.write_text(text)
    report = {"source_sha256": record["artifact_sha256"], "header_sha256": hashlib.sha256(text.encode()).hexdigest(),
              "header_bytes": len(text.encode()), "tree_nodes": model.tree_.node_count,
              "threshold": record["threshold"], "features": record["features"], "friday_accessed": False}
    (root / "EXPORT_V2.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    export(args.cache, args.out)
