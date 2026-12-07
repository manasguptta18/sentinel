"""Reproducible development-only inference benchmark, one frozen workload."""
import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import joblib
import numpy as np

from .data import NAMES


def peak_kib():
    return int(next(row.split()[1] for row in Path("/proc/self/status").read_text().splitlines()
                    if row.startswith("VmHWM:")))


def worker(root, name):
    frozen = json.loads((root / "BASELINE.json").read_text()) if name == "forest500_nine" else json.loads((root / "OPTIMIZATION.json").read_text())
    record = frozen["models"][name] if name == "forest500_nine" else frozen["candidates"]["tree_pruned"]
    artifact = root / ("forest500_nine.joblib" if name == "forest500_nine" else "optimized_tree_pruned.joblib")
    if hashlib.sha256(artifact.read_bytes()).hexdigest() != record["artifact_sha256"]:
        raise ValueError("model artifact changed")
    model = joblib.load(artifact)
    x = np.loadtxt(root / "benchmark-v2.csv", delimiter=",", skiprows=1)
    if x.shape != (2048, 9):
        raise ValueError("benchmark feature shape")
    checksum = 0.0
    start_wall, start_cpu = time.perf_counter(), time.process_time()
    for _ in range(32):
        checksum += float(model.predict_proba(x)[:, 1].sum())
    wall, cpu = time.perf_counter() - start_wall, time.process_time() - start_cpu
    one = time.perf_counter()
    for index in range(100):
        checksum += float(model.predict_proba(x[index:index + 1])[0, 1])
    single_ns = (time.perf_counter() - one) * 1e9 / 100
    print(json.dumps({"rows": 65536, "seconds": wall, "cpu_seconds": cpu,
                      "cpu_one_core_percent": 100 * cpu / wall, "peak_rss_kib": peak_kib(),
                      "ns_per_row": wall * 1e9 / 65536, "rows_per_s": 65536 / wall,
                      "single_row_ns": single_ns, "checksum": checksum}))


def run(root, native):
    if (root / "BENCHMARK_V2.json").exists():
        raise RuntimeError("v2 benchmark already exists; preserve it")
    validation = np.load(root / "validation.npz")["X"][:, :9]
    chosen = np.sort(np.random.default_rng(1729).choice(len(validation), 2048, replace=False))
    np.savetxt(root / "benchmark-v2.csv", validation[chosen], delimiter=",", header=",".join(NAMES), comments="", fmt="%.17g")
    workload_sha = hashlib.sha256((root / "benchmark-v2.csv").read_bytes()).hexdigest()
    results = {}
    for name in ("forest500_nine", "tree_pruned", "native_tree"):
        runs = []
        for _ in range(3):
            command = ([str(native), "--benchmark-repeats", "32", str(root / "benchmark-v2.csv")]
                       if name == "native_tree" else
                       [sys.executable, "-m", "csv_first.v2_benchmark", "--worker", name, "--cache", str(root)])
            process = subprocess.run(command, text=True, capture_output=True, check=True, timeout=120,
                                     env=dict(os.environ, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="2", MKL_NUM_THREADS="1"))
            runs.append(json.loads(process.stdout))
        median = {key: statistics.median(v[key] for v in runs) for key in runs[0]}
        results[name] = {"runs": runs, "median": median}
        print(name, median, flush=True)
    report = {"workload": {"rows_per_batch": 2048, "batch_repetitions": 32,
                           "total_scores": 65536, "single_row_calls": 100,
                           "single_row_scope": "100 distinct validation rows to prevent invariant-row hoisting",
                           "source": "validation only", "csv_sha256": workload_sha,
                           "threads_python_forest": 2, "native_threads": 1,
                           "timed_scope": "warm predict_proba / native predict; no model load or CSV parsing",
                           "peak_scope": "fresh process including runtime and workload"},
              "results": results, "native_executable_bytes": native.stat().st_size,
              "friday_accessed": False}
    (root / "BENCHMARK_V2.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker", choices=("forest500_nine", "tree_pruned"))
    args = parser.parse_args()
    if args.worker:
        worker(args.cache, args.worker)
    else:
        run(args.cache, args.native.resolve())
