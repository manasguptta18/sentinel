"""Freeze independent session/device/capture components before ML fitting."""
import argparse
from collections import Counter
import csv
import hashlib
import itertools
import json
from pathlib import Path

from common import sha256, write_json

PARTITIONS = ("train", "validation", "test")


def plan(dataset, minimum=20):
    if minimum < 1:
        raise ValueError("minimum class support must be positive")
    dataset = Path(dataset)
    manifest = json.loads((dataset.parent / "manifest.json").read_text())
    sessions = manifest["sessions"]
    parent = {s["id"]: s["id"] for s in sessions}

    def root(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    owners = {}
    for session in sessions:
        for token in (("device", session["device_group"]), ("capture", session["capture_group"]),
                      ("digest", session["pcap"]["sha256"])):
            if token in owners:
                a, b = sorted((root(session["id"]), root(owners[token])))
                parent[b] = a
            owners[token] = session["id"]
    components = {s["id"]: root(s["id"]) for s in sessions}
    counts = {group: Counter() for group in set(components.values())}
    with open(dataset) as source:
        for row in csv.DictReader(source):
            if row["session"] not in components or row["label"] not in ("0", "1"):
                raise ValueError("unknown session or class")
            counts[components[row["session"]]][row["label"]] += 1
    support = {label: sum(c[label] > 0 for c in counts.values()) for label in ("0", "1")}
    result = {"schema": "sentinel.grouped-split.v1", "dataset_sha256": sha256(dataset),
              "minimum_class_windows": minimum, "components": components,
              "group_class_counts": {g: dict(c) for g, c in sorted(counts.items())},
              "class_group_support": support}
    reasons = [f"class {label} occurs in only {number} independent groups; three are required"
               for label, number in support.items() if number < 3]
    if reasons:
        return {**result, "status": "blocked", "reasons": reasons}
    groups = sorted(g for g, c in counts.items() if c)
    # At most ten groups are searched exhaustively. For a larger collection,
    # use the three largest supporters of each class and assign the rest to train.
    candidates = groups if len(groups) <= 10 else sorted({
        g for label in ("0", "1")
        for g in sorted(groups, key=lambda x: (-counts[x][label], x))[:3]})
    best = None
    total = sum(sum(c.values()) for c in counts.values())
    for choices in itertools.product(PARTITIONS, repeat=len(candidates)):
        assignments = dict.fromkeys(groups, "train")
        assignments.update(zip(candidates, choices))
        partition_counts = {name: Counter() for name in PARTITIONS}
        for group, partition in assignments.items():
            partition_counts[partition].update(counts[group])
        if any(partition_counts[p][label] < minimum for p in PARTITIONS for label in ("0", "1")):
            continue
        score = sum(abs(sum(partition_counts[p].values()) / total - fraction)
                    for p, fraction in zip(PARTITIONS, (0.6, 0.2, 0.2)))
        candidate = (score, choices, assignments, partition_counts)
        if best is None or candidate[:2] < best[:2]:
            best = candidate
    if best is None:
        return {**result, "status": "blocked",
                "reasons": ["no assignment meeting configured class support found within the deterministic search policy"]}
    assignments = {sid: best[2].get(group, "train") for sid, group in components.items()}
    return {**result, "status": "ready", "assignments": assignments,
            "partition_classes": {p: dict(c) for p, c in best[3].items()}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--minimum-class-windows", type=int, default=20)
    args = parser.parse_args()
    if args.minimum_class_windows < 1:
        parser.error("minimum class support must be positive")
    result = plan(args.dataset, args.minimum_class_windows)
    path = Path(args.output)
    if path.exists():
        raise ValueError("split output must be new to preserve frozen assignments")
    write_json(path, result)
    print(json.dumps({"status": result["status"], "reasons": result.get("reasons", [])}))


if __name__ == "__main__":
    main()
