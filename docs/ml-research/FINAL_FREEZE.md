# Final model freeze: preregistration checkpoint

28 November2026 (Asia/Kolkata). This document records the freeze **before new held-out performance access**. Later outcomes belong in FINAL_RESULTS.md, not a revised selection rule here.

Selected research model: **179-node pruned Decision Tree, probability>=0.6**, realized depth15,196 encoded inputs from the existing42 raw features. Artifact SHA256031f4dd389fe6d3ec7bc7055f001cf5168e7058a98b90a38ddde2c2f46c81bd2. The preprocessor and every comparison artifact are fixed in [artifact-manifest.json](final/artifact-manifest.json); [SELECTED_MODEL.json](final/SELECTED_MODEL.json) pins the selection independently of later results.

Primary acceptance: malicious recall>=90% **and** normal false-positive rate<=5%, on the full50,693 held-out rows using unrounded estimates. The selection is frozen even if either target fails. No training, probability calibration, threshold tuning, relabelling or model replacement may follow test inspection. Comparison models are diagnostic, not a new selection contest.

| Frozen point | Existing model | Threshold |
| --- | --- | --- |
| selected_tree@0.6 | 179-node pruned Decision Tree | 0.6 |
| selected_tree@0.5 | 179-node pruned Decision Tree | 0.5 |
| original_tree@0.5 | original depth16 leaf4 Decision Tree | 0.5 |
| forest@0.5 | original bounded64-tree Random Forest | 0.5 |
| forest@0.7 | original bounded64-tree Random Forest | 0.7 |
| dummy@0.5 | prior Dummy classifier | 0.5 |
| original_logistic@0.5 | original C1 unweighted Logistic Regression | 0.5 |
| optimized_logistic@0.5 | C10 balanced Logistic Regression | 0.5 |
| leaf16_tree@0.6 | larger-leaf validation quality anchor | 0.6 |
| direct_mlp@0.5 | direct196x32x1 MLP | 0.5 |
| distilled_mlp@0.5 | RF-distilled196x32x1 MLP | 0.5 |

The test is the existing prepared input-pattern-group holdout, not the publisher's official file split or an independent session/device/source holdout. Original dataset preparation accessed it for quality/transform checks only; no prior classifier performance was consumed. The final protocol fixes expected matrix SHA/shape, class support known from that old QC, label-source reconciliation, every metric and failure handling. No held-out features or labels were opened to create this freeze.

[protocol.json](final/protocol.json) SHA256aee567d8d638dd0f5b118053b0be694692201ae5387e53d720cae7f9f0966c15. Before the first new held-out read, publish this freeze and record its immutable GitHub commit. Mark the test permanently consumed in a separate append-only experiment ledger before opening arrays, even if a run then fails. Report all model points and unsuccessful outcomes, never silently skip them or call this test untouched again.

## Trusted laptop benchmark kit

The single bounded [kit archive](../../repro/sentinel-final-benchmark-kit.tar.xz) contains nine saved classifier artifacts, the existing preprocessor and an unchanged2048-row **validation-only** feature workload. It has no held-out test rows/labels, full dataset, raw PCAP or training checkpoints. Archive bytes: 1674552; SHA256 0f5703a80bb6a17f37a89e0f4e538738ee2569dd0c34164c9b4ff6e463814f51. [Archive receipt](final/archive.json), [payload manifest](final/artifact-manifest.json), [checksum file](../../repro/SHA256SUMS).

This is the explicit artifact-delivery exception to the repository's earlier no-model-binaries rule, authorized by the requested trusted reproduction/publication task. Original artifacts remain preserved outside Git. Source data follows the original UNSW academic-use/citation conditions documented in UNSW_DATA_AUDIT.md. Hashes are integrity/provenance checks against a trusted versioned checkout, not independent digital signatures. Joblib is deserialized only after archive/member checks; do not substitute untrusted model files or checksums.

From a trusted checkout of research/ml-first-compression on the Linux laptop (Python3.12 tested; package pins required):

```bash
cd sentinel
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
sha256sum -c repro/SHA256SUMS
python -m ml.final_eval verify-kit --output artifacts/verified-final-kit
# Outputs must be new. This command needs no dataset download and never accesses test data.
timeout 1200s python -m ml.final_eval benchmark --all --output artifacts/laptop-final-bench
python -c 'import json; r=json.load(open("artifacts/laptop-final-bench/benchmark-results.json")); print(r["workload_partition"]); print(r["records"].keys())'
```

Omit --all for the selected Tree@0.6 only. Both modes retain the exact model, preprocessor, input sample, probability threshold and timing method. Resource timings include pipeline and model-only scopes, batch1/batch256, two warm-ups/five repetitions, one CPU affinity/native thread and separate processes; CPU/time/RSS/machine receipts are written locally. They exclude feature capture/extraction and file/import loading. No C++ integration or inference deployment claim follows. No training command is needed.

46 automated tests passed before predictive test access; new checks cover unrounded joint gate boundaries, extended metrics, immutable model points, archive checksums/size limits, duplicate/path/link rejection, no pickle load during verification and absence of fitting/search calls in the final runner. Existing models, prep code, previous result manifests and25 frozen C++/build/test/workflow blobs remain unchanged.
