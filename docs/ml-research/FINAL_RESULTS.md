# Final held-out evaluation and frozen research model

28 November 2026 (Asia/Kolkata). Branch research/ml-first-compression. **Final selected model: 179-node pruned Decision Tree, positive-class probability>=0.6. It passes the two predefined aggregate point-estimate targets on the 50,693 held-out rows.** No model, threshold, preprocessing, split or C++ implementation changed in response to these results.

## Outcome and acceptance

The frozen selected model has **91.81% malicious recall** (29,585/32,224) and **4.73% normal false positives** (874/18,469), meeting recall>=90% and FPR<=5%. Accuracy is 93.07%, malicious precision 97.13%, malicious F1 94.40% and macro-F1 92.66%. These are held-out prepared-table results, not independent-network or production deployment certification.

| Actual / predicted | Normal | Malicious |
| --- | ---: | ---: |
| Normal |17,595 |874 |
| Malicious |2,639 |29,585 |

Acceptance used the unrounded values recall 0.9181045183714002 and FPR 0.047322540473225407. The FPR margin is only 0.268 percentage points below 5%; no population guarantee is implied. The pass is the conjunction specified before evaluation, not a score or confidence envelope invented afterward. Source and Fuzzers weaknesses below remain material.

## Proof of the pre-test freeze

The comparison set, exact model/preprocessor/workload hashes, thresholds, metric definitions, source-label integrity checks, failure handling and acceptance rule were published in immutable GitHub commit [e21b54b](https://github.com/manasguptta18/sentinel/commit/e21b54b1777cc773a368d0b33f0567cacad7688a) **before the first new test-array read**. This includes the exact runner and trusted binary benchmark kit. [Original preregistration](FINAL_FREEZE.md), [protocol](final/protocol.json), [selected-model manifest](final/SELECTED_MODEL.json), [remote-freeze attestation](final/FREEZE_ATTESTATION.json).

Protocol SHA256:aee567d8d638dd0f5b118053b0be694692201ae5387e53d720cae7f9f0966c15. Model SHA256:031f4dd389fe6d3ec7bc7055f001cf5168e7058a98b90a38ddde2c2f46c81bd2. The test-access ledger records start/completion after the published freeze; it was marked permanently consumed before arrays were read. 9 unique frozen models produced predictions once, evaluated at 11 predetermined operating points. No best-test-model ranking or replacement logic exists in the runner.

The selected model remains fixed even though some comparison points have higher individual quality measures. [FINAL_MODEL_STATUS.json](final/FINAL_MODEL_STATUS.json) records the pass without altering [SELECTED_MODEL.json](final/SELECTED_MODEL.json). The [ledger](final/test-use-ledger.json) now permanently records consumed test performance. Original data-preparation QC and the earlier "test untouched" statements remain historical evidence, not a claim that this test can be reused for future selection.

## Test integrity and evaluation scope

The full held-out set contains **50,693 rows: 18,469 Normal and 32,224 malicious**, comprising 30,761 exact input groups. No observations were removed, relabelled, balanced, sampled or quarantined out of this final evaluation. Existing conflicting/coarse input patterns and multiplicity are retained.

The encoded test matrix matched its previously published preparation checksum. Every target/family annotation was independently aligned with the original pinned CSV source row, and transforming its 42 allowed raw feature columns with the existing train-fitted preprocessor matched the entire 196-column test matrix exactly. No source IDs, labels or attack-family metadata entered classifier inputs. The test-label file checksum was first recorded after freeze and is now published together with the independent source-row reconciliation; it is not presented as an earlier publisher-attested checksum. [Integrity receipt](final/test-integrity.json).

This is the existing **input-pattern-group held-out partition of pooled prepared UNSW tables**, not the publisher's official filename split. The source filenames training-set/testing-set have reversed sizes in the corroborated copies, as documented earlier; a source stratum named testing-set is not a second held-out evaluation. The publisher download was 403; source copies are independently corroborated redistributions with pinned bytes, not authenticated publisher-release checksums. Original academic-use/citation conditions apply.

Exact raw/encoded input groups do not overlap training/validation/test according to the frozen assignment protocol. However, source sessions/devices/timestamps and native contextual-history boundaries are unavailable. Related flows, lab TTL/service/sequence shortcuts and capture-specific structure may still cross partitions. This final test therefore does not establish unseen-device/session/network, IPv6 or live C++ input compatibility.

## Complete frozen-model comparison

Positive class is malicious. Precision/recall/F1 below are malicious-class measures; macro-F1 weights Normal/malicious equally. AP is average precision, the step-integral PR area. Trapezoidal PR-AUC, ROC-AUC, both-class metrics, balanced accuracy, weighted F1, specificity/FNR, MCC and every confusion matrix are retained in [results.json](final/results.json) and [test-metrics.csv](final/test-metrics.csv).

| Frozen model / threshold | Accuracy | Precision | Recall | F1 | Macro-F1 | FPR | AP | 90%/5% joint gate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Selected pruned Tree /0.6** | 93.07% | 97.13% | 91.81% | 94.40% | 92.66% | 4.73% | 99.07% | PASS |
| Same pruned Tree /0.5 | 93.47% | 94.50% | 95.27% | 94.88% | 92.93% | 9.68% | 99.07% | FAIL |
| Original Tree /0.5 | 93.49% | 95.63% | 94.05% | 94.84% | 93.01% | 7.50% | 98.08% | FAIL |
| Original RF /0.5 | 93.95% | 94.87% | 95.65% | 95.26% | 93.45% | 9.02% | 99.39% | FAIL |
| Same RF /0.7 | 92.94% | 98.40% | 90.36% | 94.21% | 92.58% | 2.57% | 99.39% | PASS |
| Dummy /0.5 | 63.57% | 63.57% | 100.00% | 77.73% | 38.86% | 100.00% | 63.57% | FAIL |
| Original LR /0.5 | 90.15% | 88.91% | 96.54% | 92.57% | 88.98% | 21.00% | 98.49% | FAIL |
| Optimized LR /0.5 | 90.40% | 93.75% | 90.97% | 92.34% | 89.75% | 10.59% | 98.54% | FAIL |
| Larger-leaf Tree /0.6 | 93.40% | 97.09% | 92.39% | 94.68% | 93.00% | 4.84% | 98.80% | PASS |
| Direct MLP /0.5 | 92.59% | 95.31% | 92.92% | 94.10% | 92.08% | 7.98% | 99.09% | FAIL |
| Distilled MLP /0.5 | 92.95% | 95.54% | 93.26% | 94.38% | 92.45% | 7.60% | 99.17% | FAIL |

All failures are retained. The Dummy's 100% malicious recall simply flags every normal row; its specificity and MCC are zero. Both LR variants, the original tree, both MLPs, the original RF0.5 and the selected tree's0.5 alternative fail the 5% FPR condition. Three points pass the aggregate pair:the selected tree0.6, larger-leaf tree0.6 and forest0.7. These comparator checks are descriptive; no model or operating threshold was changed after reading the test.

The larger-leaf tree has slightly higher recall/macro-F1 at about 8.8x model bytes, and RF0.7 has fewer false alarms but lower recall and much greater inference cost. The original RF0.5 has stronger recall (95.65%) but fails FPR (9.02%). Do not label the selected tree as equivalent-quality RF compression: it exchanges some recall for fewer false alarms and much smaller model storage. Its 0.5 alternative has 95.27% recall but 9.68% FPR, so is not substituted for the frozen 0.6 selection.

Selected-model additional measures:

| Measure | Held-out value |
| --- | --- |
| balanced_accuracy | 93.54% |
| normal_precision | 86.96% |
| normal_recall | 95.27% |
| normal_f1 | 90.92% |
| weighted_f1 | 93.13% |
| fnr | 8.19% |
| roc_auc | 98.60% |
| pr_auc_trapezoidal | 99.17% |
| MCC | 0.855701 |

Every point's full confusion counts:

| Point | TN | FP | FN | TP |
| --- | --- | --- | --- | --- |
| **Selected pruned Tree /0.6** | 17595 | 874 | 2639 | 29585 |
| Same pruned Tree /0.5 | 16681 | 1788 | 1523 | 30701 |
| Original Tree /0.5 | 17084 | 1385 | 1916 | 30308 |
| Original RF /0.5 | 16803 | 1666 | 1401 | 30823 |
| Same RF /0.7 | 17995 | 474 | 3105 | 29119 |
| Dummy /0.5 | 0 | 18469 | 0 | 32224 |
| Original LR /0.5 | 14590 | 3879 | 1115 | 31109 |
| Optimized LR /0.5 | 16514 | 1955 | 2909 | 29315 |
| Larger-leaf Tree /0.6 | 17576 | 893 | 2451 | 29773 |
| Direct MLP /0.5 | 16996 | 1473 | 2282 | 29942 |
| Distilled MLP /0.5 | 17065 | 1404 | 2172 | 30052 |

## Per-attack recall and remaining detection weaknesses

These are binary malicious-detection recalls inside original attack families, not multiclass identification scores. Full all-model supports/detections/misses are in [per-attack-recall.csv](final/per-attack-recall.csv), including every unsuccessful comparison.

| Attack family | Selected-model support | Detected | Missed | Selected recall |
| --- | --- | --- | --- | --- |
| Analysis | 544 | 457 | 87 | 84.01% |
| Backdoor | 469 | 463 | 6 | 98.72% |
| DoS | 3299 | 3229 | 70 | 97.88% |
| Exploits | 9140 | 8905 | 235 | 97.43% |
| Fuzzers | 4756 | 2571 | 2185 | 54.06% |
| Generic | 11017 | 11005 | 12 | 99.89% |
| Reconnaissance | 2674 | 2643 | 31 | 98.84% |
| Shellcode | 286 | 273 | 13 | 95.45% |
| Worms | 39 | 39 | 0 | 100.00% |

Fuzzers recall is only 54.06%; 2185 of 2639 total missed malicious rows (82.8%) are Fuzzers. Analysis recall is 84.01%. An aggregate 90% recall pass therefore does not mean robust detection of every attack type. Worms has 39 rows; 39/39 is not broad evidence of reliable Worm detection. Labels, features or thresholds were not adjusted to conceal these shortcomings.

| Family | Original Tree0.5 | Selected0.6 | RF0.5 | RF0.7 | Direct MLP0.5 | Distilled MLP0.5 |
| --- | --- | --- | --- | --- | --- | --- |
| Analysis | 84.93% | 84.01% | 85.11% | 79.04% | 83.82% | 84.19% |
| Backdoor | 99.36% | 98.72% | 100.00% | 98.93% | 98.08% | 97.87% |
| DoS | 98.27% | 97.88% | 99.82% | 98.39% | 97.42% | 98.24% |
| Exploits | 97.74% | 97.43% | 99.20% | 97.26% | 98.04% | 98.44% |
| Fuzzers | 68.12% | 54.06% | 74.12% | 45.58% | 62.59% | 62.87% |
| Generic | 99.82% | 99.89% | 99.99% | 99.90% | 99.94% | 99.95% |
| Reconnaissance | 99.33% | 98.84% | 99.93% | 97.91% | 95.59% | 96.75% |
| Shellcode | 95.45% | 95.45% | 97.55% | 90.21% | 94.06% | 94.41% |
| Worms | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |

## Source and duplicate-pattern sensitivity

The selected model's source-stratum FPR is **3.18% versus 7.10%**; the global 5% target is not met uniformly. These strata are original prepared-file subsets, not independent recording groups. Real deployment prevalence could also differ greatly from this attack-heavy test, so observed97.13% malicious precision must not be transferred to mostly-normal laptop traffic.

| Point | Row-weighted macro-F1 | Inverse-pattern-frequency macro-F1 |
| --- | --- | --- |
| **Selected pruned Tree /0.6** | 92.66% | 89.61% |
| Same pruned Tree /0.5 | 92.93% | 90.32% |
| Original Tree /0.5 | 93.01% | 90.41% |
| Original RF /0.5 | 93.45% | 91.05% |
| Same RF /0.7 | 92.58% | 89.39% |
| Dummy /0.5 | 38.86% | 30.82% |
| Original LR /0.5 | 88.98% | 85.27% |
| Optimized LR /0.5 | 89.75% | 85.42% |
| Larger-leaf Tree /0.6 | 93.00% | 90.23% |
| Direct MLP /0.5 | 92.08% | 88.73% |
| Distilled MLP /0.5 | 92.45% | 89.41% |

Repeated easy patterns affect row-weighted scores; the selected model falls from 92.66% macro-F1 to 89.61% when each held-out input pattern receives equal total weight. This is a descriptive sensitivity, not a new acceptance rule or proof of session independence. Correlated observations and missing real group identities make ordinary IID confidence claims inappropriate. No such population guarantee is attached to the point-estimate pass.

## Actual resource trade-offs

Resources were measured afresh for **all 11 frozen operating points before opening held-out arrays**, using the unchanged 2048-row validation workload in the kit. Timings are not scored against test labels and do not change model selection. Every candidate has the same preprocessor, workload/slices, one allowed CPU affinity, one native/model thread, two warm-ups and five repetitions, with fresh separate worker processes.

| Frozen point | Model bytes | Model+prep bytes | Peak process MiB | Model-only batch1 p50 ms | Pipeline batch1 p50 / p95 ms | Pipeline batch1 CPU us/row | Pipeline batch256 CPU us/row |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Selected pruned Tree /0.6** | 15657 | 22649 | 130.85 | 0.0765 | 4.0813 / 5.9947 | 4284.2 | 19.42 |
| Same pruned Tree /0.5 | 15657 | 22649 | 130.87 | 0.0788 | 4.0961 / 5.7147 | 4228.9 | 17.58 |
| Original Tree /0.5 | 222217 | 229209 | 131.06 | 0.0765 | 4.1000 / 6.1729 | 4335.8 | 23.48 |
| Original RF /0.5 | 9365321 | 9372313 | 148.38 | 3.5526 | 7.3040 / 10.3449 | 7734.0 | 42.58 |
| Same RF /0.7 | 9365321 | 9372313 | 148.37 | 3.5074 | 7.8047 / 13.9263 | 8495.6 | 48.83 |
| Dummy /0.5 | 583 | 7575 | 130.81 | 0.1346 | 4.1545 / 6.7913 | 4705.5 | 17.58 |
| Original LR /0.5 | 2415 | 9407 | 130.80 | 0.0519 | 5.0692 / 11.7523 | 6796.7 | 36.07 |
| Optimized LR /0.5 | 2415 | 9407 | 130.79 | 0.0556 | 4.7648 / 10.7638 | 4998.6 | 19.56 |
| Larger-leaf Tree /0.6 | 138057 | 145049 | 131.34 | 0.0781 | 4.4450 / 9.3170 | 4500.0 | 19.57 |
| Direct MLP /0.5 | 108587 | 115579 | 130.94 | 0.0526 | 4.3614 / 7.6403 | 4668.3 | 33.30 |
| Distilled MLP /0.5 | 108587 | 115579 | 130.94 | 0.0516 | 4.3634 / 10.0944 | 4374.8 | 21.48 |

The selected tree is 14.2x smaller than the original tree and 598x smaller than RF as a model artifact. Including the common 6992-byte preprocessor gives 22,649 bytes, versus 229,209 for the original tree and 9,372,313 for RF. These totals exclude code/runtime/data/threshold-manifest installation footprint. Joblib sizes are uncompressed; the 1.67 MB transfer archive is not the model-size metric.

Pruning does **not** demonstrate a meaningful pipeline CPU/RAM improvement over the original tree in this Python measurement:their costs are close. Compared with RF0.5, the selected model uses about 130.85 versus 148.38 MiB peak process RAM and about 4.08 versus 7.30 ms median pipeline batch-one latency. Median pipeline CPU cost is 4.284 versus 7.734 ms/row, or 19.42 versus 42.58 us/row at batch256. Python/libraries/preprocessing dominate small models, so model-file ratios must not be advertised as equivalent RAM/CPU/speed ratios.

[All timing repetitions, ranges, throughput, CPU%,RSS snapshots and thread counts](final/benchmark-results.json), [summary CSV](final/resources.csv), [machine receipt](final/benchmark-machine.json). Measurements are x86_64 Linux cloud Python/scikit-learn, **not Omarchy laptop or complete IDS measurements**. They exclude packet capture/feature extraction, CSV/model/import loading and slice creation. Short busy-loop CPU% is not idle-inclusive laptop utilization; virtual clock accounting can exceed 100% without actual extra cores. Fixed order, shared-host contention, caching, GC and five repetitions limit precision; differences between thresholds of the same model need not reflect genuine cost changes.

The MLP artifacts include their disclosed native backup arrays/metadata; active networks remain 6337 parameters. Only optimizer/history state was removed in that earlier experiment, with verified probability parity. No artifact was edited, pruned, quantized or repackaged into different learned parameters after test inspection.

## Trusted artifacts and simple laptop commands

The frozen [sentinel-final-benchmark-kit.tar.xz](../../repro/sentinel-final-benchmark-kit.tar.xz) is **1,674,552 bytes**. SHA256:

`0f5703a80bb6a17f37a89e0f4e538738ee2569dd0c34164c9b4ff6e463814f51`

It contains nine saved model artifacts, preprocessor, validation-only workload and manifest, with no full dataset, held-out rows/labels, raw PCAP or training checkpoints. Exact model and payload hashes are in [artifact-manifest.json](final/artifact-manifest.json). It was published in the pre-test freeze commit; no retraining or access to cloud caches is required on the laptop. This single bounded archive is the explicit artifact-delivery exception to earlier Git exclusions. All previous caches/models and the original Git bundle remain preserved.

Use a trusted checkout of research/ml-first-compression containing this final report. Hashes provide integrity anchored in that versioned repository; they are not independent digital signatures. The loader verifies the archive and every permitted member, rejects unsafe paths/links/duplicates/oversize content, and only then deserializes trusted joblib. Do not substitute an untrusted pickle or checksum list.

```bash
cd sentinel
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
sha256sum -c repro/SHA256SUMS
python -m ml.final_eval verify-kit --output artifacts/verified-final-kit
# Output directories must be new. --all repeats all 11 frozen operating points.
# No dataset download, training or held-out test access occurs here.
timeout 1200s python -m ml.laptop_benchmark --all --output artifacts/laptop-final-bench
python -c 'import json; r=json.load(open("artifacts/laptop-final-bench/benchmark-results.json")); print(r["workload_partition"]); print(r["records"]["selected_tree@0.6"])'
```

Omit --all to benchmark only Selected Tree@0.6. Python 3.12 and pinned package versions were tested; if the laptop's default Python cannot install those pins, use a Python 3.12 virtual environment rather than changing frozen artifact versions. The portable benchmark-only driver tolerates absent root-cgroup quota files and records null/not-visible metadata instead of inventing limits. Its selected-only path was actually smoke-tested in the cloud. It uses the exact same frozen benchmark worker and never calls the evaluator or opens test data. The preregistered evaluator source and acceptance rule remain unchanged.

The archive is also preserved as /workspace/shared/downloads/sentinel-final-benchmark-kit.tar.xz for clients supporting Save as. Persistent GitHub download/checkout is preferable if the cloud workspace is later removed.

## Verification, status and next task

The preregistration had 46 passing tests before test access; final validation has 47 after adding portable-host metadata coverage. Tests cover numeric metrics/gate boundaries, fixed model points, forbidden fitting/search calls, archive corruption/path/link/duplicate/size/payload guards, no deserialization during verification, existing feature/preprocessing contracts and earlier ML regressions. [Independent verification and full test output](final/verification.json) reconcile every final metric/confusion matrix/per-family count, model/preprocessor hashes, source-label alignment, group isolation, resource alias/threshold/workload identity and chronology. The 25 frozen C++/build/test/workflow blobs remain unchanged. These are local test results, not a new GitHub CI claim.

**Final research model is frozen and its predefined aggregate held-out gate passes.** This does not certify all attack families, all source strata, unseen environments or live feature extraction. The held-out test is now permanently consumed and may not guide further training, model selection or threshold tuning. Replaying these frozen comparisons is verification, not a fresh test; future modified detectors need new independent evaluation evidence.

Next practical work is to collect the laptop resource receipt with the supplied kit and decide separately whether the known false-alarm/Fuzzers limitations are acceptable for the intended research/deployment scope. Any later C++ feature/runtime integration requires explicit authorization and exact input/preprocessor parity validation. No C++ engine, advanced networking or new model training was started.
