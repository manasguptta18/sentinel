# UNSW-NB15 baseline training and validation results

**Final checkpoint:** [FINAL_RESULTS.md](FINAL_RESULTS.md) now records the preregistered held-out evaluation. The test is permanently consumed; earlier statements below about untouched/test-unused status describe their historical checkpoint only. Models and previous machine-readable results are preserved.

**Later experiment:** [Compact-model tuning](TUNING_RESULTS.md) uses a separately predeclared grid and low-FPR policy. The fixed-threshold baseline evidence and selection below remain the original checkpoint; no historical model/result is overwritten.

28 November 2026 (Asia/Kolkata), research/ml-first-compression, continuing GitHub 65a2b77. **Four bounded baselines were trained; the final test was not evaluated. No compression or C++ changes.**

## Decision in simple English

**Use the bounded 64-tree Random Forest as the initial uncompressed research reference. Keep the naturally small Decision Tree as a serious competitor.** The choice follows the rule fixed before any fits; it is not a claim that the forest is safe to deploy. Its9.38% false-positive rate means about 9 out of 100 normal validation observations are flagged, and it misses about one quarter of Fuzzers. These limitations must accompany any later compression result.

The tree is about 42 times smaller as a model artifact, has a lower false-positive rate and is much cheaper for model-only batch-one inference. However, malicious recall is 1.76 percentage points below the forest, exceeding the predeclared one-point allowance. It cannot be silently substituted as an equivalent-quality baseline. A later compressed candidate must be compared with this naturally compact tree too, not just with the forest.

## Frozen inputs and experiment contract

The existing audited UNSW alternative prepared pair, hashes and split were reused without new downloads:156,357 training rows, 50,623 validation rows, 42 raw inputs and 196 encoded float64 sparse columns. See [source/data audit](UNSW_DATA_AUDIT.md) for authenticity limits, conflicting labels and the explicitly pooled group split. This is not the official train/test protocol or independent recording/device evidence.

The existing train-fitted preprocessor was loaded, **never refitted**. Its original 6992-byte file, train/validation matrices, labels and assignments are pinned in [protocol.json](baselines/protocol.json). Validation source IDs/row numbers were joined to source records; non-validation CSV records were skipped before DataFrame construction. Transforming the selected validation inputs reproduced every value of the frozen validation matrix exactly. Entire source CSV bytes were hashed for integrity, not used as test feature inputs. No test.npz or test-labels.npy was opened, no test record was transformed/predicted, and no test performance influenced selection. Prior test access was QC-only as documented at the earlier checkpoint.

The target is malicious=1, normal=0. All candidates use the same fixed probability threshold **>=0.5**, including ties. No threshold search, resampling, class rebalancing, feature changes, calibration, hyperparameter sweep or seed search was performed. All training rows and their original multiplicities/labels remain. One fit per candidate, seed 20261128, one CPU thread. No classifier fitting occurs in the new unit tests.

| Candidate | Fixed configuration |
| --- | --- |
| Dummy |strategy=prior; always predicts the majority malicious class at this threshold |
| Logistic Regression |C=1,lbfgs,max_iter=1000,tol=1e-4,class_weight=None; converged in 206 iterations |
| Decision Tree |max_depth=16,min_samples_leaf=4,max_leaf_nodes=2048,class_weight=None |
| Random Forest |64 trees,max_depth=16,min_samples_leaf=2,max_leaf_nodes=1024,max_features=sqrt,bootstrap=True,n_jobs=1,class_weight=None |

All models converged/completed without warnings. Each worker had a 240-second wall deadline,180-second CPU soft limit and 1536 MiB RSS monitor. Capacity was bounded for a manageable reference, not enlarged to advertise future compression ratios. The literal protocol was written before fitting; its SHA256 is026cd1c6ab9c45d3f81efe13cb338c4181522b96b3cb92c292a704c771ce7271. Training/validation counts, input hashes, parameters, metrics, artifact hashes and timing repetitions are in [results.json](baselines/results.json). Models and row-level predictions remain outside Git.

## Validation quality

Precision, recall and F1 below refer to malicious traffic; macro-F1 gives both binary classes equal weight. PR-AUC means **average precision**, the step integral, not trapezoidal PR area. Both are retained in JSON/CSV; a constant dummy's trapezoidal area is misleadingly 81.65%, while its average precision is the 63.30% malicious prevalence. Do not treat these as equivalent definitions.

| Model | Accuracy | Precision | Recall | F1 | Macro-F1 | FPR | PR-AUC (AP) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Dummy | 63.30% | 63.30% | 100.00% | 77.53% | 38.76% | 100.00% | 63.30% |
| Logistic Regression | 90.26% | 88.75% | 96.89% | 92.64% | 89.11% | 21.19% | 98.52% |
| Decision Tree | 93.43% | 95.64% | 93.90% | 94.76% | 92.98% | 7.38% | 97.90% |
| Random Forest | 93.81% | 94.62% | 95.66% | 95.14% | 93.31% | 9.38% | 99.36% |

Confusion-matrix rows are actual normal/malicious, columns predicted normal/malicious:

| Model | TN | FP | FN | TP |
| --- | --- | --- | --- | --- |
| Dummy | 0 | 18579 | 0 | 32044 |
| Logistic Regression | 14642 | 3937 | 996 | 31048 |
| Decision Tree | 17208 | 1371 | 1955 | 30089 |
| Random Forest | 16837 | 1742 | 1392 | 30652 |

The forest's high 99.36% ranking AP does not eliminate false alarms at the fixed0.5 threshold. No threshold adjustment was made after seeing these results. The dummy's100% malicious recall is useless by itself: it flags every normal row too. Logistic Regression is tiny but has 21.19% false positives, so fails the declared reference gate.

## Detection by original attack family

These are binary malicious-detection recalls within each original family, not multiclass family-identification accuracies. Missing attacks and exact counts are retained in JSON. Normal support is 18,579; its false-positive rate is in the main table.

| Attack family | Validation support | Dummy | Logistic Regression | Decision Tree | Random Forest |
| --- | --- | --- | --- | --- | --- |
| Analysis | 531 | 100.00% | 95.29% | 85.31% | 85.31% |
| Backdoor | 487 | 100.00% | 97.95% | 99.59% | 100.00% |
| DoS | 3165 | 100.00% | 98.20% | 98.77% | 99.91% |
| Exploits | 8747 | 100.00% | 97.59% | 97.66% | 99.15% |
| Fuzzers | 4938 | 100.00% | 87.51% | 68.10% | 75.19% |
| Generic | 11299 | 100.00% | 99.93% | 99.84% | 99.97% |
| Reconnaissance | 2560 | 100.00% | 97.77% | 99.38% | 99.88% |
| Shellcode | 283 | 100.00% | 96.11% | 92.58% | 97.88% |
| Worms | 34 | 100.00% | 100.00% | 97.06% | 100.00% |

The forest misses 1225 of 4938 Fuzzers:88% of its 1392 total false negatives. Analysis recall is 85.31%. A perfect 34/34 Worm result is weak evidence with this small, correlated support, not a guarantee of broad Worm detection.

## Duplicate sensitivity and source bias

Identical raw/encoded input groups do not cross the frozen splits. Nevertheless, repeating easy patterns can inflate row-weighted scores. Giving every validation input pattern total weight1 produces:

| Model | Ordinary macro-F1 | Inverse-pattern-frequency macro-F1 |
| --- | --- | --- |
| Dummy | 38.76% | 30.67% |
| Logistic Regression | 89.11% | 85.56% |
| Decision Tree | 92.98% | 90.27% |
| Random Forest | 93.31% | 90.88% |

There are 416 validation rows in patterns carrying both binary labels. Forest macro-F1 on this ambiguous subset is 51.21%; coarse features can represent both behaviours. These rows were neither discarded nor relabelled.

The two file strata are validation subsets, **not independent held-out recording groups**:

| Model | Source filename | Macro-F1 | Recall | FPR |
| --- | --- | --- | --- | --- |
| Dummy | UNSW_NB15_testing-set.csv | 40.28% | 100.00% | 100.00% |
| Dummy | UNSW_NB15_training-set.csv | 35.29% | 100.00% | 100.00% |
| Logistic Regression | UNSW_NB15_testing-set.csv | 92.41% | 96.88% | 13.61% |
| Logistic Regression | UNSW_NB15_training-set.csv | 82.63% | 96.93% | 32.62% |
| Decision Tree | UNSW_NB15_testing-set.csv | 92.67% | 92.66% | 5.07% |
| Decision Tree | UNSW_NB15_training-set.csv | 93.39% | 97.12% | 10.86% |
| Random Forest | UNSW_NB15_testing-set.csv | 93.71% | 94.66% | 6.12% |
| Random Forest | UNSW_NB15_training-set.csv | 92.39% | 98.25% | 14.29% |

The forest's normal false-positive rate differs substantially by source filename (14.29% versus6.12%). This flags distribution dependence. Source filenames, attack_cat, IDs, group hashes and partition names are never model inputs. Native rolling 100-connection statistics and lab/scenario patterns can still create dependence without session/time metadata.

A descriptive forest impurity-importance audit assigns 11.32% to sttl and 10.61% to ct_state_ttl. This is consistent with concern about TTL/lab shortcuts, but impurity importance is biased and not causal evidence. [All importances](baselines/forest-impurity-diagnostic.json) are diagnostic only; no feature was selected/removed and no model refitted. Source/session independence cannot be repaired by this analysis.

## Storage, training cost and RAM

The machine was an x86_64 cloud Intel Xeon Platinum8573C, Linux6.18.57, Python3.12.14. Cgroup quota was two CPU equivalents and 8 GiB RAM; workers were pinned to one permitted CPU and BLAS/OpenMP/model threads limited to one. These are **cloud measurements, not Omarchy laptop results**. [Exact runtime versions and machine receipt](baselines/run-start.json).

Artifact sizes use joblib compress=0: actual uncompressed serialized bytes, no ZIP/gzip size claims. The same6992-byte preprocessor is included in each pipeline total. Loaded Python/sklearn/runtime RAM dominates small model artifacts.

| Model | Model bytes | Model+preprocessor bytes | Fit wall s | Fit CPU s | Inference process peak MiB |
| --- | --- | --- | --- | --- | --- |
| Dummy | 583 | 7575 | 0.0099 | 0.0120 | 130.50 |
| Logistic Regression | 2415 | 9407 | 3.1227 | 3.1239 | 130.49 |
| Decision Tree | 222217 | 229209 | 6.8925 | 6.8883 | 130.76 |
| Random Forest | 9365321 | 9372313 | 41.4394 | 41.3719 | 148.09 |

The forest has 116,728 total learned nodes across 64 trees; the Decision Tree has 2761 nodes. Only about 51.4 CPU seconds were spent fitting all four candidates. This excludes imports, integrity checks, validation and timing work.

RAM is measured in separate inference processes for each model, after loading only that model, the same preprocessor and the same 2048 validation inputs. The peak uses Linux /proc/self/status **VmHWM for the current executable**, includes imports/data and all benchmark scopes, and excludes training. Instantaneous RSS before/after loading is also retained. It is not the model's allocation alone or a full laptop IDS footprint.

Measurement correction: initial ru_maxrss values could inherit the fork parent's pre-exec high-water mark and were unsuitable for clean-process comparisons. All inference candidates were remeasured with VmHWM; a regression test covers the correction. Original training ru_maxrss values are retained only as conservative process-history upper bounds; executable-only training peak RAM is unavailable for those original fits and is explicitly null. Models were not refitted to manufacture a peak number. See [memory correction](baselines/memory-correction.json).

## Identical-workload inference benchmarks

The 2048-row benchmark spans validation positions uniformly with numpy.linspace. Batch-one uses 256 uniformly spaced positions across that entire workload; batch256 processes all 2048 rows in 8 batches. Every model receives identical raw/encoded inputs. Each scope has two warm-up calls and five repetitions. Timings include probability output and thresholding. Model-only timing starts from the frozen encoded CSR; pipeline timing includes numeric/categorical preprocessing of a 42-column DataFrame. CSV parsing, packet capture/extraction, model/import loading and DataFrame/slice creation are excluded.

An initial implementation used a batch-one prefix and therefore concentrated on the first source/scenario. This was corrected to span the entire frozen sample and independently regression-tested; timing was repeated uniformly for all four unchanged models. Original rounds are retained locally, not selected for their speed. [Correction and sample class/family counts](baselines/benchmark-correction.json). The final 256-row batch-one workload has 91 normal and 165 malicious rows; rare Analysis/Worms are absent from this latency subset. The full2048-row batch workload includes all nine families. Full validation quality still uses all 50,623 rows.

| Model | Model-only batch1 p50 ms | Pipeline batch1 p50 ms | Pipeline batch1 p95 ms | Pipeline batch1 CPU us/row | Busy-loop CPU % of one core |
| --- | --- | --- | --- | --- | --- |
| Dummy | 0.1270 | 3.3420 | 4.8430 | 3609.0 | 99.82 |
| Logistic Regression | 0.0509 | 3.2892 | 3.8066 | 3358.9 | 99.96 |
| Decision Tree | 0.0744 | 3.4834 | 7.2564 | 3770.4 | 98.06 |
| Random Forest | 2.8747 | 6.1990 | 7.1264 | 6505.8 | 99.86 |

| Model | Pipeline batch256 p50 ms/batch | Pipeline batch256 p95 ms/batch | Pipeline batch256 CPU us/row | Pipeline rows/s |
| --- | --- | --- | --- | --- |
| Dummy | 3.6880 | 4.1977 | 15.61 | 67366 |
| Logistic Regression | 3.8324 | 4.1013 | 15.62 | 66906 |
| Decision Tree | 5.0166 | 7.6521 | 19.53 | 48898 |
| Random Forest | 8.7783 | 9.7532 | 35.15 | 29229 |

CPU usage is process CPU seconds divided by measured wall seconds **while actively executing the workload**, not idle-inclusive laptop utilization. All models can consume about one core when asked to run continuously; CPU time per row is the useful cost comparison. Short intervals/virtual CPU accounting may produce values slightly above 100%; the tiny dummy fit is particularly noisy. No values were clamped. Five repetitions and all timing ranges are retained, but host contention, Python allocation/GC and fixed measurement order limit precision. Tail latency differences of tiny models are not reliable speedup guarantees.

At batch one, pandas/imputation/encoding overhead costs much more than the compact tree/linear model itself. Batching greatly reduces per-row cost. A smaller model alone cannot remove this common pipeline overhead or Python's memory floor. These are prepared-table inference benchmarks; no live packet-extraction, whole-IDS, C++ deployment or model-compression savings follow from them.

## How the reference was selected

Before fitting, the non-dummy eligibility gate required convergence, malicious recall>=90% and FPR<=10%. Among eligible models, the highest validation macro-F1 is the quality anchor. A smaller pipeline may replace it only within 0.005 absolute macro-F1,0.01 recall and0.005 extra FPR. Choose smallest pipeline bytes inside that envelope, with batch-one CPU time only as a tie-breaker.

The forest and tree pass the broad gate; the forest anchors macro-F1. The tree loses 0.00336 macro-F1 (inside allowance) but 0.01757 recall (outside allowance). Thus only the forest is inside the complete envelope and it is selected. This broad research gate is **not an operational IDS false-alarm target**. It just prevents selecting a very weak reference. No production-ready detector has been established, and choosing the forest is not permission to compress now.

## Reproduce locally, preserving the final test

Use the existing prepared directory from the previous phase; do not regenerate splits or fit preprocessing again. All outputs must use a new directory. Pin threadpoolctl 3.6.0 as well as the existing requirements; no new dependency was installed in this cloud run.

```bash
cd sentinel
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest ml.test_unsw ml.test_baselines -v
# Adjust these two existing paths; do not point to another dataset/preprocessor.
# Models, validation predictions and diagnostics stay in the ignored artifacts/ directory.
timeout 1200s python -m ml.baselines run \
  --data data/unsw-nb15 \
  --prepared artifacts/unsw-prepared-v1 \
  --output artifacts/unsw-baselines-v1
python -c 'import json; r=json.load(open("artifacts/unsw-baselines-v1/results.json")); print(r["selection"]); print(r["final_test"])'
```

For the preserved cloud cache, --data was /workspace/work/unsw-audit, --prepared /workspace/work/unsw-audit/prepared-verified and --output /workspace/work/unsw-baselines/v1. A budget failure leaves existing models/logs intact; inspect it before starting another run. Re-running fits on other hardware may change timing and floating-point details; source/split/preprocessor digests are enforced. Use only trusted locally generated joblib artifacts.

## Tests, limitations and next step

Twenty metric/preprocessing/protocol tests pass, including independent confusion-rate calculations, average-precision semantics, metadata exclusion, conflicting-input grouping, frozen-input/test-artifact guards, resource-selection rules, full-workload batch-one selection and current-executable memory accounting. The 25 frozen C++/build/test/workflow blob hashes remain unchanged. [Independent numerical checks and full test output](baselines/validation.json) are recorded. These are local tests; the frozen GitHub workflow does not run on this branch.

Only one seed and one fixed configuration per candidate were fitted: no robustness interval or optimal-model claim. Missing session/device/time metadata, source dependence, repeated/coarse/conflicting patterns, lab shortcuts and rare-family support limit the quality claim. Final-test performance is unknown. No model optimization, compression, neural model, ONNX integration, C++ change or new dataset download was performed.

Next, review whether the forest's false alarms and Fuzzers misses are acceptable for the intended **research comparison**. A separately authorized validation-only calibration/diagnostic task could address them before freezing deployment-quality requirements. Any later compression must include the naturally compact tree, full preprocessing/runtime overhead and per-family harm; keep the final test reserved for a final frozen comparison. No compression has begun.
