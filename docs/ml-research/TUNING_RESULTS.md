# Small-model tuning: actual validation quality and resource trade-offs

**Final checkpoint:** [FINAL_RESULTS.md](FINAL_RESULTS.md) now records the preregistered held-out evaluation. The test is permanently consumed; earlier statements below about untouched/test-unused status describe their historical checkpoint only. Models and previous machine-readable results are preserved.

**Later bounded experiment:** [Direct/distilled MLP comparison](NEURAL_RESULTS.md) retains this pruned tree after testing two fixed neural runs. The grid/protocol/results below remain the earlier checkpoint.

28 November 2026 (Asia/Kolkata). Continues GitHub 8415612 on research/ml-first-compression. **11 new fits, 3 reused models, 112 fixed threshold/configuration points. No final-test feature/label access, no dataset download, no C++/preprocessing/split changes and no Random Forest retraining/compression.** Requested native Decision Tree pruning was evaluated.

## Decision in simple English

**A small pruned Decision Tree is now a useful alternative to the forest. Its threshold determines the trade-off. There is no single model setting that is best on every quality and cost measure.**

- The predeclared low-false-alarm rule selects **tree_prune1e-4 at threshold 0.6**: 179 nodes, 15,657 model bytes, 91.90% malicious recall and 4.51% false-positive rate. Accuracy is 93.22%, macro-F1 is 92.84%. This is the recommended point **under the declared 5% FPR research target**.
- The **same saved tree at threshold 0.5** is a useful high-recall diagnostic alternative: 95.45% recall versus the original forest's 95.66%, with 9.98% false positives versus 9.38%. Accuracy drops 0.35 percentage points and macro-F1 drops 0.39 points. It is not the formal low-FPR selection and narrowly fails the previous RF-equivalence envelope on FPR. Bytes/structure are identical; separate 0.5 latency was not measured.
- Logistic Regression remains tiny but cannot achieve both 90% recall and <=5% false positives anywhere in this fixed grid. Its best macro-F1 point is C=10, balanced weights, threshold 0.5: 90.07% macro-F1, 91.36% recall and 10.46% FPR.
- Do not compress the forest just because it was the earlier reference. Keep these small-tree alternatives in the comparison. **No tested setting achieved both 95% malicious recall and <=5% FPR.** These validation findings do not establish deployment quality or independent-network detection.

The pruned tree is about 598x smaller as a serialized model than the original forest; including the common 6992-byte preprocessor gives about 414x smaller artifacts. This is a comparison between different learned models/operating points, not a claim of equivalent-quality RF compression. Python process RAM falls only about 12%, because interpreter/libraries/data dominate. Pipeline batch-one CPU time is about 46% lower in this cloud round; model-only work falls much more, but fixed preprocessing cost remains.

## Predeclared experiment, not an adaptive search

The grid, seed 20261128, thresholds and selection rule were written before new fits in [protocol.json](tuning/protocol.json). Its SHA256 is 08b70dd3f6b46b594418f6629c2b411f03616f9b89b1a2b5b5db3843b39f40fe and is matched by the [pre-fit receipt](tuning/run-start.json). This is a separate authorized experiment after the [original baseline report](BASELINE_RESULTS.md); that report/protocol/results remain unchanged except for a pointer to this later checkpoint.

- LR: C in {0.1,1,10}, each with class_weight=None or balanced; lbfgs,L2 default,tol1e-4,max_iter1000. Smaller C means stronger regularization. Balanced weights use training class counts only; because normal is the minority class, its mistakes receive greater weight. No validation labels enter coefficient fitting.
- Trees: seven explicit combinations below. The same max_leaf_nodes=2048 cap, random_state and class_weight=None apply. Depth/leaf constraints limit complexity; native ccp_alpha removes branches whose training impurity improvement does not justify their complexity. Alphas are fixed constants, not discovered from validation or final-test pruning paths.
- Thresholds for all LR/tree configurations: 0.30,0.40,0.50,0.60,0.70,0.80,0.90,0.95, using probability>=threshold. Higher thresholds typically reduce false alarms and recall. They change decisions, not learned coefficients or tree bytes.
- The unchanged saved RF also receives the same eight thresholds for a fair sensitivity comparison, while retaining its original 0.5 point explicitly. No forest fit or weight change occurred. This avoids reporting an unfair advantage from tuning only the compact models' operating points.
- Reuse the original C1/no-weight LR and original depth16/leaf4/unpruned tree instead of fitting identical configurations again. RF is reused too. New fits: 5 LR + 6 trees = 11. No configuration or threshold was added after viewing results. All completed/converged with no warnings.

| Tree ID | Max depth | Minimum leaf rows | ccp_alpha |
| --- | ---: | ---: | ---: |
| tree_original (reused) |16 |4 |0 |
| tree_depth8 |8 |8 |0 |
| tree_depth12 |12 |4 |0 |
| tree_depth20 |20 |2 |0 |
| tree_leaf16 |16 |16 |0 |
| tree_prune1e-4 |16 |4 |0.0001 |
| tree_prune5e-4 |16 |4 |0.0005 |

The selection gate is malicious recall>=90% and FPR<=5%, chosen before these new fits to improve the earlier9.38% false-alarm result. This is an engineering research target, **not a user-supplied operational requirement or an acceptable real-world IDS alarm rate**. The eligible point with highest macro-F1 anchors quality. Prefer the smallest pipeline within 0.005 absolute macro-F1,0.01 recall and0.005 additional FPR of that anchor; ties use macro-F1/recall/FPR and stable IDs. There is no latency-driven choice among noisy tiny-model measurements.

The anchor is tree_leaf16@0.6. The recommended pruned tree loses only 0.050 macro-F1 percentage points and 0.231 recall points against it, and has a lower FPR. Both gates and the full envelope pass. 16 points pass the broad gate; six are within the complete envelope. Logistic Regression's point shown below is its best unconstrained point and is **ineligible**, not a relaxed-gate winner. The original RF0.5 is also outside the new FPR gate.

## Frozen data and final-test protection

Use all 156,357 training rows, 50,623 validation rows and the existing 196-column sparse encoding. The 42-feature raw catalogue, fitted preprocessor, source labels, original multiplicity, group assignments and every input hash are unchanged. Class weights are part of model fitting, not dataset resampling. No preprocessing was refitted, selected, clipped, re-encoded or quantized.

This stage uses only cached training/validation matrices/labels, validation metadata/workload and saved baseline models. It does not read raw CSVs at all and does not open test.npz or test-labels.npy. Source IDs/attack categories/group hashes remain evaluation metadata, never classifier inputs. Cached prediction hashes are checked, and reuse is independently reconciled against predictions from each saved model. Final-test predictions remain zero. Earlier data-QC-only access remains in its historical ledger, not erased.

The original prepared split controls exact input duplication but lacks real recording/session/device/time identities. Native contextual histories and lab shortcuts may still leak across partitions. This is a limited prepared-table research benchmark. Reusing validation for 112 choices and this second development round adds selection optimism; no significance interval, unbiased generalization estimate or untouched-validation claim is made. Only a later frozen final evaluation can address the final-test question, and it is not authorized here.

## Actual validation comparison

Precision/recall/F1 refer to malicious traffic. Macro-F1 gives equal weight to both classes. AP is average precision, the step integral of the PR curve; it is threshold-independent. Trapezoidal PR area is separately retained and must not be confused with AP, especially for coarse/pruned trees.

| Configuration / threshold | Accuracy | Precision | Recall | F1 | Macro-F1 | FPR | AP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Original RF,0.5 | 93.81% | 94.62% | 95.66% | 95.14% | 93.31% | 9.38% | 99.36% |
| Same RF,0.7 | 92.82% | 98.40% | 90.12% | 94.08% | 92.48% | 2.52% | 99.36% |
| Best LR,C10 balanced,0.5 | 90.69% | 93.77% | 91.36% | 92.55% | 90.07% | 10.46% | 98.59% |
| Best eligible tree,leaf16,0.6 | 93.28% | 97.09% | 92.14% | 94.55% | 92.89% | 4.76% | 98.78% |
| Recommended pruned tree,0.6 | 93.22% | 97.23% | 91.90% | 94.49% | 92.84% | 4.51% | 99.06% |
| Same pruned tree,0.5 (diagnostic) | 93.46% | 94.28% | 95.45% | 94.86% | 92.93% | 9.98% | 99.06% |

Confusion matrices: rows actual normal/malicious, columns predicted normal/malicious.

| Point | TN | FP | FN | TP |
| --- | --- | --- | --- | --- |
| Original RF,0.5 | 16837 | 1742 | 1392 | 30652 |
| Same RF,0.7 | 18110 | 469 | 3165 | 28879 |
| Best LR,C10 balanced,0.5 | 16635 | 1944 | 2769 | 29275 |
| Best eligible tree,leaf16,0.6 | 17695 | 884 | 2520 | 29524 |
| Recommended pruned tree,0.6 | 17741 | 838 | 2594 | 29450 |
| Same pruned tree,0.5 (diagnostic) | 16724 | 1855 | 1458 | 30586 |

The high-recall 0.5 tree is a diagnostic of an already evaluated grid point, not an extra fit or post-hoc threshold search. It matches the original RF closely on recall but raises normal false alarms by 0.608 percentage points. The earlier RF-equivalence allowance was 0.5 points, so **only the RF0.5 point remains within that earlier complete quality envelope**. Do not claim the smaller tree satisfies it or silently replace the previous policy. The new low-FPR policy makes a different, explicitly declared trade-off.

No LR point with recall>=90% has FPR below 10.46%. Stronger/weaker L2 and balanced weights improve the original LR macro-F1 from 89.11% to 90.07%, but do not close this gap in this grid. The LR recall also drops from 96.89% at its original 0.5 setting to 91.36% here; this is a false-alarm/recall trade-off, not an improvement on every metric. A finer grid or different solver was not tried; this does not prove all possible linear methods are inadequate.

## Attack families and source sensitivity

These are binary malicious-detection recalls inside each original attack family, not multiclass identification accuracy. Normal support is 18,579; its FPR is above.

| Family | Support | RF0.5 | RF0.7 | LR | Leaf16 tree0.6 | Pruned tree0.6 | Pruned tree0.5 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Analysis | 531 | 85.31% | 82.30% | 85.88% | 84.93% | 83.62% | 85.69% |
| Backdoor | 487 | 100.00% | 98.97% | 95.89% | 98.77% | 98.36% | 99.59% |
| DoS | 3165 | 99.91% | 98.55% | 96.56% | 98.58% | 98.61% | 99.56% |
| Exploits | 8747 | 99.15% | 97.21% | 94.62% | 97.18% | 97.40% | 98.63% |
| Fuzzers | 4938 | 75.19% | 45.81% | 64.22% | 57.90% | 55.85% | 75.31% |
| Generic | 11299 | 99.97% | 99.83% | 99.79% | 99.82% | 99.88% | 99.95% |
| Reconnaissance | 2560 | 99.88% | 97.97% | 89.96% | 99.26% | 99.22% | 99.53% |
| Shellcode | 283 | 97.88% | 90.11% | 84.10% | 92.58% | 95.41% | 96.82% |
| Worms | 34 | 100.00% | 97.06% | 97.06% | 91.18% | 97.06% | 100.00% |

At the low-FPR pruned-tree setting, Fuzzers recall is only 55.85%; at the same tree's0.5 threshold it is 75.31%. The forest also loses Fuzzers recall when its threshold rises: 75.19% at0.5 to 45.81% at0.7. A better aggregate false-positive rate has a real missed-attack cost. Worms support is just 34 rows; a 100% point is not strong evidence of general Worm detection.

| Point | Row-weighted macro-F1 | Inverse-pattern-frequency macro-F1 |
| --- | --- | --- |
| Original RF,0.5 | 93.31% | 90.88% |
| Same RF,0.7 | 92.48% | 89.13% |
| Best LR,C10 balanced,0.5 | 90.07% | 85.94% |
| Best eligible tree,leaf16,0.6 | 92.89% | 90.06% |
| Recommended pruned tree,0.6 | 92.84% | 89.80% |
| Same pruned tree,0.5 (diagnostic) | 92.93% | 90.31% |

Repeated easy patterns still influence row-weighted scores. Source-stratum results are in the machine-readable JSON; they are validation strata, not independently recorded test groups. For the selected tree, FPR is 3.11% in the larger filename stratum and 6.62% in the smaller one: the 5% aggregate target does **not** hold uniformly by source. Source/device dependence and existing conflicting-label patterns remain unresolved, not removed by tuning.

## Every configuration, including poorer results

This table reports each configuration's best **unconstrained** macro-F1 point, not necessarily the formal selected operating point. Gate thresholds show where both 90% recall and5% FPR hold. Full precision/recall/F1/FPR/AP, confusion counts and sizes for all 112 points are in [threshold-results.csv](tuning/threshold-results.csv); model parameters, convergence, fit timing/RAM and hashes are in [results.json](tuning/results.json).

| Configuration | Model bytes | Nodes | Best unconstrained threshold | Macro-F1 | Recall | FPR | Gate-passing thresholds | New fit CPU s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| forest_existing | 9365321 | 116728 | 0.5 | 93.31% | 95.66% | 9.38% | 0.7 | 0.000 (reused) |
| lr_C0.1_balanced | 2415 | 0 | 0.5 | 89.72% | 91.08% | 10.87% | none | 2.826 |
| lr_C0.1_none | 2415 | 0 | 0.6 | 89.70% | 93.40% | 14.52% | none | 1.916 |
| lr_C10_balanced | 2415 | 0 | 0.5 | 90.07% | 91.36% | 10.46% | none | 4.222 |
| lr_C10_none | 2415 | 0 | 0.6 | 90.02% | 93.36% | 13.70% | none | 3.956 |
| lr_C1_balanced | 2415 | 0 | 0.5 | 89.89% | 91.20% | 10.65% | none | 4.861 |
| lr_C1_none | 2415 | 0 | 0.6 | 89.93% | 93.41% | 13.99% | none | 0.000 (reused) |
| tree_depth12 | 82857 | 1019 | 0.5 | 92.88% | 94.08% | 7.91% | 0.6,0.7 | 5.605 |
| tree_depth20 | 328937 | 4095 | 0.5 | 92.96% | 94.25% | 7.99% | 0.8,0.9,0.95 | 9.428 |
| tree_depth8 | 15977 | 183 | 0.6 | 92.04% | 90.45% | 4.17% | 0.6,0.7 | 3.176 |
| tree_leaf16 | 138057 | 1709 | 0.5 | 93.15% | 93.96% | 7.05% | 0.6,0.7 | 6.913 |
| tree_original | 222217 | 2761 | 0.5 | 92.98% | 93.90% | 7.38% | 0.7,0.8 | 0.000 (reused) |
| tree_prune1e-4 | 15657 | 179 | 0.5 | 92.93% | 95.45% | 9.98% | 0.6,0.7,0.8 | 7.876 |
| tree_prune5e-4 | 6857 | 69 | 0.4 | 92.21% | 94.46% | 10.15% | 0.6 | 7.900 |

All native tree fits peaked at about 325–326 MiB and new LR fits at 205–207 MiB using current-executable Linux VmHWM. Reused models did not incur new fitting and have no new training peak. Total new fitting consumed 58.68 CPU seconds; preprocessing, validation, cache checks and benchmarks are separate work. Each worker was limited to one CPU/thread, 180 CPU seconds,240 wall seconds and1536MiB RSS. No artificial forest enlargement or expansive search infrastructure was introduced.

[The quality/model-size Pareto table](tuning/pareto.csv) lists 86 nondominated points across macro-F1,recall,FPR and serialized pipeline bytes. A high-recall/high-false-alarm point can be nondominated, so membership is not an endorsement. Runtime was measured for the five declared representative/selected points, not all 112 threshold points; this is not a universal CPU/RAM Pareto claim.

## Fresh identical-workload resource measurements

All five points were measured again in separate processes on the same cloud machine, rather than comparing newly measured trees against older forest timings. See [machine/library receipt](tuning/run-start.json). Workload is the unchanged 2048-row validation sample; batch one spans 256 positions across it, and batch256 processes all 2048 rows. Two warm-up calls and five repetitions; one CPU affinity and BLAS/OpenMP/model thread. Each call computes probabilities and applies that point's threshold.

The model-only scope starts from encoded CSR. The pipeline scope includes pandas numeric/categorical preprocessing and prediction. CSV loading, slice creation, imports/model loading and packet collection/extraction are excluded from latency. RAM includes model/preprocessor/workload/imports and uses current-address-space /proc/self/status VmHWM, excluding inherited parent high-water. Model sizes are actual joblib compress=0 bytes; common preprocessing is 6992 bytes. No transfer/archive compression size is used. The pipeline-byte column is model+preprocessor only, excluding code/runtime/data and the small threshold manifest; it is not a complete installation size. The selected operating threshold must be saved/read as policy: call predict_proba and compare>=threshold, not blindly rely on a classifier's default predict.

| Point | Model bytes | Model+preprocessor bytes | Inference peak MiB | Model-only batch1 p50 ms | Pipeline batch1 p50 / p95 ms | Pipeline batch1 CPU us/row | Pipeline batch256 CPU us/row |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Original RF,0.5 | 9365321 | 9372313 | 148.14 | 3.3170 | 7.2595 / 9.3936 | 7466.6 | 39.06 |
| Same RF,0.7 | 9365321 | 9372313 | 148.12 | 3.3214 | 7.2276 / 9.1872 | 7359.2 | 39.07 |
| Best LR,C10 balanced,0.5 | 2415 | 9407 | 130.54 | 0.0514 | 3.8651 / 5.1539 | 3981.8 | 17.58 |
| Best eligible tree,leaf16,0.6 | 138057 | 145049 | 131.12 | 0.0755 | 3.8865 / 5.1686 | 3984.2 | 17.58 |
| Recommended pruned tree,0.6 | 15657 | 22649 | 130.61 | 0.0763 | 3.9242 / 5.3411 | 4025.9 | 17.58 |

The full repeats, p50/p95/min/max, process CPU seconds, busy-loop CPU%, throughput, RSS snapshots and thread counts are retained in JSON. Busy-loop utilization is about one core for every model; CPU time per processed row measures comparative work. Short intervals/virtual accounting can yield slightly above 100% and are not clamped. These are cloud Python/sklearn measurements, **not Omarchy laptop or whole-IDS resource results**.

The inherited benchmark.score_call description in the frozen protocol mentions0.5 from the original baseline. This tuning protocol's threshold grid and each actual benchmark record specify the operating threshold; helper execution uses that recorded value. The explanatory text was not silently edited after fitting. Tests cover threshold propagation and default0.5 backward compatibility.

The 15.7 KB tree does not reduce process RAM by 598x: common Python/runtime/encoding memory remains. Its measured batch-one pipeline median is 3.92 ms versus the original forest's 7.26 ms in this round; median CPU cost is 4.03 ms/row versus 7.47 ms/row. At batch256 the corresponding costs are 17.58 us/row versus 39.06 us/row. Tiny-tree/linear end-to-end costs are similar because preprocessing dominates. Tail differences between small models may be host noise; fixed measurement order, one seed and five repetitions are limitations. The diagnostic 0.5 pruned-tree row has no separate latency measurement: the benchmark table is explicitly for its 0.6 operating point.

## Reproduce without changing existing data/results

Use the prior prepared and baseline artifact directories; outputs must use a new directory. No acquisition/preprocessing command is part of this run.

```bash
cd sentinel
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest ml.test_unsw ml.test_baselines ml.test_tune -v
# Adjust the existing prepared/baseline paths; do not recreate the splits.
timeout 1200s python -m ml.tune run \
  --prepared artifacts/unsw-prepared-v1 \
  --baseline artifacts/unsw-baselines-v1 \
  --output artifacts/unsw-tuning-v1
python -c 'import json; r=json.load(open("artifacts/unsw-tuning-v1/results.json")); print(r["selection"]); print(r["final_test"])'
```

The cloud used /workspace/work/unsw-audit/prepared-verified, /workspace/work/unsw-baselines/v1 and /workspace/work/unsw-tuning/v1. No package installation or dataset download was needed here. All models and row-level scores stay outside Git; published aggregates include every grid point. Model/hyperparameter/threshold/preprocessor hashes and receipts make the comparison traceable. Only load your trusted generated joblib files. Original baseline folders and raw measurement rounds remain preserved. The local command requires those exact trusted baseline artifacts and pinned versions: a fresh cross-hardware refit can change model bytes and fail the strict model-hash guard. Treat a different baseline artifact as a new declared experiment; do not silently loosen integrity checks.

## Verification and next practical step

Twenty-nine independent preprocessing/metric/protocol tests passed. [Independent numerical/hash checks and full test output](tuning/validation.json) are recorded. Added tests cover non-default thresholds/ties, AP invariance, monotonic decision rates, class-family propagation, fixed fit/grid caps, reuse, gate/envelope/Pareto rules and test-artifact rejection. Frozen input/model/protocol hashes and numerical confusion/AP metrics are independently checked; the 25 C++/build/test/workflow blobs are unchanged. This is local validation, not a new GitHub CI success claim.

Keep both pruned-tree operating points documented: 0.6 for the declared lower-FPR target;0.5 as the higher-recall alternative requiring tolerance of about 10% normal false alarms. The larger-leaf tree is the eligible quality anchor but is about 8.8x larger for a 0.05-point macro-F1 improvement. LR remains useful as a tiny comparator, not the detection recommendation from this grid.

Next, confirm the practical false-alarm/missed-attack budget and repeat representative resource measurements on the laptop before any deployment claim. Do not declare recall preservation or uniform per-source quality at the low-FPR point. Any later RF-compression study must beat these naturally small alternatives on a clearly fixed quality target. No final test, new dataset or C++ work was started.
