# Bounded direct MLP and RF-distillation experiment

**Final checkpoint:** [FINAL_RESULTS.md](FINAL_RESULTS.md) now records the preregistered held-out evaluation. The test is permanently consumed; earlier statements below about untouched/test-unused status describe their historical checkpoint only. Models and previous machine-readable results are preserved.

28 November 2026 (Asia/Kolkata). Continues GitHub 700737b on research/ml-first-compression. **Two real-data neural training runs, one fixed architecture, no additional variants. Final test untouched; C++, data/splits/preprocessing, forest and pruned tree remain unchanged.**

## Final research recommendation

**Retain the 179-node pruned Decision Tree at threshold 0.6 as the recommended low-FPR compact candidate.** Preserve its 0.5 high-recall alternative too. Neither neural model demonstrated the predeclared recall/FPR target at the eight fixed thresholds, so neither replaces the tree. This is a model/operating-point recommendation from validation, **not a production-ready detector or a final-test result**.

The direct and distilled MLPs each have 6337 active float64 parameters and 108,587-byte inference artifacts. Distillation modestly improves aggregate validation performance versus direct training, but does not cure Fuzzers misses or the false-alarm problem. The existing 15,657-byte tree is smaller and offers a better demonstrated low-FPR point. Do not expand the network or continue tuning simply to obtain a neural win.

## What was fixed before fitting

[protocol.json](neural/protocol.json), SHA256 8ce0dc927eafddb2bff76d1822d89bb2e6685a71860ce10315e35bd5b5d58403, and the [pre-fit execution receipt](neural/run-start.json) record the exact configuration/code/input/model hashes.

- One architecture for both runs: **196 inputs → 32 ReLU hidden units → 1 sigmoid output**. Active parameter count: 196*32+32+32+1=6337. Same random seed 20261128 and initial architecture/initialization procedure; no hidden-size, learning-rate, objective-weight or temperature grid.
- Adam, learning_rate_init=0.001, L2 alpha=0.0001; original batches 512 rows, one update per batch. Epoch order uses the same seeded training-row permutation procedure in both runs.
- Balanced per-row weights are N/(2*training_class_count[label]), calculated from training labels only and identical in both objectives. All 156,357 training rows remain; no balancing by duplication across dataset partitions or resampling of observations.
- Direct loss uses original binary labels. Distilled targets are **q=0.5*y+0.5*p_RF(x_train)** at temperature 1. The frozen forest generates training probabilities only, in bounded 4096-row chunks. It was fitted on these same training rows earlier; this is ordinary in-sample distillation, not out-of-fold teacher evidence.
- Maximum 30 epochs, minimum 10 before stopping, patience 5 with min_delta0.0001. Save the checkpoint with minimum **unweighted validation binary log loss**. sklearn's internal early-stopping/random row split is disabled. No validation teacher probabilities enter either gradient/loss target. Validation labels select the checkpoint, as authorized.
- Same eight fixed thresholds 0.30,0.40,0.50,0.60,0.70,0.80,0.90,0.95, probability>=threshold including ties. LR, pruned tree and RF use their existing saved models/scores on that same grid. Total 40 classifier/threshold points; no adaptive follow-up thresholds or training runs.

### Genuine soft-label loss without a new neural framework

scikit-learn1.8 supports sample_weight in MLPClassifier.partial_fit. For each original batch row with target q and base weight w, present two paired copies: label0 with weight w*(1-q), label1 with weight w*q. Keep the entire paired batch in one Adam update. Its total weight is w, and its weighted BCE is exactly:

`-sum_i w_i * [q_i*log(p_i) + (1-q_i)*log(1-p_i)] / sum_i w_i`

This retains teacher probabilities; it does **not** round them into pseudo-labels. L2 is normalized by the same original weight sum. Direct training uses the same machinery with q=y, and a numerical regression verifies its update matches native hard-label training. Paired copies exist only inside a bounded training minibatch, never in the dataset or validation/test splits. No custom optimizer, new package, neural service or extra runtime framework was introduced.

## Promotion rule and why the tree remains leading

Keep the previous broad gate: malicious recall>=90% and FPR<=5%. For each model select the highest-macro-F1 eligible threshold, or report the highest-macro-F1 unconstrained point explicitly as ineligible if none passes. To replace Tree@0.6, a neural candidate must additionally:

- Gain at least 0.002 absolute macro-F1, with no reduction in aggregate recall or Fuzzers recall and no aggregate FPR increase.
- Keep each source-stratum FPR within 0.005 absolute of the tree; this is a safeguard, not independent-source certification.
- Stay within 1.25x measured pipeline batch-one CPU time and 1.10x peak inference RSS; model+preprocessor bytes must be<=256KiB.

All values were fixed before fitting. Both MLPs pass the resource limits but fail the recall/FPR gate, macro-F1 gain, aggregate FPR and source-FPR safeguards at their reported best points. Recall and Fuzzers recall at 0.5 are higher than Tree@0.6, but at a much higher false-positive rate. Promotion checks are published verbatim in [results.json](neural/results.json). No rule was relaxed to favor a network.

## Actual validation quality

The same frozen 50,623 validation rows were used. Precision/recall/F1 are for malicious traffic; macro-F1 weights the two classes equally. AP is average precision (step-integral PR area); trapezoidal PR area is separately retained in JSON/CSV.

| Model / threshold | Accuracy | Precision | Recall | F1 | Macro-F1 | FPR | AP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Optimized LR /0.5 | 90.69% | 93.77% | 91.36% | 92.55% | 90.07% | 10.46% | 98.59% |
| Pruned Tree /0.5 | 93.46% | 94.28% | 95.45% | 94.86% | 92.93% | 9.98% | 99.06% |
| Leading Pruned Tree /0.6 | 93.22% | 97.23% | 91.90% | 94.49% | 92.84% | 4.51% | 99.06% |
| Original RF /0.5 | 93.81% | 94.62% | 95.66% | 95.14% | 93.31% | 9.38% | 99.36% |
| Same RF /0.7 | 92.82% | 98.40% | 90.12% | 94.08% | 92.48% | 2.52% | 99.36% |
| Direct MLP /0.5 | 92.57% | 95.16% | 92.99% | 94.07% | 92.07% | 8.15% | 99.09% |
| Distilled MLP /0.5 | 92.85% | 95.39% | 93.20% | 94.28% | 92.36% | 7.77% | 99.17% |

The MLP 0.5 rows are **best unconstrained points, not eligible winners**. At 0.6 they reduce false alarms but miss the recall target:

| MLP / threshold | Recall | FPR | Macro-F1 |
| --- | --- | --- | --- |
| direct@0.6 | 89.26% | 4.83% | 91.01% |
| distilled@0.6 | 89.86% | 4.38% | 91.57% |

Distilled@0.6 is only 0.139 recall percentage points short of 90%, so this result must not be interpreted as proof that no intermediate threshold could work. Only the frozen eight values were tested. No finer threshold search, new checkpoint rule or extra training was performed.

Confusion matrices use actual normal/malicious rows and predicted normal/malicious columns:

| Point | TN | FP | FN | TP |
| --- | --- | --- | --- | --- |
| Optimized LR /0.5 | 16635 | 1944 | 2769 | 29275 |
| Pruned Tree /0.5 | 16724 | 1855 | 1458 | 30586 |
| Leading Pruned Tree /0.6 | 17741 | 838 | 2594 | 29450 |
| Original RF /0.5 | 16837 | 1742 | 1392 | 30652 |
| Same RF /0.7 | 18110 | 469 | 3165 | 28879 |
| Direct MLP /0.5 | 17065 | 1514 | 2245 | 29799 |
| Distilled MLP /0.5 | 17136 | 1443 | 2179 | 29865 |

Compared with direct@0.5, distillation removes 71 false positives and 66 false negatives on these validation rows: accuracy improves 0.271 percentage points, recall 0.206 points and macro-F1 0.289 points; FPR falls 0.382 points. These small descriptive differences have no independent-group confidence or multi-seed robustness claim. KD still falls short of Tree@0.6's macro-F1 and false-alarm rate.

The pruned tree's high-recall 0.5 mode remains 95.45% recall/9.98% FPR; its lower-FPR 0.6 mode remains 91.90%/4.51%. The latter misses many Fuzzers and is not an acceptable alarm rate by default for a production IDS. The original RF 0.5 remains the strongest aggregate-quality reference here, at greater cost. The RF 0.7 row shows the genuine recall/false-alarm trade-off for the same unchanged forest.

## Bounded training cost and equal capacity

| Variant | Epochs executed | Selected epoch | Validation log loss | Training+epoch-selection wall s | CPU s | Fit peak MiB | Active parameters | Inference artifact bytes | Full training artifact bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | 21 | 16 | 0.150936 | 23.079 | 23.047 | 249.91 | 6337 | 108587 | 303608 |
| distilled | 30 | 28 | 0.145932 | 36.027 | 35.921 | 252.46 | 6337 | 108587 | 373400 |

Direct training stopped by patience; distilled training reached the fixed 30-epoch cap. They have equal capacity and maximum budget, **not equal actual epoch counts**. The selected checkpoints are epoch 16 and 28. Consequently, this experiment cannot isolate distillation's causal effect from different optimization trajectories/training duration. No optimal-convergence claim is made, and the direct run was not extended after seeing the distilled result.

Teacher generation took 1.244 CPU seconds and 1.247 wall seconds, with 221.67 MiB process peak, for 156,357 training targets. Student fitting/checkpoint selection used 35.921 CPU seconds, versus 23.047 for direct training. Both fit CPU values include external validation-loss checks and checkpoint copies. The teacher's earlier 41.37 CPU-second forest fit is historical cost, not free computation; it was reused rather than repeated. Each worker had a 180-second CPU soft limit,240-second wall deadline and1536MiB RSS monitor, one permitted CPU and one native/model thread.

Full epoch histories and model/score hashes are in results.json; [teacher target provenance](neural/teacher.json) pins its source/target partition and saved probability vector. No teacher model is loaded or required when either MLP is deployed. Validation teacher scores are used only later for comparison/fidelity diagnosis, not training.

## Fresh resource comparison under identical conditions

All seven reported operating points were remeasured in separate processes during this round. The same frozen 2048-row validation workload, 256 uniformly spaced batch-one positions, batch256, two warm-ups and five repetitions were used. All processes import the same measurement module, use the same feature preprocessor and have one CPU affinity/one BLAS/OpenMP/model thread. [Machine and library receipt](neural/run-start.json). No runtime dependency was installed.

| Point | Model bytes | Model+preprocessor bytes | Peak inference RSS MiB | Model-only batch1 p50 ms | Pipeline batch1 p50 / p95 ms | Pipeline batch1 CPU us/row | Pipeline batch256 CPU us/row |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Optimized LR /0.5 | 2415 | 9407 | 130.82 | 0.0513 | 3.4328 / 4.4162 | 3546.4 | 15.62 |
| Pruned Tree /0.5 | 15657 | 22649 | 130.92 | 0.0752 | 3.3877 / 4.2393 | 3515.5 | 15.63 |
| Leading Pruned Tree /0.6 | 15657 | 22649 | 130.92 | 0.0753 | 3.4116 / 4.0999 | 3479.6 | 15.63 |
| Original RF /0.5 | 9365321 | 9372313 | 148.40 | 2.9397 | 6.7383 / 10.4205 | 7359.0 | 37.11 |
| Same RF /0.7 | 9365321 | 9372313 | 148.42 | 2.9428 | 6.4918 / 10.3127 | 7063.2 | 35.16 |
| Direct MLP /0.5 | 108587 | 115579 | 130.97 | 0.0508 | 3.3435 / 4.1060 | 3437.3 | 15.63 |
| Distilled MLP /0.5 | 108587 | 115579 | 130.95 | 0.0505 | 3.3506 / 4.2368 | 3421.8 | 15.63 |

Sizes are actual uncompressed joblib bytes. The common 6992-byte preprocessor is included in the pipeline-byte sum; code/runtime/data/threshold-manifest installation size is not. RAM includes Python/libraries/workload and uses Linux current-executable VmHWM, excluding inherited parent high-water. Latency excludes import/model/CSV loading, slice construction and packet collection/feature extraction. Model-only scope starts with encoded CSR; pipeline scope includes the existing numeric/categorical transformation. CPU% is busy-loop process CPU/wall time, not idle-inclusive live-laptop usage; short virtual-clock intervals can exceed 100%. Full min/max/p50/p95/repeats/CPU/throughput/RSS data remain in JSON.

Exact replay requires the declared one-thread BLAS setting. An initial audit accidentally used three BLAS threads and differed by at most 1.11e-16; enforcing the original setting restored exact saved-score matches. Training and benchmarks were already single-threaded and no experiment result changed.

The MLPs have effectively similar pipeline/RAM cost to the tree in this measurement; small median differences are not reliable speedup claims. Compared with RF, they are cheaper, but their detection quality differs. Python preprocessing/runtime overhead dominates the compact models. These are cloud CPU measurements, **not Omarchy laptop or whole-IDS results**.

### What is serialized

The inference artifact removes only optimizer and loss/validation-history state from a copy of the selected checkpoint. All coefficient/bias values are preserved, and full-vs-inference probabilities match exactly on every validation row. A unit test also covers serialization round-trip parity. Full selected training checkpoints are kept outside Git and measured separately.

Each MLP has 50,696 active coefficient/bias bytes. The native sklearn class also retains 50,696 bytes of unused backup coefficient/bias arrays plus class/metadata overhead. Those bytes are included in the measured 108,587-byte artifact and loaded RAM; the effective network still has 6337 active parameters. [Storage inventory](neural/storage.json). This is not a minimal custom export, float32 conversion, quantization or weight pruning. No arbitrary padding or oversized teacher was introduced.

## Fuzzers investigation: what the data actually shows

Validation has 4938 Fuzzers rows. [Diagnostic counts and score quantiles](neural/fuzzers.json) show:

1. **Threshold effects are substantial.** Fuzzers recalls at fixed thresholds are:

| Model | At 0.5 | At 0.6 | Fuzzers scores in[0.5,0.6) |
| --- | --- | --- | --- |
| direct | 63.75% | 48.72% | 742 |
| distilled | 63.69% | 48.28% | 761 |
| forest | 75.19% | 59.70% | 765 |
| logistic | 64.22% | 43.36% | 1030 |
| tree | 75.31% | 55.85% | 961 |

2. **Distillation did not fix Fuzzers detection.** At 0.5, direct misses 1790 and distilled misses 1793 Fuzzers; 1531 are missed by both. Distillation recovers 259 direct misses but loses 262 direct detections: net 3 additional misses. This is not improved Fuzzers recall, even though aggregate quality improves.
3. **Teacher imitation is not ground-truth detection.** Fuzzers probability MAE to the teacher improves from 0.1101 (direct) to 0.09194 (distilled), while Fuzzers recall does not. The teacher itself misses 1225 Fuzzers at 0.5. Copying its probabilities cannot be assumed to cure its weakness.
4. **Exact input ambiguity is real but insufficient as the whole explanation.** 196 Fuzzers rows (3.97%) belong to 92 input groups also labelled Normal in validation. They cannot all be cleanly separated using identical inputs alone, but this is far fewer than 1793 misses. Equality does not prove bad labels; labels were not changed or quarantined away to improve scores.
5. **Source dependence persists.** MLP false-positive rates on the smaller source-file stratum are 13.25% direct and 12.19% distilled, versus 4.77%/4.83% on the larger stratum. The tree0.6 rates are 6.62%/3.11%. These are subsets of frozen validation rows, not independent capture holdouts. The word testing-set in an original source filename is not our final-test partition.

The observed overlap in score distributions, threshold sensitivity and shared misses support a limited diagnosis: these objectives/capacity/feature representation do not cleanly separate all Fuzzers from normal traffic at the requested operating target. They do **not** prove the cause is incorrect labels, a specific missing feature or that every neural approach will fail. No new features, Fuzzers-specific loss, manual relabelling, additional model or parameter sweep was tried.

All original attack families, supports and misses are reported below; these are binary detection recalls inside the family, not multiclass-identification accuracies. Worms has only 34 validation rows, so perfect recall is weak evidence.

| Family | Support | LR0.5 | Tree0.5 | Tree0.6 | RF 0.5 | RF 0.7 | Direct0.5 | Distilled0.5 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Analysis | 531 | 85.88% | 85.69% | 83.62% | 85.31% | 82.30% | 84.37% | 85.31% |
| Backdoor | 487 | 95.89% | 99.59% | 98.36% | 100.00% | 98.97% | 98.97% | 98.97% |
| DoS | 3165 | 96.56% | 99.56% | 98.61% | 99.91% | 98.55% | 97.85% | 98.42% |
| Exploits | 8747 | 94.62% | 98.63% | 97.40% | 99.15% | 97.21% | 97.83% | 98.26% |
| Fuzzers | 4938 | 64.22% | 75.31% | 55.85% | 75.19% | 45.81% | 63.75% | 63.69% |
| Generic | 11299 | 99.79% | 99.95% | 99.88% | 99.97% | 99.83% | 99.93% | 99.91% |
| Reconnaissance | 2560 | 89.96% | 99.53% | 99.22% | 99.88% | 97.97% | 96.64% | 97.15% |
| Shellcode | 283 | 84.10% | 96.82% | 95.41% | 97.88% | 90.11% | 95.05% | 93.99% |
| Worms | 34 | 97.06% | 100.00% | 97.06% | 100.00% | 97.06% | 97.06% | 97.06% |

## Data integrity and limitations

No prepared input, preprocessing calculation, coefficient source, group assignment or existing model was overwritten. All 156,357 training and 50,623 validation rows retain original labels/multiplicity. The 196-column representation and thresholds are fixed; teacher/soft targets are separate training artifacts, not replacement ground-truth dataset labels. Raw CSVs are not read in this stage; only cached train/validation inputs and validation metadata/workload are used. Final-test feature/label arrays are never opened and final-test predictions remain zero.

Native contextual features, missing session/device/time metadata, repeated/coarse/conflicting input patterns and lab shortcuts limit generalization. Inverse-input-pattern-frequency and source-stratum results are included in JSON. This is another selection round on reused validation data, not a new independent evaluation; early checkpoint selection and threshold choice add optimism. One seed, one architecture/objective pair, different actual epoch counts, in-sample teacher targets, coarse thresholds and noisy cloud timing prevent broad claims about neural networks, distillation or real deployment. Final-test quality remains unknown.

## Reproduce with existing artifacts

No acquisition or preprocessing fit is part of this experiment. Use the exact trusted prepared/baseline/tuning artifacts from earlier phases and pinned package versions; a different cross-hardware refit can change model hashes and needs a separate declared manifest. Outputs must be new; worker logs/checkpoints and all old experiments remain preserved.

```bash
cd sentinel
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest ml.test_unsw ml.test_baselines ml.test_tune ml.test_neural -v
timeout 1200s python -m ml.neural run \
  --prepared artifacts/unsw-prepared-v1 \
  --baseline artifacts/unsw-baselines-v1 \
  --tuning artifacts/unsw-tuning-v1 \
  --output artifacts/unsw-neural-v1
python -c 'import json; r=json.load(open("artifacts/unsw-neural-v1/results.json")); print(r["recommended"]); print(r["promotion_checks"]); print(r["final_test"])'
```

The preserved cloud directories are /workspace/work/unsw-audit/prepared-verified, /workspace/work/unsw-baselines/v1, /workspace/work/unsw-tuning/v1 and /workspace/work/unsw-neural/v1. Models, teacher targets and row-level scores remain outside Git. Published [all 40 point metrics](neural/threshold-results.csv), epoch histories, resource data, promotion checks and diagnostics contain actual measurements. Unit-test synthetic mini-models check loss/API mathematics only and are not IDS accuracy evidence or extra real-data experiments.

## Verification and practical next step

38 automated tests passed, including paired soft-BCE loss and independent finite-difference gradient checks, equivalence to native direct training, balanced-weight mass, teacher-target shape/range, exact inference-state/serialization parity, fixed capacity/budgets, promotion safeguards and final-test rejection. [Independent numerical/hash audit and full test output](neural/validation.json) reconcile all reported points, teacher/student artifacts and prior frozen evidence; the 25 C++/build/test/workflow blobs remain unchanged. These are local checks, not new GitHub CI jobs.

**The selected model remains the pruned tree, not an MLP.** Keep 0.6 as the current low-FPR research operating point and 0.5 as its explicitly different high-recall alternative. Both retain meaningful Fuzzers/source weaknesses. Repeat the representative resource workload on the Linux laptop and freeze the practical false-alarm/missed-attack requirements before any final held-out evaluation or deployment claim. Do not continue neural tuning or compress a forest merely to advertise a size ratio. No final test, C++ or advanced networking work was started.
