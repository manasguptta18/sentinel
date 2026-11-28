# Prepared-table audit and evaluation plan

**Final checkpoint:** [FINAL_RESULTS.md](FINAL_RESULTS.md) now records the preregistered held-out evaluation. The test is permanently consumed; earlier statements below about untouched/test-unused status describe their historical checkpoint only. Models and previous machine-readable results are preserved.

**Checkpoint update:** The text below preserves the earlier research proposal. Acquisition, actual counts and a new pooled group protocol are now measured in [UNSW_DATA_AUDIT.md](UNSW_DATA_AUDIT.md); that report and its protocol.json supersede unexecuted acquisition/split proposals here. Subsequent authorized baseline training is recorded in [BASELINE_RESULTS.md](BASELINE_RESULTS.md); the final test remains reserved.

28 November 2026. **Proposal only: no new dataset imported, no split assigned, no preprocessing fitted and no model trained.** This plan is for the ML-first branch. It does not modify historical IoT/C++ grouping policies or declare a new test untouched merely by renaming it.

## 1. Acquire and audit before fitting

Obtain the recommended official UNSW-NB15 prepared training/testing files from the publisher or a clearly documented, legally usable redistribution if necessary. Preserve original bytes and record URLs, license/citation evidence, exact names, byte sizes and observed hashes. A local digest pins bytes; it is not publisher authentication unless independently attested.

Audit expected partition totals175,341/82,332, exact columns/types, label/category consistency, unknown labels, missing/nonfinite values, duplicated rows/input patterns, conflicting labels, category cardinality and metadata for source/session/time groups. Expected45 columns/42 predictors and published counts are check points, not a reason to force a different release into that shape. Explain exclusions; report post-cleaning totals/classes per file/family/group. No silent normal/attack default, test-driven cleaning or publisher-mirror mixture.

Record whether actual source/session/device IDs or timestamps exist. Do not claim that sequential row IDs are recording times. The official subset may omit the metadata needed to reconstruct independent recording groups; do not invent it or require raw-PCAP reconstruction as a new blocker for a **limited prepared-benchmark** compression study.

## 2. Choose the claim and split explicitly

**Track A, official-split compression benchmark:** preserve the provided test file for final comparisons, with all limitations and duplicate overlap disclosed. Create training/validation only from the provided training data. Prefer real session/device/time groups if available. Otherwise use deterministic groups of repeated input patterns/source provenance for internal validation, report that this is weaker than session independence, and do not claim network/device generalization.

Group exact repeated model-input patterns for internal splitting without majority-resolving mixed labels; stratified grouped assignment is possible only where class support permits. Broader near-duplicate/temporal context dependence may remain. Inspect/group using raw non-label feature metadata before fitted transforms, then audit encoded-vector overlap after train-only preprocessing as well. Duplicate-feature equality can be a legitimate common pattern, not proof of repeated packets.

Report official train/test overlap as a data-quality finding before fitting. Do not delete/relabel test observations to improve a score. If significant contamination prevents the intended claim, either report a deliberately limited official benchmark with overlap/novel strata or predeclare a separate grouped protocol using available provenance **before** any model results. Never present an official split as independent simply because it is named training/testing.

**Track B, independent generalization where supported:** use real recording/session/device/source groups, preserving rotations/derivatives/duplicates and temporal history. N-BaIoT permits explicit device/file grouping, but device-family support and damped history boundaries need checks; NF merged datasets need parent-source holdouts. Leave groups with insufficient class support blocked. Do not use UNSW and its NF derivative as independent source train/test cohorts.

No random-row split is evidence of independent detection capability. A limited prepared-table benchmark is still useful for measuring compression quality loss on a fixed data distribution, provided its claim is honest. Test data must be untouched by **our model/feature/threshold selection**, not claimed to be unused anywhere in the published literature.

## 3. Freeze the data and development protocol

After quality audit and before fitting, record source hashes, row/group assignments, target mapping, metadata exclusions, feature order/types, missing-value rules, context/purge policy where applicable, sampling, seed and validation/test-use ledger.

- Binary mapping must be exact and auditable. Keep attack family as evaluation metadata only; never feed attack_cat or an equivalent answer column to the model.
- Fit encoders/scalers/imputers/clipping/feature selection/PCA on training only. Unknown categories need defined handling. Keep validation/test prevalence unchanged.
- Prefer all257,673 published subset rows if they fit the measured resource budget. If deterministic sampling is needed for development, use training-only source/group/family-aware sampling and keep rare attacks; never duplicate minority examples into validation/test. Do not use an arbitrary first-N slice that follows class-sorted file order.
- Freeze a bounded baseline search, selection rule, quality-loss envelope and candidate compression methods before final evaluation. Teacher/student fitting and any synthetic balancing occur on training only. INT8 static calibration is training-only.
- The final test evaluates the frozen reference and chosen compressed variant together. Do not test many compression variants then call the best one validation-selected. If further changes follow test inspection, treat that test as consumed and use fresh evidence for new selection.

These records do not exist as actual assignments yet; no future model may imply this research proposal already supplies them.

## 4. Report quality, support and resources together

Use malicious as the declared positive class. Report precision/recall, macro-F1, PR-AUC, false-positive rate, confusion matrices and class/family/group supports, before and after compression on identical rows. Per-family malicious recall reveals failures hidden by broad binary success. Zero support is missing evidence, not zero loss or perfect detection. Do not promise reliable rare-family estimates from a few dozen rows.

Repeat a few fixed training seeds and resource measurements where later authorized; variability is not a license to select the best test run. Cluster-aware uncertainty requires genuine group metadata. Row-bootstrap confidence intervals on correlated flows must not be sold as independent-environment confidence.

Measure model/pipeline artifact bytes, process RSS, batch-one CPU/wall latency, declared-batch throughput and training cost separately. Same machine, input plan and thread/runtime policy; include preprocessing. Targets/method caveats are in [BASELINES_AND_COMPRESSION.md](BASELINES_AND_COMPRESSION.md). No compressed model exists and no resource or quality result is reported now.

## 5. Return to C++ only after ML evidence

The old28 engine is preserved and irrelevant to today's dataset eligibility. A prepared feature may require unsupported context, DPI or future/offline-only information. It is still usable for a **prepared-table model compression experiment**, but cannot automatically become a real-time C++ model input.

Only after a credible baseline and compression comparison should a separate deployment task audit selected-feature availability, calculations, timing/units, preprocessing/export and model-runtime parity. If those cannot be reproduced live, narrow the product claim or later regenerate/retrain a consistent feature pipeline explicitly; do not silently substitute current28 values into a different trained vector.

No live capture, lab setup, C++ extension, model training or new runtime dependency belongs to the present research task.
