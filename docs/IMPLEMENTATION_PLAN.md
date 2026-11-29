# ML-first roadmap

## Current priority: live IDS, compatibility audit first

The [detailed27-feature audit](ml-research/LIVE_COMPATIBILITY_AUDIT.md) is complete as documentation only. There are0 certified full-domain drop-in UNSW inputs,8 reusable building blocks,9 header/timing/state additions,4 application-semantic inputs and6 history counts. Do not connect incompatible CSVs or pad unavailable fields. No model/extractor changes were made.

Proposed next tasks, requiring their own implementation scope:

1. Fix the supported passive interface/traffic/alert contract and resource/coverage gates.
2. For the fastest functional alert path, evaluate one maintained passive IDS with existing JSON alerts/stats; clearly attribute its detections, measure resources and test on authorized isolated traffic. No new backend/dashboard is needed.
3. If frozen-tree live deployment is mandatory, time-box original Argus/Bro/custom-extractor recovery and all27-value replay parity to at most two engineering days. Stop if reference/causality/encryption prevents validity.
4. For an own-ML lightweight detector, keep the current28-feature shared offline/live schema and plan a separately authorized data/training/fresh-evaluation task. Never reuse the consumed final test.
5. Integrate ML alerts only after a compatible feature contract is established; include bounded state, loss/abstention/output failure and end-to-end latency validation.

The historical roadmap below remains preserved; proposals are not permission to start implementation or training in this audit.


Objective: binary network intrusion model compression, Python research first and C++ later. The prior C++/raw-PCAP/lab roadmap is preserved at [frozen commit a53714c](https://github.com/manasguptta18/sentinel/blob/a53714c1f7e9339a73f3999f6ae57fab267b6414/docs/IMPLEMENTATION_PLAN.md). Do not mix these stages with earlier phase numbers.

| Stage | Work | Acceptance evidence |
| --- | --- | --- |
| ML1. Dataset/method research, complete |Compare prepared datasets, recommend one, propose baselines/compression/evaluation.|Source-backed comparison and reference counts; limitations/leakage/access declared. Separate branch and C++ freeze verified. **No training.** |
| ML2. Prepared-data audit, complete within stated scope |Acquire UNSW official prepared pair or a documented fallback; inspect schema/labels/groups/duplicates and resource footprint.|File/source/rights/hash manifest; measured class/family counts, exclusions and available group metadata; frozen feature whitelist and evaluation/test-use protocol. No models required for this gate. |
| ML3. Initial uncompressed benchmark reference, complete with quality limits |Train compact sanity/reference models and a justified bounded teacher on prepared tables.|Training-only preprocessing, validation selection, resource/quality measurements, declared evaluation scope. No test-driven feature/model selection or invented independence. |
| ML3a. Compact-model tuning, complete |Predeclared LR C/weights/thresholds and Tree depth/leaf/pruning grid; compare unchanged RF.|11 new fits,112 points,actual resources and per-family/source/group harms. Low-FPR tree selection and high-recall alternative disclosed; no final test. See ml-research/TUNING_RESULTS.md. |
| ML3b. Bounded neural comparison, complete |One direct MLP and equal-size training-only RF-distilled student; no adaptive extra variants.|38 tests; two fits,40 threshold points,fresh seven-point resource benchmark, weak-Fuzzers diagnosis. Neither promoted; retain pruned tree. See ml-research/NEURAL_RESULTS.md. |
| ML3c. Final research model freeze/holdout, complete |Freeze Tree179@0.6,9 comparison artifacts/11 points and targets before test access; report final outcomes and laptop kit.|Pre-test GitHub e21b54b;50693 heldout rows;recall91.81%/FPR4.73% PASS;all failures/limitations public. Test permanently consumed;47 tests and C++ freeze verified. |
| ML4. Further model work, separate authorization/new evidence |Pruning/distillation/quantization as appropriate, one small experimental sequence.|Frozen baseline/data/pipeline, predeclared quality-loss targets, actual artifact/RAM/CPU/latency comparison and one final evaluation of selected variant. Failures and limited support reported. |
| ML5. C++ deployment feasibility, deferred |Audit selected-feature and runtime/export parity only after ML evidence.|Exact input semantics and timing/provenance reproduced or limitations/retraining declared. No silent native-feature→C++28 substitution. |

The initial recommendation is UNSW-NB15's official prepared subsets. Raw-PCAP access, live collection, the28-feature engine and native IPv6 attack data no longer block **prepared-table model-compression research**. They may limit later product claims. N-BaIoT/NF-UNSW/CIC sources provide documented secondary options; do not restart raw acquisition loops or lab setup by default.

[Dataset evidence](ml-research/DATASET_RECOMMENDATION.md) · [model/compression proposals](ml-research/BASELINES_AND_COMPRESSION.md) · [audit/evaluation protocol](ml-research/EVALUATION_PLAN.md).

ML2 now has actual acquisition/audit evidence and train-only preprocessing: [measured report](ml-research/UNSW_DATA_AUDIT.md). Publisher403 required corroborated alternative files. Exact input-group overlap is removed in a new explicitly pooled protocol; original recording independence remains unverified. The frozen split has156,357/50,623/50,693 rows and196 encoded columns. Nine new tests pass, and the C++ freeze remains verified. ML3 now has four bounded fixed fits, validation metrics/per-family/source/duplicate-sensitivity analyses and actual cloud storage/CPU/RAM/latency evidence: [baseline report](ml-research/BASELINE_RESULTS.md). The forest is selected by the predeclared rule, but false alarms and Fuzzers misses limit suitability. No final-test prediction or compression result exists. Next requires separate authorization: review validation weaknesses and quality targets before any compression comparison; do not automatically begin ML4.

ML3a is complete within a limited prepared-table validation scope. It does not establish deployment quality. Resolve the acceptable recall/FPR budget and retain naturally small trees as competitors before any RF compression task. No automatic progression to ML4.

ML3b does not justify a larger neural search or a claim that distillation solved detection. Current recommendation remains the pruned tree; next freeze practical quality requirements and repeat laptop resource validation before any authorized final holdout/deployment task. No final-test or C++ work has begun.

Final selection is concluded and test consumed. Do not use final outcomes to authorize/retune a different model. Next is resource benchmarking on the laptop with the trusted validation-only kit. Any future changed detector requires new independent evaluation evidence and explicit scope; C++ remains frozen until separately authorized.

## Current authorized checkpoint: inference pipeline, not model compression

The separate standalone runtime is implemented under inference/; the original capture engine remains frozen. Acceptance: all original179 nodes/threshold0.6/leaf probabilities exported unchanged; only required27 raw/32 encoded inputs; exact parity on156357 training+50623 validation rows and split/decision boundaries; bounded streaming/error handling; Release and ASan/UBSan validation; fresh Python/native resource comparison on the identical2048 validation workload. Results and laptop reproduction are in [native report](ml-research/NATIVE_INFERENCE_RESULTS.md). Final test remains consumed and unused in this task. Next is laptop validation of this runtime; capture integration or new feature engineering requires a separate compatibility task.
