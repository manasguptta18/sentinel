# SENTINEL: ML-first model compression specification

The objective is to significantly reduce the storage and computational requirements of a network intrusion-detection ML model with minimal loss of detection quality. Begin with **binary classification: normal versus malicious**, using prepared labelled feature tables and a reproducible Python research workflow. C++ integration is deferred.

## Current scope: bounded neural feasibility comparison

One small MLP is trained directly and one equal-size MLP is distilled from the existing frozen RF, using existing splits/preprocessing. Teacher training targets use training rows only; validation selects checkpoints/thresholds. Preserve the pruned tree and all historical results. No final-test data, C++/preprocessing/split changes, new datasets or unplanned variants. [Neural results](ml-research/NEURAL_RESULTS.md) retain tree@0.6 as the current final research model recommendation: neither bounded MLP passes the declared recall/FPR target. Tree@0.5 remains a different high-recall alternative; neither is a deployment guarantee.

The original [audit](ml-research/UNSW_DATA_AUDIT.md), [baseline](ml-research/BASELINE_RESULTS.md) and [compact tuning](ml-research/TUNING_RESULTS.md) evidence remains preserved. Publisher403 required corroborated alternative tables;257,673 total rows,42 inputs and196 unchanged encoded columns. Exact input-group separation is verified but original session/device/time independence is not established.

[Current recommendation](ml-research/DATASET_RECOMMENDATION.md): the official UNSW-NB15 prepared training/testing pair is the most practical first benchmark, subject to source/file/label/leakage audit. N-BaIoT is a useful secondary neural/device study. Native features are not restricted to the frozen C++28 catalogue, raw-PCAP pairing or labelled IPv6 availability. Do not require an unnecessary packet-extraction project before studying compression.

## Success evidence

Later experiments compare a validated uncompressed reference and a selected compressed variant on the same frozen data, input/label/preprocessing contract and laptop. Report precision/recall, macro-F1, PR-AUC, false-positive rate, confusion matrices, per-family/group support and quality loss alongside model/pipeline artifact bytes, peak process RAM, CPU time, latency and throughput. Accuracy/file size alone are insufficient.

[Candidate methods and proposed targets](ml-research/BASELINES_AND_COMPRESSION.md) include compact linear/tree references, bounded ensembles, optional small MLPs, pruning, distillation and supported INT8 quantization. Targets are proposals, not achieved guarantees. Keep model-only compression separate from input-pipeline optimization; count preprocessing/runtime overhead. Do not artificially inflate a teacher merely to create an impressive compression ratio.

## Evaluation integrity

Preserve source bytes/labels and explicit audit exclusions. Remove label-derived/identity metadata from model inputs. Fit transformations and calibration on training only; choose models/thresholds on validation and keep final test out of selection. Real group metadata is preferred; state when official prepared splits cannot establish session/device independence. A limited benchmark comparison is not evidence of unseen-network detection or real-time capture compatibility. No random-row or synthetic-only accuracy claim establishes independent security capability.

## Frozen implementation and archives

The existing C++20 decoder/window/feature engine remains frozen at [GitHub commit a53714c](https://github.com/manasguptta18/sentinel/tree/a53714c1f7e9339a73f3999f6ae57fab267b6414), with [exact inventory](ml-research/CPP_FREEZE.json). Earlier specification, roadmap, raw-data/lab plans and results remain preserved on that branch and in their original documents/history. Existing consumed tests remain consumed. No raw data, model artifacts or large local results belong in Git.

After credible ML results, a separate later task may assess selected-feature extraction, timing/units, preprocessing/export and C++ runtime parity. Prepared data can contain expensive/offline-only features; that does not disqualify a model-compression benchmark, but it must not be silently presented as a deployable live detector.

Current branch: `research/ml-first-compression`. Main and previous development branches remain unchanged. See [roadmap](IMPLEMENTATION_PLAN.md) and [evaluation plan](ml-research/EVALUATION_PLAN.md).
