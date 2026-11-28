# SENTINEL

SENTINEL now follows **ML first, C++ later**. The objective is to reduce the size and CPU/RAM requirements of a network intrusion-detection model while minimizing detection-quality loss. The initial ML task is binary classification: normal versus malicious.

Current branch: **research/ml-first-compression**. Current work is prepared-data auditing and preprocessing. **No model has been trained in this phase.**

## Research recommendation

The UNSW publisher download returned403. We acquired **corroborated alternative copies of the prepared UNSW-NB15 pair**:257,673 measured rows,93,000 normal and164,673 malicious, with nine attack families. Both tables match separate distributions after BOM/newline normalization; this is not publisher-authenticated byte verification. Dataset selection is not restricted to the existing28 C++ features or paired raw-PCAP availability.

N-BaIoT is a useful secondary neural/device benchmark. NF-UNSW-NB15-v2, corrected CICIDS2017 and CICIoT2023 have different representation, balance, size and leakage tradeoffs. None guarantees independent real-world detection quality. Published/reference counts are not locally measured data-quality results.

- [Measured acquisition, quality audit, actual rows and local commands](docs/ml-research/UNSW_DATA_AUDIT.md)
- [All42 input features in simple English](docs/ml-research/UNSW_FEATURE_GUIDE.md)
- [Prepared-dataset comparison, recommendation and sources](docs/ml-research/DATASET_RECOMMENDATION.md)
- [Baseline models, compression methods and proposed resource/quality targets](docs/ml-research/BASELINES_AND_COMPRESSION.md)
- [No-training data audit and evaluation protocol](docs/ml-research/EVALUATION_PLAN.md)
- [Project specification](docs/PROJECT_SPEC.md) and [roadmap](docs/IMPLEMENTATION_PLAN.md)

Candidate baselines are Dummy, Logistic Regression, Decision Tree and a bounded Random Forest, with histogram boosting and a small MLP as justified alternatives. Proposed compression includes pruning, smaller ensembles, distillation and supported INT8 quantization. Actual storage, preprocessing, CPU, RAM and quality must be measured; smaller serialized files alone do not prove a cheaper detector.

## C++ engine frozen and previous work preserved

The28-feature engine, tests/build/workflow and all historical branches/data/results remain preserved. The frozen GitHub checkpoint is [`a53714c`](https://github.com/manasguptta18/sentinel/tree/a53714c1f7e9339a73f3999f6ae57fab267b6414) on revised/phase-2-dataset-selection. [Exact source/build/test blob inventory](docs/ml-research/CPP_FREEZE.json) records the freeze. No C++ implementation, feature, lab setup or model runtime was added by this research change.

The [previous README and local C++ commands](https://github.com/manasguptta18/sentinel/blob/a53714c1f7e9339a73f3999f6ae57fab267b6414/README.md), older raw-data investigations, actual laptop measurements and experimental results remain available. The proposed isolated lab and raw-PCAP acquisition path are paused. Historical consumed tests stay consumed.

## Current data checkpoint and next task

A new label-blind input-group split contains156,357 training,50,623 validation and50,693 final-test rows. Exact raw and encoded input overlap is zero across partitions. The files have no session/device/time metadata, so contextual dependence and lab shortcuts remain possible.414 input patterns carry both binary labels; their original labels and all rows are preserved together. This is a limited prepared-table benchmark, not the official split or independent-network evidence.

The separate Python pipeline validates pinned sources and fits preprocessing only on training, producing196 sparse columns. Nine new tests and56 existing CTest cases across four configurations passed; the25 frozen source/build/test/workflow blobs are unchanged. No classifier was trained. See the measured report for one local command block. The next separately authorized step is a bounded baseline experiment with a predeclared selection rule, then compression. C++ compatibility remains a later gate.
