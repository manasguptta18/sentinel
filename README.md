# SENTINEL

SENTINEL now follows **ML first, C++ later**. The objective is to reduce the size and CPU/RAM requirements of a network intrusion-detection model while minimizing detection-quality loss. The initial ML task is binary classification: normal versus malicious.

Current branch: **research/ml-first-compression**. Current work is dataset/model/compression research only. **No model has been trained in this phase.**

## Research recommendation

Start with the **official prepared UNSW-NB15 training/testing tables**, subject to a source/schema/label/leakage audit. They offer a manageable257,673 reference rows, substantial normal support and nine attack families. Dataset selection is not restricted to the existing28 C++ features or paired raw-PCAP availability.

N-BaIoT is a useful secondary neural/device benchmark. NF-UNSW-NB15-v2, corrected CICIDS2017 and CICIoT2023 have different representation, balance, size and leakage tradeoffs. None guarantees independent real-world detection quality. Published/reference counts are not locally measured data-quality results.

- [Prepared-dataset comparison, recommendation and sources](docs/ml-research/DATASET_RECOMMENDATION.md)
- [Baseline models, compression methods and proposed resource/quality targets](docs/ml-research/BASELINES_AND_COMPRESSION.md)
- [No-training data audit and evaluation protocol](docs/ml-research/EVALUATION_PLAN.md)
- [Project specification](docs/PROJECT_SPEC.md) and [roadmap](docs/IMPLEMENTATION_PLAN.md)

Candidate baselines are Dummy, Logistic Regression, Decision Tree and a bounded Random Forest, with histogram boosting and a small MLP as justified alternatives. Proposed compression includes pruning, smaller ensembles, distillation and supported INT8 quantization. Actual storage, preprocessing, CPU, RAM and quality must be measured; smaller serialized files alone do not prove a cheaper detector.

## C++ engine frozen and previous work preserved

The28-feature engine, tests/build/workflow and all historical branches/data/results remain preserved. The frozen GitHub checkpoint is [`a53714c`](https://github.com/manasguptta18/sentinel/tree/a53714c1f7e9339a73f3999f6ae57fab267b6414) on revised/phase-2-dataset-selection. [Exact source/build/test blob inventory](docs/ml-research/CPP_FREEZE.json) records the freeze. No C++ implementation, feature, lab setup or model runtime was added by this research change.

The [previous README and local C++ commands](https://github.com/manasguptta18/sentinel/blob/a53714c1f7e9339a73f3999f6ae57fab267b6414/README.md), older raw-data investigations, actual laptop measurements and experimental results remain available. The proposed isolated lab and raw-PCAP acquisition path are paused. Historical consumed tests stay consumed.

## Next task

Obtain and audit the prepared UNSW files without fitting anything: pin source/license/hashes, inspect exact schema/counts/labels, check duplicates and available group metadata, and freeze a validation/test protocol. Then request a separate baseline-training task. C++ compatibility becomes a later deployment gate, not a reason to reject useful ML research data now.
