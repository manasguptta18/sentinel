# ML-first roadmap

Objective: binary network intrusion model compression, Python research first and C++ later. The prior C++/raw-PCAP/lab roadmap is preserved at [frozen commit a53714c](https://github.com/manasguptta18/sentinel/blob/a53714c1f7e9339a73f3999f6ae57fab267b6414/docs/IMPLEMENTATION_PLAN.md). Do not mix these stages with earlier phase numbers.

| Stage | Work | Acceptance evidence |
| --- | --- | --- |
| ML1. Dataset/method research, complete |Compare prepared datasets, recommend one, propose baselines/compression/evaluation.|Source-backed comparison and reference counts; limitations/leakage/access declared. Separate branch and C++ freeze verified. **No training.** |
| ML2. Prepared-data audit, complete within stated scope |Acquire UNSW official prepared pair or a documented fallback; inspect schema/labels/groups/duplicates and resource footprint.|File/source/rights/hash manifest; measured class/family counts, exclusions and available group metadata; frozen feature whitelist and evaluation/test-use protocol. No models required for this gate. |
| ML3. Credible uncompressed reference, later authorization |Train compact sanity/reference models and a justified bounded teacher on prepared tables.|Training-only preprocessing, validation selection, resource/quality measurements, declared evaluation scope. No test-driven feature/model selection or invented independence. |
| ML4. Compression comparison, later authorization |Pruning/distillation/quantization as appropriate, one small experimental sequence.|Frozen baseline/data/pipeline, predeclared quality-loss targets, actual artifact/RAM/CPU/latency comparison and one final evaluation of selected variant. Failures and limited support reported. |
| ML5. C++ deployment feasibility, deferred |Audit selected-feature and runtime/export parity only after ML evidence.|Exact input semantics and timing/provenance reproduced or limitations/retraining declared. No silent native-feature→C++28 substitution. |

The initial recommendation is UNSW-NB15's official prepared subsets. Raw-PCAP access, live collection, the28-feature engine and native IPv6 attack data no longer block **prepared-table model-compression research**. They may limit later product claims. N-BaIoT/NF-UNSW/CIC sources provide documented secondary options; do not restart raw acquisition loops or lab setup by default.

[Dataset evidence](ml-research/DATASET_RECOMMENDATION.md) · [model/compression proposals](ml-research/BASELINES_AND_COMPRESSION.md) · [audit/evaluation protocol](ml-research/EVALUATION_PLAN.md).

ML2 now has actual acquisition/audit evidence and train-only preprocessing: [measured report](ml-research/UNSW_DATA_AUDIT.md). Publisher403 required corroborated alternative files. Exact input-group overlap is removed in a new explicitly pooled protocol; original recording independence remains unverified. The frozen split has156,357/50,623/50,693 rows and196 encoded columns. Nine new tests pass, and the C++ freeze remains verified. No classifier or compression result exists. Next is ML3 only after explicit authorization and predeclaring a bounded search/selection rule; do not automatically train.
