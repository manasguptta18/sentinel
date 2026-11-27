# ML-first status matrix

| Requirement | Current status |
| --- | --- |
| Primary objective |Smaller/cheaper network intrusion model with minimal quality loss |
| Prediction task |Binary normal/malicious; per-attack metadata retained for evaluation |
| Separate research branch |research/ml-first-compression from frozen a53714c checkpoint |
| C++20 engine/catalogue/build/tests |Frozen unchanged;28 features retained, not a dataset-selection restriction |
| Prepared-dataset comparison |UNSW official subsets recommended; NF-v2, corrected CIC, CICIoT2023 and N-BaIoT compared with provenance/imbalance/leakage limits |
| Actual prepared-file audit |Not performed; reference counts are not local measurements |
| Baseline proposal |Dummy, Logistic Regression, Decision Tree, bounded RF; boosting/MLP conditional |
| Compression proposal |Pruning, ensemble reduction, distillation, supported INT8; no method run |
| Evaluation/data integrity |Proposed train-only preprocessing and official-split/grouped scopes, frozen final test policy |
| Real performance/compression savings |Unmeasured; no models trained in this phase |
| Raw-PCAP/lab work |Paused; preserved historical evidence, not current prerequisites |
| C++/live inference integration |Deferred until ML results and separate feature/runtime parity gate |

[Exact freeze inventory](ml-research/CPP_FREEZE.json) · [research](ml-research/DATASET_RECOMMENDATION.md). Earlier matrices/results remain preserved on previous branches and in docs/LEGACY_FEATURE_MATRIX.md.
