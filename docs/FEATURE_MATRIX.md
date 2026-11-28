# ML-first status matrix

| Requirement | Current status |
| --- | --- |
| Primary objective |Smaller/cheaper network intrusion model with minimal quality loss |
| Prediction task |Binary normal/malicious; per-attack metadata retained for evaluation |
| Separate research branch |research/ml-first-compression from frozen a53714c checkpoint |
| C++20 engine/catalogue/build/tests |Frozen unchanged;28 features retained, not a dataset-selection restriction |
| Prepared-dataset comparison |UNSW official subsets recommended; NF-v2, corrected CIC, CICIoT2023 and N-BaIoT compared with provenance/imbalance/leakage limits |
| Actual prepared-file audit |Complete:257,673 rows,93,000 normal/164,673 malicious; publisher403, corroborated alternatives and pinned hashes |
| Baseline proposal |Dummy, Logistic Regression, Decision Tree, bounded RF; boosting/MLP conditional |
| Compression proposal |Pruning, ensemble reduction, distillation, supported INT8; no method run |
| Evaluation/data integrity |New pooled input-group split156,357/50,623/50,693; raw/encoded overlap0; no session/device independence claim;414 conflicting-label groups retained |
| Preprocessing |42 inputs→196 float64 CSR columns; train-only fitted numeric scaler/imputer and nominal encoder; two reproducible runs |
| Verification |9 new tests;14 existing CTest cases ×4 Release/sanitizer,pcap on/off configurations;25 frozen blobs unchanged |
| Real performance/compression savings |Unmeasured; no models trained in this phase |
| Raw-PCAP/lab work |Paused; preserved historical evidence, not current prerequisites |
| C++/live inference integration |Deferred until ML results and separate feature/runtime parity gate |

[Exact freeze inventory](ml-research/CPP_FREEZE.json) · [research](ml-research/DATASET_RECOMMENDATION.md). Earlier matrices/results remain preserved on previous branches and in docs/LEGACY_FEATURE_MATRIX.md.

[Measured report and local commands](ml-research/UNSW_DATA_AUDIT.md) · [All input meanings](ml-research/UNSW_FEATURE_GUIDE.md).
