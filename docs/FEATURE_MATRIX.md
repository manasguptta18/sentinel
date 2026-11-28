# ML-first status matrix

| Requirement | Current status |
| --- | --- |
| Primary objective |Smaller/cheaper network intrusion model with minimal quality loss |
| Prediction task |Binary normal/malicious; per-attack metadata retained for evaluation |
| Separate research branch |research/ml-first-compression from frozen a53714c checkpoint |
| C++20 engine/catalogue/build/tests |Frozen unchanged;28 features retained, not a dataset-selection restriction |
| Prepared-dataset comparison |UNSW official subsets recommended; NF-v2, corrected CIC, CICIoT2023 and N-BaIoT compared with provenance/imbalance/leakage limits |
| Actual prepared-file audit |Complete:257,673 rows,93,000 normal/164,673 malicious; publisher403, corroborated alternatives and pinned hashes |
| Actual baselines |Four fixed single-seed fits: Dummy, Logistic Regression, Decision Tree, bounded 64-tree RF; validation only |
| Selected research reference |RF by predeclared quality/resource rule; macro-F1 .93311, malicious recall .95656, FPR .09376; not deployment-ready |
| Compact comparator |Tree 222,217 bytes vs RF 9,365,321 bytes; recall .93899 fails one-point-loss envelope |
| Compression proposal |Pruning, ensemble reduction, distillation, supported INT8; no method run |
| Evaluation/data integrity |New pooled input-group split156,357/50,623/50,693; raw/encoded overlap0; no session/device independence claim;414 conflicting-label groups retained |
| Preprocessing |42 inputs→196 float64 CSR columns; train-only fitted numeric scaler/imputer and nominal encoder; two reproducible runs |
| Verification |20 current ML metric/preprocessing/protocol tests;25 frozen blobs unchanged. Prior audit had56 CTest passes |
| Actual resource evidence |Separate-process single-thread cloud storage, CPU, RSS, batch1/batch256 latency; full pipeline and model-only scopes |
| Compression savings |Unmeasured; no compression performed |
| Final test |No new feature/label array access or predictions; earlier data-QC-only history preserved |
| Raw-PCAP/lab work |Paused; preserved historical evidence, not current prerequisites |
| C++/live inference integration |Deferred until ML results and separate feature/runtime parity gate |

[Exact freeze inventory](ml-research/CPP_FREEZE.json) · [research](ml-research/DATASET_RECOMMENDATION.md). Earlier matrices/results remain preserved on previous branches and in docs/LEGACY_FEATURE_MATRIX.md.

[Measured report and local commands](ml-research/UNSW_DATA_AUDIT.md) · [All input meanings](ml-research/UNSW_FEATURE_GUIDE.md).

[Actual baseline report](ml-research/BASELINE_RESULTS.md).
