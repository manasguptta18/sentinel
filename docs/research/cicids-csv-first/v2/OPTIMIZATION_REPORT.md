# Frozen v2 optimization comparison

7 December 2026. The [predeclared roadmap](../FINAL_ROADMAP_V2.md) allowed exactly five follow-up candidates after the known-family 500-tree nine-feature baseline passed its development gate. The fit sample, source groups and validation/holdout remained fixed. Candidate thresholds came only from {0.3, 0.5, 0.7}, selected on validation; the development holdout checked the frozen result. **No Friday row or independent final test was accessed.**

| Candidate | Selected threshold | Serialized bytes | Reduction vs 500-tree | Validation recall/FPR | Development holdout recall/FPR | Passes frozen size/recall/FPR gate |
|---|---:|---:|---:|---:|---:|---|
|500-tree nine-feature reference|0.5|7,115,210|0%|97.45% / 3.21%|97.68% / 3.39%|reference|
|100-tree prefix|0.7|1,532,981|78.45%|95.80% / 0.99%|95.65% / 1.11%|No: holdout recall loss >2 points|
|250-tree prefix|0.7|3,830,383|46.17%|95.77% / 0.96%|95.63% / 1.08%|No: size and holdout recall|
|Depth-12 tree|0.7|7,629|99.89%|95.94% / 1.07%|95.84% / 1.24%|Yes|
|Pruned depth-20 tree|0.7|4,084|**99.94%**|**96.29% / 1.41%**|**96.15% / 1.59%**|**Yes; selected**|
|Top-eight 100-tree forest|0.7|1,440,057|79.76%|95.75% / 0.96%|95.58% / 1.07%|No: holdout recall loss >2 points|

The selected 105-node, depth-11 pruned tree uses all nine existing measurements. It saves 7,111,126 serialized bytes (99.94%) relative to the frozen 500-tree reference; aggregate malicious recall falls **1.16 percentage points on validation** and **1.53 points on development holdout**. Its FPR improves from 3.21% to 1.41% on validation and 3.39% to 1.59% on holdout. This meets the preregistered >=70% reduction and <=2-point aggregate recall-loss criteria.

A material family-level cost remains: SSH-Patator recall drops from **78.80% to 69.16%** on validation and **80.57% to 68.18%** on holdout. FTP and Hulk recall remain above 99%. The aggregate objective is dominated by Hulk support and hides this weakness. This does **not** establish minimal degradation for every attack or a deployable detector. Full accuracy, precision, F1, AP, confusion matrices and family support are in [OPTIMIZATION.json](OPTIMIZATION.json).

The model choice is frozen from development evidence. Native export, parity and capture integration may proceed under roadmap Phase 3. There is still no fresh independently recorded test cohort; the consumed Friday test cannot be reused to validate this model. The shared-episode/group limitations and extensive tuple-label quarantine in [BASELINE_REPORT.md](BASELINE_REPORT.md) continue to apply.
