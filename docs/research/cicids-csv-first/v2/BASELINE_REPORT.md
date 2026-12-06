# Known-family 500-tree baseline, v2 development evidence

7 December 2026. Protocol: [FINAL_ROADMAP_V2.md](../FINAL_ROADMAP_V2.md), frozen and published as `f879c5961c65d13b0c7128cb14cbfff998e6d0be` before source transformation or fitting. This study never reads the consumed Friday test. Its validation and holdout are **development partitions of the same lab attack episodes**, not independent recordings or live detection.

## Source, grouping and coverage

Cached original-style 85-column Tuesday, Wednesday and Thursday-morning CSV bytes matched the previously pinned SHA-256 receipts. No data was downloaded. The C++ `cic::finalize` helper produced the existing nine values; six direct directional count/payload measurements formed the fixed extension. The original packet pilot had checked directional counts, totals and extrema on 125 matched segments. Corrupted legacy flag columns, published rates/means, addresses, ports, timestamps and labels were excluded from model inputs.

The source five-tuple is canonicalized bidirectionally; every occurrence of the tuple within its recording day stays in one SHA-256-assigned partition. A tuple with multiple label families is quarantined in full. Thus repeated connections and literal duplicate source rows with that tuple cannot cross partitions. Different tuples from the *same attack campaign* can cross, so this is not recording/episode independence. Equal numeric feature vectors across different tuples are audited below; they are not proof of duplicate packets. Source timestamps are minute-resolution. Thursday morning has 288,602 entirely blank CSV rows, excluded as unknown labels.

| Source | Rows | Eligible before group audit | Unsupported protocol | Native numeric rejection | Other invalid/blank |
|---|---:|---:|---:|---:|---:|
|Tuesday|445,909|189,201|200,128|56,563|17|
|Wednesday|692,703|357,012|203,253|132,417|21|
|Thursday morning|458,968|67,911|81,911|20,533|288,613|

**148,830** otherwise eligible rows were excluded because their entire tuple group had multiple label families. The support gate retains only FTP-Patator, SSH-Patator and DoS Hulk. Slowloris, Slowhttptest, GoldenEye, Heartbleed, web brute force, XSS and SQL injection lacked the preregistered 100 rows and 30 tuple groups *in each partition after quarantine*. This reduces attack diversity markedly; the baseline cannot claim recognition of those excluded types.

| Development partition | Normal | Malicious | Distinct tuple groups |
|---|---:|---:|---:|
|Fit pool|289,706|35,831|176,804|
|Validation|61,745|7,876|37,737|
|Development holdout|62,002|7,762|37,865|

The deterministic fit sample takes complete groups, all available FTP/SSH groups, up to 12,000 Hulk rows by group and an equal number of benign rows: **41,112 rows**, 20,556/class. The fit sample has 4,499 FTP, 4,060 SSH and 11,997 Hulk rows. This is not a random-row split. Session-group overlap across the three partitions is zero.

## Frozen baseline comparison

Two 500-tree forests were fitted once: nine existing inputs and fifteen inputs including forward/backward packets, payload totals and payload maxima. Both use seed 1729, bootstrap, sqrt feature sampling, balanced-subsample weights, depth 20, leaf 5, two threads, a fixed 0.5 threshold and identical groups/sample. Serialized artifact sizes are compressed joblib bytes, not native deployment bytes.

| Model / partition | Accuracy | Precision | Recall | F1 | FPR | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
|9, fit sample|96.58%|96.73%|96.41%|96.57%|3.26%|99.69%|
|9, validation|96.87%|79.48%|97.45%|87.55%|3.21%|98.82%|
|9, development holdout|96.73%|78.29%|97.68%|86.92%|3.39%|98.81%|
|15, fit sample|96.57%|96.95%|96.18%|96.56%|3.03%|99.70%|
|15, validation|97.14%|81.12%|97.36%|88.50%|2.89%|98.86%|
|15, development holdout|97.02%|79.98%|97.69%|87.96%|3.06%|98.86%|

| Malicious family | 9 validation | 9 holdout | 15 validation | 15 holdout |
|---|---:|---:|---:|---:|
|FTP-Patator|99.56%|99.90%|99.78%|100.00%|
|SSH-Patator|78.80%|80.57%|77.55%|80.34%|
|DoS Hulk|99.84%|99.86%|99.87%|99.90%|

Both pass the frozen aggregate >=90% recall and <=10% FPR gates on validation and development holdout, and each supported family exceeds the 50% floor. The 15-input model lowers FPR by about 0.3 percentage points but slightly lowers validation macro-family recall. The roadmap therefore selects the **nine-input 500-tree forest** as the known-family baseline. This is a feature-view choice made from development data, not an independent test conclusion.

The 9-input model fit used 37.04 CPU seconds and serialized to 7,115,210 bytes; 15 inputs used 30.18 CPU seconds and 6,177,072 bytes. Process high-water RSS at save was 193.13 and 208.66 MiB respectively; the latter process measurement includes the earlier fit and cannot isolate the second model's memory. No inference benchmark or native export is claimed for this baseline milestone.

## Repetition and interpretation

Nine-feature cross-partition **distinct-vector** intersections are 2,963 (fit/validation), 2,912 (fit/holdout) and 1,660 (validation/holdout). In the nine-input fit pool 154 numeric patterns occur under both classes and cover 39,349 rows; validation has 102 such patterns covering 7,626 rows, and holdout 107 covering 7,566. The directional extension barely changes that ambiguity. These are collisions of measurements, not evidence that a single recorded connection leaked between partitions.

As a sensitivity check, the nine-input model's validation rows with **numeric patterns absent from the fit pool** numbered 52,066; recall/FPR there were 99.77%/0.05%. Holdout had 52,243 such rows with 99.81%/0.12%. Repeated-pattern rows therefore drive much of the aggregate ambiguity; the novel-pattern subset is selected post hoc and must not replace primary metrics. Full counts, confusion matrices and family supports are in [AUDIT.json](AUDIT.json), [SPLIT_QUALITY.json](SPLIT_QUALITY.json), [BASELINE.json](BASELINE.json) and [SENSITIVITY.json](SENSITIVITY.json).

**Decision:** Phase 1 passes its narrow development gate, so the single predeclared Phase 2 optimization comparison may proceed. No independent fresh test set exists. Shared lab devices, attack scripts, one main episode per family, tuple-label quarantine, legacy CSV producer quirks and live segment mismatch limit generalization. This result does not overturn the failed cross-family v1 Friday evaluation and must not be called live detection accuracy.
