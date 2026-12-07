# SENTINEL known-family v2: final development report

7 December 2026 · `research/cicids-csv-first`. The [versioned roadmap](../FINAL_ROADMAP_V2.md) was published **before** v2 preparation and fitting. Its baseline and optimization milestones are preserved at GitHub commits `375c943daac74aefb9eae78fc6ae67e63d6c1496` and `4fb9b8359183f4786df47631814c785cee489d50`. This report records Phase 3 integration without changing any fitted v2 model, the old v1 models or the completed UNSW research.

## Decision in plain language

**The narrow known-family development goal passed; independent detection quality remains unproven.** A conventional 500-tree Random Forest recognized three supported attack families in group-separated development sessions. A 105-node pruned tree retained aggregate recall within two percentage points while reducing its serialized model size by 99.94%. The native tree exactly matched Python and now runs behind the existing bounded passive TCP segment engine and a separate offline demonstration dashboard. All these samples come from the same CICIDS2017 lab campaigns. No fresh independent recording or final test was available, and the previously consumed Friday test was never reopened.

## Phase 1: preparation and baseline

Only cached Tuesday, Wednesday and Thursday-morning original-style labelled CSVs were read. Their bytes matched previously pinned SHA-256 receipts. FlowGuard's real-data methodology informed the day/source audit and 500-tree baseline, but its corrupted flag columns, eleven-feature mapping, synthetic samples, scalers and ensemble were not copied. The [baseline report](BASELINE_REPORT.md) details the source exclusions and class distributions; [AUDIT.json](AUDIT.json) and [SPLIT_QUALITY.json](SPLIT_QUALITY.json) are machine-readable.

Canonical bidirectional five-tuple groups stay wholly in one development partition; label-mixed tuple groups were quarantined. This excluded **148,830** otherwise eligible rows. Only **FTP-Patator, SSH-Patator and DoS Hulk** met the frozen per-partition support floor. Fit sampling took 41,112 rows in complete groups, half benign. Validation had 69,621 rows; development holdout had 69,764. Source rows with blank labels, invalid measurements, unsupported protocols or incomplete grouping were counted and excluded. No Friday rows were read. Exact nine-feature patterns still repeat across different tuples and sometimes have conflicting labels, so session separation is not feature-pattern uniqueness or episode independence.

| 500-tree forest | Fit sample recall/FPR | Validation recall/FPR | Development holdout recall/FPR | Compressed joblib bytes |
|---|---:|---:|---:|---:|
|Existing nine features|96.41% / 3.26%|**97.45% / 3.21%**|**97.68% / 3.39%**|7,115,210|
|Nine plus six directional counts/payload measurements|96.18% / 3.03%|97.36% / 2.89%|97.69% / 3.06%|6,177,072|

Both pass the predeclared >=90% recall and <=10% FPR development gate. The extension did not improve validation macro-family recall by two points, so the roadmap chose the **nine-feature forest**. Family recall for the selected baseline was FTP 99.56%, SSH 78.80%, Hulk 99.84% on validation. Full accuracy, precision, F1, AP, confusion matrices and family supports are in [BASELINE.json](BASELINE.json). A novel-feature-pattern sensitivity analysis is in [SENSITIVITY.json](SENSITIVITY.json); it does not replace primary metrics.

## Phase 2: one frozen optimization comparison

The single predeclared comparison tried 100/250-tree prefixes, depth-12 and pruned trees, and a top-eight-feature 100-tree forest. Thresholds came only from {0.3, 0.5, 0.7} on validation. The [optimization report](OPTIMIZATION_REPORT.md) and [OPTIMIZATION.json](OPTIMIZATION.json) preserve every result. The smallest candidate meeting the frozen size, recall and FPR gates is a **105-node pruned tree at threshold 0.7**, still using all nine original features.

| Model | Validation recall/FPR | Development holdout recall/FPR | Artifact bytes |
|---|---:|---:|---:|
|500-tree reference|97.45% / 3.21%|97.68% / 3.39%|7,115,210|
|Selected pruned tree|96.29% / 1.41%|96.15% / 1.59%|4,084|

The artifact reduction is **99.94%** using the same compressed joblib format. Aggregate recall loss is 1.16 and 1.53 percentage points on validation and development holdout. **SSH recall falls much further: 78.80%→69.16% on validation and 80.57%→68.18% on holdout.** The aggregate metric is dominated by Hulk; the tree is a compact research choice, not a validated general-purpose IDS. Neither model was tuned with Friday data.

## Phase 3: native export, capture and dashboard

The native [export receipt](EXPORT_V2.json) pins the selected 105-node tree: Python artifact SHA-256 `684c0c310421804c8fe41130f731a8b8698422aaa4102002a833c8ff4032747d`; C++ parameter header SHA-256 `b5a1826b76fe81801f463acb33f5e307e71e07e70816276eece8d6ffcd319d3d`, **4,494 bytes**. The native executable is **32,488 bytes**, dynamically linked. The inference path has no Python or ML-library runtime dependency; the optional dashboard's loopback HTTP server uses the Python standard library.

[Parity](PARITY_V2.json) covered **180,497 real train/validation/development-holdout rows and 104 synthetic float32 split-boundary probes**. Maximum probability error was **0** and guarded classification mismatches **0**. No threshold-boundary abstention occurred in these samples. The model parameters, input order and 0.7 threshold were not changed for export.

`sentinel-cic-v2-shadow` reuses the existing checked decoder, bounded TCP segment engine, classic-PCAP replay and passive nonpromiscuous libpcap adapter. The selected tree needs **no additional packet features**: all six directional extension candidates were rejected by selection. Unsupported protocols, incomplete handshakes/flows, capacity loss, malformed capture and reported loss remain `unknown`; no packets are blocked. The cached **3,856-packet / 125-segment** recording produced 125 scores with zero reported drops and peak 24 flow slots. The offline reader and a link-time libpcap fixture gave **125/125 identical feature, probability and classification outputs**. The fixture opened no real interface. Actual laptop NIC behavior, upstream loss, capture offload effects and live detection labels remain unmeasured.

A separate [v2 dashboard](../../../../dashboard/README.md) accepts the nine values, validates their arithmetic, calls the actual native predictor, and shows the score, current process call time, measured benchmark resources and optional sensor coverage counters. It includes permitted development examples, including a missed SSH attack. The preserved UNSW dashboard and model remain the default existing demonstration.

## Resource results and checks

[Inference benchmark](BENCHMARK_V2.json): same 2,048 validation vectors ×32 warm repetitions =65,536 scores, plus 100 **distinct-input** single-row calls; medians of three fresh processes. An initial invariant-row microbenchmark was superseded after discovering the compiler could reuse work; [BENCHMARK_V2_INITIAL.json](BENCHMARK_V2_INITIAL.json) preserves that unsuccessful method. Timed inference excludes model load, CSV parsing, capture, browser and HTTP. Python forest uses two threads; the tree/native calls are single threaded. These are **cloud** measurements, not Omarchy laptop numbers.

| Inference implementation | Peak process RAM | Batch CPU s | Batch throughput | Warm single-row call |
|---|---:|---:|---:|---:|
|Python 500-tree forest|158.97 MiB|13.050|5,348 rows/s|113.53 ms|
|Python selected tree|121.76 MiB|0.00517|11.98 million rows/s|56.64 µs|
|Native selected tree|**1.95 MiB**|**0.00201**|**32.58 million rows/s**|45.5 ns|

The native process used about **98.4% less peak RAM than the same tree in Python** under this workload. The warm one-row numbers cycle through 100 distinct cached rows to avoid invariant-row hoisting, but remain sensitive to cache, call overhead and compiler effects; they are not end-to-end alert latency. Under the tiny recorded PCAP workload, [shadow benchmark](SHADOW_BENCHMARK.json) measured median **0.00512 s wall, 0.00512 s CPU, 2,440 KiB peak RSS** over three fresh runs for 3,856 packets and 125 emitted segments. This short replay is insufficient for a stable live CPU-utilization claim; the instantaneous busy-loop CPU figure is not idle sensor usage.

Release and ASan/UBSan builds with libpcap enabled and disabled each passed **17/17 CTest groups**. New v2 native/group tests passed **5/5**, v2 dashboard API tests **5/5**, preserved UNSW dashboard tests **21/21**. Headless Chromium desktop (1280×800) and mobile (375×812) checks passed classification, metric display and horizontal-overflow assertions. No sanitizer diagnostic was observed. [CHECKS_V2.json](CHECKS_V2.json) and logs retain exact scope. Five v1 frozen file hashes still match their original release freeze; the consumed v1 final evaluation was not rerun.

## Limitations and next valid evidence

The source is a mirrored legacy CICIDS2017 CSV, not a new independent capture. Its producer has known flag/statistical defects, and our selected nine derivations avoid those columns. Entire tuple groups with multiple labels were removed; this makes the development cohort narrower and easier than the full recording. Sessions still share hosts, scripts and main attack episodes. The runtime admits checked initial-SYN/handshake first-FIN IPv4 TCP segments, whereas many legacy CSV rows have different membership. Therefore **development metrics cannot be stated as live performance**. The v1 cross-family Friday failure remains valid and the Friday set is permanently consumed. Three supported families and a weak SSH result do not establish broad attack coverage.

The current task does not have a fresh independently recorded and reliably labelled final test. The next scientifically valid step is to collect or obtain such authorized data under a newly frozen protocol and repeat laptop resource checks; neither happened here. The system is suitable for a **shadow-mode college demonstration** with explicit coverage/unknown reporting, not for security decisions.

Sources and prior methods: [CICIDS2017 publisher and research-use information](https://www.unb.ca/cic/datasets/ids-2017.html); [pinned mirrored CSV revision](https://huggingface.co/datasets/bencorn/CICIDS2017/tree/811c007f08d693a8a8b4226c197c138391806ce6); [FlowGuard pinned reference](https://github.com/puneetdixit200/flowguard/tree/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c). Source code and research references were inspected for methodology, not used as model weights or attack traffic.
