# Same model, much smaller inference process

28 November 2026. Continue from GitHub `e9eeab7935016a1fc7398a5bb244e39344d8ada1` on `research/ml-first-compression`.

The 15.29KiB model was already small; Python/framework/general preprocessing dominated its process memory. We replaced that inference path with a separate C++20 program. The SAME179-node pruned tree, all90 leaves, original probabilities and threshold0.6 remain unchanged. Nothing was trained or quantized. The existing network capture engine is untouched. The consumed final test was not read, transformed or predicted in this task.

Your approximately160MiB laptop Python measurement motivated this work; it is user-reported, not independently remeasured here. The following are actual cloud measurements, not laptop guarantees.

## Which features really matter?

The original pipeline accepts42 raw fields, scales39 numeric columns and creates157 categorical indicators:196 encoded columns. Only32 encoded columns are used in a split. They require27 raw fields:24 numeric and the3 strings proto,service,state. The other15 raw fields and164 encoded outputs are unnecessary for this frozen tree.

| Original encoded index | Encoded feature | Required original field | Operation |
| --- | --- | --- | --- |
| 0 | `numeric__dur` | `dur` | original median impute, mean subtraction, scale division; float32 conversion |
| 1 | `numeric__spkts` | `spkts` | original median impute, mean subtraction, scale division; float32 conversion |
| 2 | `numeric__dpkts` | `dpkts` | original median impute, mean subtraction, scale division; float32 conversion |
| 3 | `numeric__sbytes` | `sbytes` | original median impute, mean subtraction, scale division; float32 conversion |
| 4 | `numeric__dbytes` | `dbytes` | original median impute, mean subtraction, scale division; float32 conversion |
| 6 | `numeric__sttl` | `sttl` | original median impute, mean subtraction, scale division; float32 conversion |
| 9 | `numeric__dload` | `dload` | original median impute, mean subtraction, scale division; float32 conversion |
| 12 | `numeric__sinpkt` | `sinpkt` | original median impute, mean subtraction, scale division; float32 conversion |
| 13 | `numeric__dinpkt` | `dinpkt` | original median impute, mean subtraction, scale division; float32 conversion |
| 14 | `numeric__sjit` | `sjit` | original median impute, mean subtraction, scale division; float32 conversion |
| 20 | `numeric__tcprtt` | `tcprtt` | original median impute, mean subtraction, scale division; float32 conversion |
| 21 | `numeric__synack` | `synack` | original median impute, mean subtraction, scale division; float32 conversion |
| 23 | `numeric__smean` | `smean` | original median impute, mean subtraction, scale division; float32 conversion |
| 24 | `numeric__dmean` | `dmean` | original median impute, mean subtraction, scale division; float32 conversion |
| 25 | `numeric__trans_depth` | `trans_depth` | original median impute, mean subtraction, scale division; float32 conversion |
| 26 | `numeric__response_body_len` | `response_body_len` | original median impute, mean subtraction, scale division; float32 conversion |
| 27 | `numeric__ct_srv_src` | `ct_srv_src` | original median impute, mean subtraction, scale division; float32 conversion |
| 28 | `numeric__ct_state_ttl` | `ct_state_ttl` | original median impute, mean subtraction, scale division; float32 conversion |
| 30 | `numeric__ct_src_dport_ltm` | `ct_src_dport_ltm` | original median impute, mean subtraction, scale division; float32 conversion |
| 31 | `numeric__ct_dst_sport_ltm` | `ct_dst_sport_ltm` | original median impute, mean subtraction, scale division; float32 conversion |
| 32 | `numeric__ct_dst_src_ltm` | `ct_dst_src_ltm` | original median impute, mean subtraction, scale division; float32 conversion |
| 35 | `numeric__ct_flw_http_mthd` | `ct_flw_http_mthd` | original median impute, mean subtraction, scale division; float32 conversion |
| 36 | `numeric__ct_src_ltm` | `ct_src_ltm` | original median impute, mean subtraction, scale division; float32 conversion |
| 37 | `numeric__ct_srv_dst` | `ct_srv_dst` | original median impute, mean subtraction, scale division; float32 conversion |
| 76 | `categorical__proto_icmp` | `proto` | exact string equality to `icmp` |
| 81 | `categorical__proto_igmp` | `proto` | exact string equality to `igmp` |
| 110 | `categorical__proto_mobile` | `proto` | exact string equality to `mobile` |
| 149 | `categorical__proto_sun-nd` | `proto` | exact string equality to `sun-nd` |
| 150 | `categorical__proto_swipe` | `proto` | exact string equality to `swipe` |
| 158 | `categorical__proto_udp` | `proto` | exact string equality to `udp` |
| 172 | `categorical__service_-` | `service` | exact string equality to `-` |
| 192 | `categorical__state_REQ` | `state` | exact string equality to `REQ` |

Unused raw fields: `rate`, `dttl`, `sload`, `sloss`, `dloss`, `djit`, `swin`, `stcpb`, `dtcpb`, `dwin`, `ackdat`, `ct_dst_ltm`, `is_ftp_login`, `ct_ftp_cmd`, `is_sm_ips_ports`.

Full median/mean/scale values, original index-to-slot mapping and model identity: [FEATURE_PLAN.json](native/FEATURE_PLAN.json). Exact hexadecimal binary64 constants for every original node/threshold/both probabilities and used scaler: [generated_tree.hpp](../../inference/generated_tree.hpp). The exporter uses the trusted frozen joblib artifacts, verifies hashes/package versions, and performs no fit or parameter editing. It preserves all prediction-relevant arrays; impurity/sample-count/training metadata is not needed in the executable. This is an export of the model, not a newly compressed/retrained model.

## Unnecessary work removed

Inference no longer imports Python/numpy/pandas/scipy/sklearn/joblib, constructs42-column DataFrames, scales15 unused numeric columns, creates149 unused category indicators, or assembles a196-column sparse matrix. It uses fixed arrays:24 scaled numbers plus8 indicators. It does not need the full model serialization or preprocessor objects at runtime. No teacher, second classifier, model loader, plugin runtime or new capture architecture was introduced.

Correctness requires the original operation order: binary64 parsing/imputation → separate binary64 subtraction and division → the original sklearn float32 input conversion → comparison with original binary64 split thresholds using <= → both original leaf probabilities → malicious if p>=0.6. Thresholds are NOT folded into raw units and probabilities are NOT recomputed as1-p. CMake disables unsafe floating-point optimization. The existing float32 conversion is not new quantization.

## Parity and failure tests

| Check | Release | ASan + UBSan |
| --- | --- | --- |
| Training rows |156,357 exact|156,357 exact|
| Validation rows |50,623 exact|50,623 exact|
| Both probabilities / label / leaf mismatches |0 / 0 / 0|0 / 0 / 0|
| Leaves / node witnesses exercised |90 / 179|90 / 179|
| Encoded split-boundary cases |267 pass|267 pass|
| Raw preprocessing/category cases |313 pass|313 pass|
| Native unit suite |1/1 pass|1/1 pass|
| Independent CLI contract tests |7/7 pass|7/7 pass|
| Existing Python + new CLI regression tests |54/54 pass|7 CLI tests repeated under sanitizers|

All89 internal splits were tested at the nearest float32 value and its immediate neighbours on either side, using real training/validation path witnesses. All267 cases reached the intended node. Raw preprocessing cases include NaN imputation for every required numeric field, inverse-scaled threshold neighbours, exact/unknown/case-changed categories and CSV quoting. Separate C++ decision tests assert below0.6 → normal, exactly0.6 and above → malicious. No actual leaf has probability exactly0.6; the artificial decision-boundary checks do not claim such real observations exist.

Training/validation raw rows were selected from checksummed source CSVs using the frozen split assignment BEFORE constructing feature frames; source files named training/testing are not the final evaluation partition. Non-allowed rows were skipped. Frozen train.npz/validation.npz matrices were checked exactly against the original transform. No final-test matrix, labels or examples were opened. Source SHA checks necessarily stream source file bytes; excluded records were never materialized as ML examples. Probabilities round-trip decimal binary64 and compare with exact equality; all leaves match. No labels or accuracy outcomes were used to alter this implementation.

[Release parity receipt](native/parity-release.json), [sanitized receipt](native/parity-sanitized.json), [54-test log](native/python-tests.txt), [sanitized CLI log](native/sanitizer-cli-tests.txt), [verification manifest](native/verification.json). Sanitizers produced no diagnostics. Original model/preprocessor/workload pins and25 capture source/build/test/workflow blobs are unchanged. Local tests were run; the frozen workflow does not run this branch, so no remote CI pass is claimed.

## Measured resources

The identical trusted2048-row validation workload was used in separate clean processes on x86_64 Linux/GCC14.2, one CPU affinity and one native/library thread. Batch1 uses256 evenly spread observations; batch256 uses all2048, with2 warmup batches and5 repetitions. Python uses the unchanged original benchmark helper and full preprocessing; C++ includes required preprocessing and classification. Raw CSV loading/output and process startup are excluded from in-memory latency in BOTH pipelines. No packet capture/feature generation is included.

| Storage / memory | Measured amount |
| --- | --- |
| Original model joblib |15,657 bytes (15.29KiB)|
| Original preprocessor joblib |6,992 bytes (6.83KiB)|
| Original model + preprocessor artifacts |22,649 bytes; excludes Python/runtime|
| Native executable, unstripped / stripped |41,136 / 35,456 bytes (34.62KiB stripped)|
| Native tree node array |5,728 bytes, all179 original nodes|
| Native typed prediction/preprocessing arrays + threshold |6,700 bytes, embedded in executable; excludes schema names/string literal storage, linker/layout overhead|
| Python process peak |130.86MiB|
| C++ benchmark process peak (preloaded inputs included) |3.01MiB|
| C++ streaming process peak, five runs |1.82–1.82MiB|

| Pipeline scope | Python | C++ |
| --- | --- | --- |
| Batch1 latency p50 |3.839697 ms|0.000118 ms|
| Batch1 latency p95 |5.744889 ms|0.000504 ms|
| Batch1 CPU per row |4,020.749715 µs|0.075218 µs|
| Batch1 throughput |249.011232 rows/s|13,293,676.380747 rows/s|
| Batch256 latency p50 |4.547301 ms/batch|0.023207 ms/batch|
| Batch256 CPU per row |19.403117 µs|0.084113 µs|
| Batch256 throughput |53,254.350471 rows/s|11,882,076.586020 rows/s|

The practical streaming executable processed2048 raw CSV rows with startup, parsing, classification and output to /dev/null in a median 20.85ms parent-observed wall time (98,217 rows/s), using 15.69ms process CPU. Parent timing includes Python launcher fork/exec/wait overhead and is reported separately from in-memory benchmarks. Child /proc VmHWM measures child memory, not inherited parent RSS. No equal-scope Python CSV process benchmark was run; do not use this number for a cross-language speedup ratio.

C++ sub-microsecond latency is near timer/call overhead and reflects cached in-memory data. CPU/throughput amortize1024 complete identical row sequences per repetition; Python helper timings retain its original unamortized workload. Both have the same observations, order, batch sizes and thread constraints, but different loop counts/representations are disclosed. These are pipeline costs, not a language-only comparison or network-throughput guarantee. Batch256 is a more useful broad comparison than advertising a huge batch1 ratio. The busy Python batch1 CPU percentage was 99.87% of one core; that is active computation, not idle-inclusive laptop usage or energy consumption. C++ amortized active CPU is also approximately one core. Model-only Python batch256 median CPU reads0 on this virtual clock; this is below clock resolution, not free computation. Raw timings including that limitation are preserved.

No additional model-storage compression is claimed: the native parameter arrays have a different representation from joblib, retain the same prediction values and are already included in the larger executable. Dynamically linked standard runtime installation size is not counted as executable size; shared pages are included in RSS. Shared-host contention, cache/branch effects, fixed order and only5 repetitions limit precision. [Every timing repetition, throughput, dependencies, storage and streaming result](native/resources.json); [machine/compiler/build receipt](native/machine.json).

## Laptop reproduction

Prerequisites: Linux, C++20 compiler, CMake>=3.20, binutils (strip/ldd), and Python3.12 with venv/pip for the optional original-Python comparison/export/parity. Building/running the standalone program itself needs NO Python or ML libraries. Use a trusted checkout; exact pinned packages are required only for research verification. No dataset download, training or final-test access occurs below. Use new output directories to preserve previous receipts.

```bash
cd sentinel
git switch research/ml-first-compression
cmake -S inference -B build-inference-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-inference-release -j2
ctest --test-dir build-inference-release --output-on-failure
build-inference-release/sentinel-tree --info
# The following Python setup is for comparison/verification, not native inference.
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
sha256sum -c repro/SHA256SUMS
python -m ml.final_eval verify-kit --output artifacts/native-kit
python -m unittest ml.test_cpp_inference -v
timeout 120s python -m ml.cpp_parity --kit artifacts/native-kit --binary "$PWD/build-inference-release/sentinel-tree" --driver "$PWD/build-inference-release/sentinel-parity" --output artifacts/native-kit-parity.json
timeout 240s python -m ml.cpp_benchmark --kit artifacts/native-kit --build build-inference-release --output artifacts/laptop-native-comparison
# Native inference on the same generated CSV, without a Python process:
build-inference-release/sentinel-tree artifacts/laptop-native-comparison/validation.csv > artifacts/native-predictions.csv
cat artifacts/laptop-native-comparison/comparison.json
# Memory-safety checks (never benchmark a sanitizer binary):
cmake -S inference -B build-inference-sanitized -DCMAKE_BUILD_TYPE=Debug -DSENTINEL_INFERENCE_SANITIZERS=ON
cmake --build build-inference-sanitized -j2
ctest --test-dir build-inference-sanitized --output-on-failure
SENTINEL_NATIVE_BUILD=build-inference-sanitized python -m unittest ml.test_cpp_inference -v
```

The kit parity command checks2048 validation rows plus boundary/preprocessing cases; it is intentionally not claimed to cover all training leaves. Full207k-row parity requires existing audited source/prepared caches: add `--data /path/to/unsw-source --prepared /path/to/prepared-verified` to ml.cpp_parity. It loads train/validation only, verifies assignment/source pins and matches frozen matrices. Regenerate constants only with `python -m ml.cpp_export --kit artifacts/native-kit` and inspect the diff; there should be none. Native inference input bounds/error behavior are documented in [inference/README.md](../../inference/README.md).

## Limits and next step

This is a verified table-feature inference runtime, not a live IDS. The27 UNSW fields include behavioural/cross-flow quantities and do not automatically exist in the frozen28-feature capture engine. The program neither collects nor computes them. IPv4/IPv6 packets are not parsed here. All previous Fuzzers/generalization/false-positive limitations still apply; faster inference does not improve detection quality. No new final-test score is claimed.

Next: run these commands on the Omarchy laptop and preserve its receipt. Confirm the RAM/CPU savings there before separately considering how to supply the required fields with compatible definitions. Keep the frozen detector, threshold, previous models/results, capture code, branches and original Git bundle unchanged. No training or additional compression is needed for this checkpoint.
