# Standalone frozen-tree inference

This is a separate C++20 program for already calculated UNSW-NB15 table features. It does not capture packets, calculate network features or link to the frozen capture engine. It implements the SAME 179-node, 90-leaf, depth15 trained tree and classification rule `p_malicious >= 0.6`. It has no Python, scikit-learn, ONNX, libpcap or other ML runtime dependency. The Linux C++ standard library, libc, libm and compiler runtime are dynamically linked.

Build independently of the root project:

```bash
cmake -S inference -B build-inference-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-inference-release -j2
ctest --test-dir build-inference-release --output-on-failure
build-inference-release/sentinel-tree --info
build-inference-release/sentinel-tree your-features.csv > predictions.csv
# Or: producer | build-inference-release/sentinel-tree - > predictions.csv
```

The CSV header must contain all27 names in [FEATURE_PLAN.json](../docs/ml-research/native/FEATURE_PLAN.json) (24 numeric, then proto/service/state). Column order is arbitrary; unused columns are ignored. Output columns: `p_normal,p_malicious,prediction,leaf`. Probabilities round-trip binary64; label0 means normal,1 malicious. The model and threshold are embedded constants, with no runtime override. Check exit status before using outputs. Failure is nonzero with row count and a warning to discard partial output; stdout is deliberately streamed rather than buffered in memory.

Each required numeric field is parsed as a decimal binary64 value; empty/`nan`/`NaN`/`NAN` is imputed with its ORIGINAL training median. Original mean subtraction and scale division are separate binary64 operations; the result is converted to binary32 as in sklearn tree inference. Tree thresholds and both class probabilities retain original binary64 values. This is preservation of the original conversion, not new quantization. No log transforms, normalization of categories or reconstruction of probabilities is applied. Unknown category strings have all matching indicators0. Matching is case/whitespace sensitive.

Bounds: max16384 bytes per physical line,256 CSV columns,128 bytes per numeric token,64 bytes per required category, fixed32 encoded slots, fixed179 nodes and max15 decisions. There is no row-count-sized allocation in streaming inference. Quoted commas and escaped double quotes, LF/CRLF and final line without newline are accepted. Embedded newlines/NUL, malformed quoting, missing/duplicate headers, mismatched column counts, infinities and nonfinite or out-of-finite-float32-range scaled numbers fail explicitly. A UTF8 BOM on a required first header is not supported. Very extreme finite binary64 values just beyond float32 max are conservatively rejected even if a particular library might round down. Extra unused fields are ignored, so invalid unused columns need not reproduce the full Python pipeline's errors. Parity claims concern the declared required-input domain, not identical error behavior for every invalid42-field record.

IEEE754 float32/float64 and round-to-nearest are required. CMake explicitly disables fast math and FP contraction; do not build this code with custom unsafe math flags. GCC14.2/x86_64 Linux is verified here; compile and rerun parity on a different compiler/architecture before claiming compatibility.

`generated_tree.hpp` is a deterministic read-only export of SHA256-pinned artifacts from the trusted kit. Python is needed only for export/parity/Python comparison setup, never to run the executable on your own CSV. `sentinel-parity` is a test-only encoded input driver, not the deployment API. `sentinel-native-benchmark` preloads at most4096 rows, requires the frozen2048-row validation workload, and reports its own memory peak. It is a benchmark executable, not the streaming process.

See [results, precise feature list, measurement scopes and laptop commands](../docs/ml-research/NATIVE_INFERENCE_RESULTS.md). No model training, threshold selection, final-test reuse or live deployment has occurred in this task.
