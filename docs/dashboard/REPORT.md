# Offline dashboard acceptance report

Date: 1 December 2026. Branch: `dashboard/offline-demo`.

## Delivered behavior

The experimental live intrusion detection extension is concluded. This separate branch starts from its completed research baseline, remote commit `5e6ed6e959963acc6cc9b72b1a91b423396e4bfb`, tree `41daa2470f84d456cda775914a8afb654f5e1761`. It adds a responsive offline demonstration of the verified UNSW model, with no packet collection. Previous projects, source engines, experimental reports, artifacts and branches are preserved.

The UI provides all 27 required original fields with names, descriptions, units, numeric/category validation, expandable sections and a separate feature guide. It includes two permitted validation examples. Actual native output supplies the classification, both probabilities and selected leaf. The UI displays malicious probability, the unchanged 0.6 threshold, measured C++ preprocessing/prediction time and separate subprocess/IPC elapsed time. There are dedicated historical evidence and feature-guide pages. Desktop, tablet and phone layouts were exercised. There are no externally fetched assets or ML runtime dependencies.

The local server uses Python's standard library only as HTTP/validation/process orchestration. `dashboard/native.cpp` includes the preserved original inference headers and calls the original predictor. It does not duplicate Python preprocessing, alter learned values, quantize, retrain or replace the threshold. It enforces one CSV record and wraps the original call with a timer. It is built independently of the capture engine. Runtime errors never turn into hardcoded or fallback predictions. Request bounds, loopback-only binding and an executable/source integrity check are included.

## Actual checks

| Check | Measured result |
|---|---|
| Backend, form contract, native adapter and real HTTP API | 21/21 tests pass |
| Real Chromium acceptance | 7/7 tests pass |
| Release adapter vs preserved original native CLI | 2,048 validation records; zero probability/class/leaf mismatches |
| ASan + UBSan adapter vs preserved original native CLI | Same 2,048 validation records; zero mismatches; no sanitizer diagnostics |
| Preserved capture regression, libpcap enabled | 14/14 pass |
| Preserved capture regression, libpcap disabled | 14/14 pass |
| Preserved native inference regression | 1/1 pass |
| Browser layouts | 1440 px desktop, 768 px tablet, 390 px phone; no page overflow in tested views |

The parity workload SHA-256 is `70c77eb5f250adf0bdc6a46c672c298ebb49572b140a94123ccbaeab5a3c70aa`. It is the previously exported 2,048-row validation-only benchmark workload. Release parity took 5.77 seconds and sanitizer parity 21.75 seconds, including thousands of subprocess launches; these are verification durations, not detection/inference speed benchmarks. The original Python/native equivalence is preserved historical evidence: the new checks independently compare this adapter to the original native CLI without loading any Python estimator.

API tests cover missing/extra/duplicate keys, NaN/infinity, negatives, integer/range errors, category case/unknown handling, oversized bodies, forbidden origins/hosts, file-path rejection, missing/changed executable, multi-record rejection and engine failure. Browser tests submit both examples to C++, verify invalid input blocks submission, confirm edits/reset clear results, reject stale delayed responses after edits, exercise backend errors and check all 27 guide rows. They assert no JavaScript page errors or external asset requests. Strict CSP remains enabled; browser test waits were adapted to avoid eval. Optional browser dependencies are not required by users.

Logs, parity and build receipts are in this directory. Local paths in logs describe the cloud runner, not required laptop paths. The laptop has not yet run this dashboard. Screenshots of classifier/evidence/mobile were inspected in the cloud; the UI is not certified for every browser or assistive technology.

## Validation examples and evaluation integrity

`dashboard/examples.json` contains two raw 27-field observations with provenance, selected as the first correctly classified normal and malicious records from the permitted validation workload. Their benchmark indices are 1 and 2; the malicious illustration is Analysis. Ground-truth metadata comes from the frozen validation membership mapping, not a source table filename. A prepared table named testing can contain validation rows under the existing split: partition identity is established by the frozen metadata, not its name.

The normal example produces malicious probability `0.28051001821493626`; the Analysis example produces `0.9983746169344598`, using the original predictor. These values are test observations, not runtime constants used to predict. Both examples are intentionally curated and cannot estimate detection accuracy. Their labels/provenance are outside model inputs. No raw consumed final-test rows, predictions, labels or arrays were opened. Only previously published aggregate result files were read for the requested historical evidence. No model selection, tuning or new final evaluation took place.

## Historical evidence displayed, with scope

| Previously verified result | Value |
|---|---|
| Final frozen UNSW accuracy | 93.07% |
| Malicious precision / recall | 97.13% / 91.81% |
| False-positive rate / F1 | 4.73% / 94.40% |
| Confusion matrix, rows true normal/malicious | [[17595,874],[2639,29585]] |
| Selected tree storage | 15,657 bytes (15.29 KiB), 179 nodes |
| Original vs pruned tree storage | 222,217 vs 15,657 bytes; 14.19x smaller (92.95% reduction) |
| Historical Python vs native peak RSS | 130.86 vs 3.01 MiB; 97.70% reduction |
| Historical cached preprocessing + prediction p50 | Python 3.840 ms; native 0.118 microseconds |

These are unchanged historical measurements, not new dashboard or laptop benchmarks. The pruning comparison is against the original Decision Tree and does not claim identical quality or forest-equivalent compression. Native peak RSS includes the old preloaded validation workload but excludes the web server/browser. Cached microbenchmark latency excludes startup, CSV and HTTP, and is not comparable directly to one dashboard call. `dashboard/evidence.json` contains exact metrics, source hashes and pinned report links. Existing unsuccessful experiments remain intact. Fuzzers recall remains only 54.06%; normal/malicious overlap, prepared-dataset bias and limited transfer to real networks persist.

## Limits and next step

This is an **offline network intrusion classification prototype** for prepared UNSW-compatible feature records. It is not an operational IDS. No proven mapping from raw live packets to every required UNSW feature is available. In particular, encrypted application semantics and original exporter context cannot be recovered simply from header availability. Feature-unit caveats are displayed rather than inventing conversions.

Server-side validation rejects missing/nonfinite values and obvious bounds errors; it does not certify cross-field realism, detect out-of-distribution input or calibrate probabilities. Unknown category strings follow the original encoding. Each request starts one process: this keeps the demonstration simple but adds milliseconds of launch overhead. The single-threaded server is loopback-only and not a production service. No model artifact signing, multi-user access, authentication, batch upload, live sensor or database was added.

The next practical step is to run the documented build, tests and server on the Omarchy laptop, use the two examples and inspect the form. Measure whole-dashboard memory separately if needed; do not apply the 3.01 MiB standalone figure to the UI process. No additional training or live experiment is needed for this demonstration.
