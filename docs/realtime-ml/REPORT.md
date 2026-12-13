# One-second live ML feasibility: NO-GO for deployment

13 December 2026. Branch `feature/real-time-ids`. The existing passive live sensor, rules, dashboard, frozen CICIDS2017/UNSW models and prior results are preserved. No raw capture, label log or fitted model is committed. This is one bounded IoT-23 v1 experiment using cached files; no download, attack generation or live cloud capture occurred.

## What was actually built and checked

An **offline-only** `--packet-observations` option on `sentinel-realtime` emits each decoded packet's source ordinal, timestamp, canonical five-tuple inputs and window identity. Default live and offline prediction output is byte-identical with the option disabled. The [dataset builder](../../tools/build_realtime_iot23.py) runs that same C++ one-second engine on cached captures and joins each packet to the existing audited Zeek connection evidence. It checks exact capture/label SHA-256, packet ordinal, nanosecond timestamp and canonical tuple. A window is admitted only when its packet count agrees and every packet has one known, consistent, source-complete label. Addresses, ports, timestamps, session IDs, rule IDs and rule outcomes are **not** model inputs. The seven numeric inputs are exactly C++ window fields: IP version, protocol number, packets, IP bytes, SYN, RST and unique destination ports.

Five cached capture/log pairs matched their pinned source hashes and completed native replay with no decoder rejection, late packet or capacity drop. The two other cached candidates were unsuitable as complete recordings: Honeypot 5 and malware 42 both end in a truncated PCAP frame. No additional copy was downloaded. Across the five paired recordings, the native sensor emitted **111,503** windows; **31,980** passed packet-level label admission and **79,523 (71.32%)** were quarantined. Source-incomplete Torii records account for most exclusions in scenarios 20/21; scenario 34 also contains coverage-incomplete and mixed-label windows. Exact packet identity mismatches: **0**. [Detailed source and exclusion receipt](WINDOW_QUALITY.json).

| Recording | Normal admitted | Malicious admitted | Role |
| --- | ---: | ---: | --- |
| Honeypot 4-1 (Hue) | 7,807 | 0 | Training |
| Honeypot 7-1 (Somfy) | 1,870 | 0 | Training |
| Malware 34-1 | 2,587 | 9,610 | Training |
| Malware 20-1 (Torii) | 5,588 | 23 | Validation |
| Malware 21-1 (Torii) | 4,474 | 21 | Separate-recording test |

The [protocol](../REALTIME_ML_PROTOCOL.md) fixed this split, seven inputs, threshold and **one** 100-tree Random Forest before fitting. It is session-separated, but 20/21 share Torii behaviour and all infected recordings come from the same IoT-23 lab. Historical audits already inspected these recordings; the test is exploratory, not a pristine independent final set.

## Measured forest result

The one forest used 100 trees, depth at most 8, leaf size at least 5, balanced subsample weights and one CPU thread. Model serialization measured **426,305 bytes**. Training took **0.848 s**; the Python/sklearn process peak was **141,744 KiB**. These are cloud-process measurements, not native C++ or laptop inference costs.

| Separate recording | Normal / malicious | Accuracy | Precision | Recall | F1 | False-positive rate | TN / FP / FN / TP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Validation 20-1 | 5,588 / 23 | 99.982% | 95.833% | 100% | 97.872% | 0.0179% | 5,587 / 1 / 0 / 23 |
| Test 21-1 | 4,474 / 21 | 99.933% | 87.500% | 100% | 93.333% | 0.0671% | 4,471 / 3 / 0 / 21 |

Full precision, train metrics, prediction timing and experiment parameters are in [RF_BASELINE.json](RF_BASELINE.json). The frozen **numeric** recall/FPR gate passed. It is **not a valid live-deployment result**, for the reasons below.

## Why the apparent success is misleading

- **43 of 44 malicious validation/test windows (97.73%) are the identical seven-value vector:** one IPv4 TCP packet, 60 IP bytes, one SYN, no RST, one destination port. Validation has one distinct malicious feature vector; test has two. The same dominant vector also occurs **50 times with a benign label** in training. A model seeing these seven values cannot distinguish those normal and malicious packets by behaviour. The high score mainly recognizes a recurring packet shape, not reliably a scan or compromise. See [VECTOR_AUDIT.json](VECTOR_AUDIT.json).
- **31,598 of 31,980 rows repeat an existing feature vector.** Only 382 distinct vectors exist and three vectors carry both labels. Repeated vectors are not necessarily duplicate packets, but they substantially reduce independent behavioural evidence.
- Every accepted malicious row is **IPv4 TCP**. The data has 15,153 normal IPv4 UDP rows and 159 normal IPv6 UDP rows, but **zero malicious IPv6, UDP or ICMP rows**. No model trained here can establish detection for those live protocols.
- Validation and test contain only 23 and 21 malicious windows. Even observing all of them correctly gives approximate 95% Wilson lower recall bounds of **85.7%** and **84.5%**. It does not establish a 90% recall guarantee.
- The prior IoT-23 audits already identified incomplete source connections and repeated patterns; these were not repaired or relabelled to improve the result.

**Decision: NO-GO for live ML integration or tree compression.** This is a post-result falsification of the numerical gate, disclosed explicitly rather than retroactively changing the frozen protocol. The forest is an exploratory baseline on packet-derived features, not a trusted attack detector. It was not installed in the live sensor. The existing dashboard continues to label its live method **rules** and confidence **unavailable**; its alert and sound behaviour stays functional. No pruned tree or native ML scorer was produced from this insufficient evidence.

A credible next source must supply complete, independent benign recordings with routine connection attempts and additional malicious recordings with varied behaviours, including appropriate positive examples for any UDP, ICMP or IPv6 ML claim. Then the same native sidecar/build procedure can be rerun without changing feature formulas. Do not infer labels from the current rule alerts.

## Reproduction and checks

With the existing cached pairs and packet audits in this workspace:

```bash
python3 tools/build_realtime_iot23.py --captures /workspace/work/sentinel-expansion/acquired --audits /workspace/work/sentinel-expansion/run-v2-reused --sensor build-csv/sentinel-realtime --output /tmp/sentinel-iot23-windows.csv
python3 tools/train_realtime_iot23.py --dataset /tmp/sentinel-iot23-windows.csv --report /tmp/sentinel-iot23-rf.json
python3 tools/audit_realtime_patterns.py --dataset /tmp/sentinel-iot23-windows.csv --out /tmp/sentinel-iot23-vectors.json
```

These scripts refuse to overwrite existing outputs. Raw files and audit databases are required and remain outside Git. `realtime.offline` checks that sidecar export leaves live feature rows unchanged; `realtime.labels` checks identity, mixed-label quarantine and capture-hash refusal against synthetic packets through the real C++ sensor. Full CTest and sanitizer results are recorded in the final task report.
