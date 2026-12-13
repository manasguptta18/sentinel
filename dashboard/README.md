# Separate CIC v2 dashboard mode

The preserved UNSW dashboard remains the default application described below. The new `python3 -m dashboard.cic_v2_server --binary build-v2-local/sentinel-cic-v2-predict` starts a **separate** loopback page at `http://127.0.0.1:8766`. It accepts nine versioned TCP-flow measurements, checks their arithmetic, calls the actual frozen native tree, and displays measured development/benchmark evidence and an optional operator-supplied shadow capture summary. Normal, Hulk and a deliberately missed SSH example come only from permitted development validation data. The model is experimental, covers three known families and has no fresh independent or live accuracy measurement. See [local command block](../csv_first/README.md) and [v2 report](../docs/research/cicids-csv-first/v2/FINAL_REPORT_V2.md). The page server uses Python's standard library; model inference uses C++ only.

---

# SENTINEL offline prediction dashboard

A local college demonstration of the frozen 179-node UNSW-NB15 Decision Tree at malicious probability **>= 0.6**. It classifies one supplied feature record. It does not capture packets, monitor a network or provide live protection.

## Run on Linux

From the repository root, use Python 3 and a C++20 compiler. No Python packages, Node, external ML libraries or network services are required at runtime. On Omarchy/Arch, Python and a compiler from `base-devel` are sufficient; install missing packages through your usual system maintenance procedure. These instructions do not install anything automatically.

```bash
git switch dashboard/offline-demo
python3 -m dashboard.build
python3 -m unittest dashboard.test_dashboard -v
python3 -m dashboard.server
# Open http://127.0.0.1:8765 in your browser. Stop with Ctrl+C.
```

Choose a validation example, inspect/edit the fields, then click **Run classification**. A prediction is calculated by the actual C++ engine each time. Examples are curated correctly classified illustrations, not a new accuracy test. An edit clears the old result. All 27 fields must be supplied in original dataset units, before scaling. The feature guide explains each field and its limits.

Use `--port 8766` if necessary. The server binds only to loopback; there is deliberately no LAN bind option. Do not expose it through a reverse proxy or use it as a production service. Predictions are not written to a database or disk. The examples and static assets are bundled and require no external requests.

## Validation

```bash
python3 -m dashboard.build --sanitizers
python3 -m dashboard.server --binary build-dashboard/sentinel-dashboard-native-sanitized --port 8766
# Optional browser acceptance suite, if Playwright and Chromium are already available:
python3 -m unittest dashboard.test_browser -v
```

Browser checks are development-only and skip when dependencies are missing. `CHROMIUM_BINARY` can specify a Chromium executable. The test harness uses headless Chromium with `--no-sandbox` for this constrained cloud runner; it is not needed to run the dashboard in your normal laptop browser. Sanitizers require compiler/runtime support. Build artifacts are ignored by Git. Rebuild the adapter after moving the repository: the adjacent build receipt must match the executable.

## What runs

Vanilla HTML/CSS/JavaScript -> standard-library Python validation/HTTP -> a thin C++20 adapter -> unchanged `inference/csv.hpp`, `tree.hpp` and `generated_tree.hpp`. Python does not implement preprocessing, tree inference or the classification threshold. The adapter calls the existing predictor and returns both original probabilities, the class and leaf. It does not load Python pickles.

A new, bounded subprocess is used per request for a simple demonstration. Requests are serialized, bodies are limited to 32 KiB, socket and native timeouts are five seconds. This is intentionally not a high-throughput service. Host/Origin validation, a strict static-file whitelist and a same-origin content policy protect the local UI. Errors return no prediction. Source/model identity and the local executable build receipt are checked at startup; this is an integrity guard for an honest local build, not a signed supply-chain guarantee.

## Inputs and timings

There are 24 numeric and three categorical original inputs, expanded by the existing engine into its required 32 encoded values. Counts are integral and bounded, TTL is 0..255, `ct_state_ttl` is a rule code 0..6, numbers must be finite and nonnegative. Missing values/NaNs are rejected by the dashboard even though the original general inference CLI has its own missing-value handling. Categories are case-sensitive; syntactically valid unknown names pass to the frozen all-zero unknown-category encoding. Statistical plausibility across fields is not certified. A valid form is not proof of a realistic network flow.

Feature definitions retain the prepared dataset's accounting. Original TCP timing units are expected seconds and jitter is documented milliseconds, but packet-level exporter equivalence was not established. Cross-connection counts refer to the original recent-connection context, not arbitrary one-second windows. Do not substitute capture-engine measurements or convert values merely because field names look similar. See `fields.json` and the preserved live compatibility audit.

**C++ inference** measures a single original preprocessing + tree call with `steady_clock`. It excludes parsing, process startup, HTTP and rendering. **Native process + IPC** additionally measures subprocess launch, transfer, parsing and waiting. Single-call timing is noisy. Neither number is the historical cached batch latency or full browser round-trip time.

The Research evidence page displays already published aggregate quality and resource results with pinned sources. The 3.01 MiB native RSS measurement does not include this Python web server or browser. The dashboard's whole-process RAM and laptop latency have not been benchmarked. Historical cloud results must not be presented as newly measured laptop results. The model score is not a calibrated security-risk estimate.

See [acceptance report](../docs/dashboard/REPORT.md), [native engine contract](../inference/README.md) and [original benchmark reproduction](../docs/ml-research/NATIVE_INFERENCE_RESULTS.md). No training, threshold changes, live experimentation or new held-out evaluation occurs here.
# Final live dashboard

The primary dashboard has exactly two routes: `/` for **Live Detection** and `/manual` for **Manual Check**. Follow [installation, launch, security and benchmark instructions](../docs/FINAL_SYSTEM.md). Run `./sentinel` after one-time installation. Start/Stop controls the native C++ sensor; the live page shows packet counters, actual window results, protocol distribution, a packet-rate graph, resource usage, alerts and session history. Navigation does not stop the sensor or its audio controller. Use Test Sound, volume and mute to check browser output. A blocked or unavailable audio context is shown explicitly; visible alerts continue. The separate manual page uses the frozen native nine-feature ML model and contains its examples and development evidence. Rule confidence is unavailable. **Independent live detection accuracy is unverified.**

---
