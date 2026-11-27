# Revised implementation roadmap

The current objective is model compression with minimal detection-quality loss, developed on a Linux laptop first. Phase numbers below belong to the revised project. The [previous roadmap](LEGACY_IMPLEMENTATION_PLAN.md) and earlier branches/results remain historical evidence.

| Phase | Work | Acceptance evidence |
| --- | --- | --- |
| 1. Network Traffic Analysis, current | Review/reuse the C++ engine, catalogue libpcap fields, classify feature costs, add minimal passive inspection and measure extraction | Original CLI and offline tests pass. Synthetic inspection has known counts, bounded state and reproducible raw resource observations. Simulated live control tests cover idle stop, loss and failures. A real authorized laptop test records live metrics and capture limitations. Cloud-only evidence leaves this laptop item pending. |
| 2. Evaluation and data design, future | Choose appropriate labelled data and an independent grouped evaluation protocol | Provenance, label reliability, coverage and session/device/duplicate separation audited before training. Do not reuse a consumed historical test for new selection. Data is not selected during Phase 1. |
| 3. Single uncompressed baseline, future | Train and validate one credible baseline with live-reproducible inputs | Training-only preprocessing, frozen validation selection and an untouched final test. Record size, CPU, RAM, inference time and quality on the laptop. Investigate shortcuts and weak generalization before compressing. |
| 4. Compression experiments, future | Compare suitable compression methods against the frozen baseline | Predeclared allowable quality loss, measured model bytes/RSS/CPU/latency, repeated same-laptop measurements and per-class quality. Evaluate candidate variants separately; no dual-model runtime. |
| 5. Final laptop validation and report, future | Package the chosen variant and reproduce the comparison | One documented command sequence, fixed inputs/configuration, measured resource savings and quality degradation with failures/limits disclosed. No unsupported claim of general detection capability. |

Phase 1 is implemented and offline-tested as recorded in [measurements](revised/MEASUREMENTS.md). Real packet capture, sparse/busy traffic CPU use and interface/offload behavior on the user's Omarchy laptop remain unmeasured. They must be completed locally before treating laptop validation as finished. No later revised phase has begun.
