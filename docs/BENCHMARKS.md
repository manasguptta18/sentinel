# Benchmark protocol

Phases 1 and 2 verified CLI behavior and offline correctness with synthetic fixtures. Packet throughput, CPU cost, memory cost, alert latency and model quality measurements are pending. No benchmark numbers are available.

## Reproducible run manifest

Record Git commit, compiler and build flags, kernel and distribution, CPU architecture/model/governor and available cores, cgroup quotas, RAM, NIC/driver/link speed, capture direction and mode, offload settings, model hashes/runtime and thread settings, schema/configuration IDs, queue/flow/reorder capacities, warm-up length, run duration, input checksums and workload seed. Record exact commands, artifact hashes, exit statuses and raw counters. Keep fixture and workload manifests with raw results.

## Runs and reporting

1. Use deterministic synthetic benign fixtures and selected public PCAPs offline. Use benign traffic or authorized isolated replay for live comparisons. Record offered rates, concurrency, burst profile, capture point, direction mix and supported link types. Keep identical inputs across alternatives where possible.
2. Compare the collector-disabled baseline, offline extraction, live libpcap, XDP plus egress, lightweight-only inference, detailed-only inference and the adaptive cascade. Report unavailable modes. Include steady and overload cases with fixed configurations, warm-ups and at least five measured repeats.
3. Report offered, captured, admitted and processed packet rates with counter scope. Report drops, unknown counters, incomplete windows, inference skips and alert delivery failures in separate categories. Compute latency from capture, calculated window end and window closure to emitted alert using compatible clocks. Report p50, p95 and p99 with sample count.
4. Measure process CPU seconds per elapsed second, peak RSS and cgroup usage, per-stage processing time, flow and queue peaks, and network pass-through delivery and latency against the disabled baseline in the same isolated setup. Sweep offered load and repeat after returning to baseline.
5. On frozen session-held-out data publish per-class and macro precision, recall and F1, PR-AUC where defined, benign false alerts per monitored hour, escalation rate, quality coverage and class support. Record exclusions and confusion matrices. Distinguish training-validation decisions from final held-out evaluation.
6. Summarize median and range across repeated runs, include individual observations, and identify any deviations from [acceptance targets](IMPLEMENTATION_PLAN.md). Benchmark target devices independently of this workspace.

## Phase 3 feasibility status

Dataset construction and grouping were exercised on real IoT-23 captures. The pilot lacks independent grouped class support for three-way evaluation. Scientific classification metrics are blocked and are recorded as such in the feasibility report. Synthetic estimator smoke tests validate code paths and metric structure only. Runtime/RSS and target-device benchmarks remain pending.


## Measured real-data feasibility extension

The frozen five-device experiment selected Precision Logistic Regression on validation, then measured pooled test macro-F1 0.420591, malicious recall21/21, precision21/2691, AP0.007503 and benign FPR2670/8994. Hue FPR was2669/4886. These are qualified-window classification measurements, not target-device throughput, RSS or alert-latency benchmarks. Only21 test malicious windows remain and they can be temporally correlated. See ML_FEASIBILITY.md and reports/iot23-v2-results.json. No production detection capability is established.


## Revised Phase1 traffic-analysis benchmark

Current scope and raw repeated measurements are in revised/MEASUREMENTS.md and revised/reports/cloud-extraction.json. One million generated headers cost median0.024934 CPU seconds for decode and0.271637 seconds for decode plus features, with median feature-mode peak RSS2244KiB. These cloud synthetic results are separate from old ML experiments, real NIC performance and unmeasured Omarchy laptop behavior. No compression or accuracy result is claimed.
