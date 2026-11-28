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

## Revised selective engine benchmark,28 November2026

[Actual results](revised/SELECTIVE_FEATURE_RESULTS.md) and [all raw runs](revised/selective-engine/benchmark.json) compare the preserved pre-change10-feature binary, current legacy10, full28, subset4 and subset8 on identical generated mixed IPv4/IPv6 TCP/UDP classic PCAP bytes. One warm-up/profile and five rotated-order repetitions; no build runs concurrently. The workload includes payload-length variation, all TCP flag values over time, options/extensions and canonical reverse directions. Counters require zero rejection/loss/late/overflow.

Measured scope is offline read/decode/reorder/aggregation/finalization plus CSV formatting to discard, with process CPU, steady-clock wall time and Linux VmHWM peak RSS. Optional-vector payload bytes are reported separately from total process memory. The benchmark is not live network throughput, isolated per-statistic timing, model inference, detection quality or an Omarchy measurement. tools/inspection/benchmark_selective.py reproduces the workload with standard-library Python only.

## 2026-11-28 · ML-first uncompressed baseline validation

[Actual measured baseline report](ml-research/BASELINE_RESULTS.md) and [all raw metric/timing summaries](ml-research/baselines/results.json) compare Dummy, Logistic Regression, Tree and bounded64-tree RF on frozen UNSW training/validation only. No final-test predictions, model compression, live capture or C++ benchmark changes. Measurements are cloud Python3.12/sklearn1.8, one CPU thread, same workload/preprocessor and separate process per model; they are not the Omarchy laptop capture results.

RF model9,365,321 bytes, shared preprocessor6992 bytes; inference current-executable peak148.09MiB; model-only batch1 p502.875ms, pipeline p506.199/p957.126ms; pipeline batch256 CPU35.15us/row. Natural Tree is222,217 bytes,130.76MiB peak, model-only batch1 p500.0744ms. Forest's validation FPR9.38%, macro-F1 .93311 and Fuzzers recall75.19% limit the detection claim.

See the report for all models, confusion matrices, family/source/group sensitivity, five timing repetitions, benchmark prefix correction and inherited-rusage RAM correction. Original timing rounds/models remain outside Git; only summaries/code/protocol are published. Python preprocessing/runtime overhead is included and can dominate a small model. Short busy-loop CPU% is not laptop idle-inclusive utilization or a model-compression saving.

## 2026-11-28 · Compact LR/Tree tuning

[Fresh identical-workload comparison](ml-research/TUNING_RESULTS.md) evaluates optimized compact models against saved RF@0.5 andRF@0.7. Native179-node pruned Tree@0.6:15,657 bytes (+6992 preprocessor),130.61MiB peak inference RSS,model-only batch1 p500.0763ms,pipeline p503.924/p955.341ms,CPU4.026ms/row,batch256 CPU17.58us/row. Fresh RF@0.5:148.14MiB,pipeline p507.260ms,CPU7.467ms/row,batch25639.06us/row. These are cloud Python measurements with same2048-row sample, five repetitions, one CPU/thread, VmHWM memory and uncompressed joblib bytes.

Quality differs: Tree@0.6 recall91.90%/FPR4.51% versus RF@0.5 recall95.66%/FPR9.38%. Same Tree@0.5 has95.45% recall/9.98% FPR; no separate0.5 latency was measured. Do not advertise598x model-size reduction as598x RAM/latency improvement or equivalent-quality RF compression. Original benchmarks and models remain preserved; no test data, new capture or C++ benchmark change.

## 2026-11-28 · Direct and distilled MLP, no promotion

[Actual neural comparison](ml-research/NEURAL_RESULTS.md):two196→32→1 MLPs,6337 active float64 parameters and108,587 inference-artifact bytes each. Direct/KD pipeline batch1 p503.344/3.351ms,CPU3.437/3.422ms/row,peak130.97/130.95MiB. Same-round Tree@0.6:p503.412ms,CPU3.480ms/row,peak130.92MiB,15,657bytes. Shared preprocessing/Python floor dominates; no meaningful compact-pipeline speed/RAM win claimed. RF@0.5:p506.738ms,CPU7.359ms/row,148.40MiB,9,365,321bytes. Same cached2048-row sample, one CPU/thread, five repetitions, fresh separate processes for all seven points.

Quality remains limiting:KD@0.5 recall93.20%/FPR7.77%;at0.6 recall89.86%/FPR4.38%. No fixed-grid neural point passes90% recall/5% FPR. Tree@0.6 retains91.90%/4.51%.38 tests pass. All resource/quality values are actual cloud prepared-table measurements, not Omarchy/liveness/full-IDS claims. No final-test access, C++ changes or new datasets; old measurements preserved.

## 2026-11-28 · Final frozen-model resource kit

[Final report](ml-research/FINAL_RESULTS.md) combines preregistered test quality with all11 fresh **validation-workload-only** resource benchmarks,measured before test access. Selected Tree179@0.6:15,657 model bytes,22,649 model+preprocessor bytes,130.85MiB peak process RSS,model-only batch1 p500.0765ms,pipeline p504.081/p955.995ms,CPU4.284ms/row,batch256 CPU19.42us/row. Original Tree0.5:222,217 bytes,131.06MiB,pipeline4.100ms. RF0.5:9,365,321 bytes,148.38MiB,pipeline7.304ms,CPU7.734ms/row,batch25642.58us/row. Model-size ratios do not imply same RAM/CPU ratios.

Selected heldout accuracy93.07%,recall91.81%,FPR4.73% PASS;Fuzzers recall54.06%,source FPR3.18/7.10% remain weaknesses. Test permanently consumed. See full11-point resource CSV/JSON for unsuccessful classifiers and all timing repetitions. Cloud x86_64 Python measurements,not laptop or complete IDS. Frozen1.67MB benchmark kit in repro/ with SHA256/member verification and portable laptop-only commands needs no dataset/training/test access. No C++ change.
