# Omarchy laptop live observation

Received28 November2026 (Asia/Kolkata). These are the user's actual reported results from the upgraded selective engine. The workspace did not independently repeat the capture or receive the raw metrics/diagnostic file.

| Reported measurement | Value |
| --- | ---: |
| Capture duration |30 seconds|
| Captured packets |2,377|
| Processed packets |2,373|
| CPU usage |0.26% of one core|
| Peak process RAM |6.49MiB|
| Reported packet drops |0|

This confirms reported successful real-interface operation on the user's Omarchy laptop at this workload, beyond the earlier cloud software/fixture evidence. The implied rates are about79.23 captured and79.10 processed packets/s. Those are arithmetic summaries of the reported totals, not a maximum-throughput measurement.

The user confirmed `--features all`, selecting all28 features. The counters reconcile:2,377 captured =2,373 processed +2 unsupported EtherType exclusions +2 unsupported transport exclusions. All rejection counters, late packets, reorder drops, flow drops and arithmetic overflows were zero. These four records are intentional exclusions, not reported capture loss.

The run generated99 feature rows, of which9 were incomplete. It reported1,183 capture-truncated packets but **zero truncated-header errors** and `capture_degraded=false`. A captured length shorter than reported original length is distinct from an unreadable required header; the engine permits validated headers with truncated trailing data. This is consistent with bounded-snapshot capture, but we do not infer unreported packet contents or offload behavior.

Reported packet drops were0, upstream packet loss remained **unknown**, and `training_eligible=false`. The complete-row flag alone does not turn these observations into a labelled training dataset. CPU and RAM values stay at supplied precision; no CPU seconds, exact KiB, hardware, compiler, interface or commit ID is invented. These are user-confirmed counters, without an independently inspected raw artifact.

The real laptop observation and earlier cloud replay benchmarks measure different hardware and workloads; their CPU/RAM values are not a controlled before/after comparison. This single light-traffic run is not evidence of attack detection, full-load stability or ML model compression. No model was trained.

[Machine-readable record](dataset-selection/laptop-live.json). Functional all28-feature live inspection is user-reported successful and the supplied counters reconcile; exact hardware/build/interface and raw artifact verification remain pending. Work now proceeds to [raw dataset selection](RAW_DATASET_SELECTION.md), preserving all earlier measurements and results.
