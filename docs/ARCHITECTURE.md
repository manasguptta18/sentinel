# Processing architecture

```mermaid
flowchart TD
    A[Offline PCAP] --> N[Packet normalization]
    B[Live libpcap] --> N
    C[XDP ingress and TC or TCX egress] --> N
    N --> Q[Bounded reorder and shard queues]
    Q --> F[Sharded flow windows and shared feature finalizer]
    F --> E[Dataset export and label join]
    F --> I[Bounded inference queue]
    I --> L[Lightweight model]
    L --> D[Detailed model for uncertain windows within budget]
    L --> O[Alerts and coverage metrics]
    D --> O
    R[Resource controller] --> I
    R --> D
```

## Collection and parity

The offline reader streams classic PCAP through libpcap and uses capture time. Add PCAPNG after validating link types, per-interface timestamp resolution, and duplicate observation behavior. Live libpcap uses one explicit interface and both directions where supported. Validate the capture driver with controlled benign transfers. Label ingress or egress only if observation metadata or the deployment gives reliable direction. Packet tuple direction and device ingress/egress remain separate concepts.

The optional kernel backend emits only compact validated metadata to a bounded ring buffer. XDP covers ingress. Use a verified egress path via a TC passive classifier or TCX, selected for the target kernel. Preserve the existing verdict chain and normal forwarding on all paths, including parser rejection or ring exhaustion. Run exactly one source per observation domain in steady state. Activate a fallback at a boundary, record the coverage gap, and expose missing directions. Confirm NIC mode, capabilities, driver behavior, BTF, coexistence, and attach/detach on an authorized isolated target before claiming support.

All sources feed the versioned normalized event interface. Convert kernel monotonic timestamps using a monitored mapping to the live capture time domain. On clock discontinuity, mark affected windows incomplete and reset at a new coverage epoch. Advance the offline watermark from capture timestamps. Live mode uses a validated clock advance for quiet periods, allowing for adapter buffering. Verify parity on identical ordered input and across matched collection points. GRO/GSO, VLAN stripping, NAT, snap length, and differences between capture hooks can change the observations. Record capture profiles and reject incompatible inputs until parity and applicability are measured.

## Ownership, backpressure, and shutdown

A dispatcher assigns canonical keys to fixed workers. One worker owns each flow window and its aggregate. A bounded reorder buffer precedes dispatch. A watermark is an ordered barrier behind all admitted records before it, and each worker closes eligible windows when it processes that barrier. Store only active flow-window slots in fixed-cap tables. A full table rejects new keys while retaining existing state until scheduled expiration. Preallocate or account for each table, queue, packet buffer, ring, and batch. Include library state and both resident models in budget measurements.

Offline backpressure blocks ingestion and exact tests configure sufficient flow slots. Live capture publishes without waiting on downstream inference. At capacity, drop incoming work and increment a reason-specific counter. Report kernel ring reservation failures and source statistics separately from parser rejections, late records, queue drops, flow admission failures, inference skips, and alert sink drops. Stage counters may overlap, and unavailable counts are represented as unknown. Mark affected windows or conservative coverage intervals incomplete. Late records after emission produce a coverage correction keyed by the affected interval. Give loss reporting a bounded out-of-band path so a full queue can still increment counters. On shutdown stop collection, drain admitted work, close expired windows, identify partial windows, and report residual losses.

## Inference and resource policy

The lightweight ONNX model handles admitted complete windows. Calibrate both models on validation sessions. Escalate scores in a validation-selected uncertainty band if the detailed model has deadline and budget headroom. Otherwise emit a documented lightweight result or abstain according to calibration, with an explicit skipped escalation outcome. An expired or unscored window carries a coverage outcome. Alerts include time interval, flow metadata, confidence, mode, model version, and coverage status.

Use process CPU time, RSS and cgroup memory readings, queue occupancy, and trend metrics. Hard limits cover internal stores. A controller adjusts the detailed-model admission budget first, then limits inference admissions if pressure persists. Use hysteresis and a minimum period between policy changes. Measure overshoot and recovery. Keep feature formulas and window geometry fixed when the controller changes workload. Allocate ONNX worker pools within the CPU budget and keep queues and per-worker model buffers bounded.
