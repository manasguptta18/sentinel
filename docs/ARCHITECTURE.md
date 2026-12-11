# Processing architecture

Current compatibility notice (29 November2026): the separate native UNSW classifier accepts27 prepared raw features, while the existing capture engine emits its own28-feature one-second schema. These are not connected or live-compatible by renaming. [The current audit](ml-research/LIVE_COMPATIBILITY_AUDIT.md) documents lifecycle/direction/precision/application/context gaps. A single maintained passive alert sensor is the shortest proposed alert-first route; an own-schema ML detector requires separately authorized labelled-data/training work. Both are proposals. Existing capture/inference implementations and historical architecture below remain unchanged.


Revised-project notice: this document preserves earlier work. The current scope is [Network Traffic Analysis](revised/NETWORK_TRAFFIC_ANALYSIS.md) under the [revised specification](PROJECT_SPEC.md). Existing engine/schema details are reused; old kernel, dataset and dual-model plans are not current requirements.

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

## Implemented offline core

Phase 2 implements the offline path in the sentinel_core library. The existing normalized packet type is versioned as sentinel.packet.v1. The parser accepts Ethernet and up to two VLAN tags, IPv4 including options, IPv6 with bounded supported extension traversal, and structurally valid TCP/UDP headers. IPv6 fragment headers, including atomic fragments, are excluded. Authentication Header parsing is structural. Header and payload checksums, TCP stream reconstruction, and application content are outside this feature profile.

The adapter whitelists seekable classic PCAP 2.4 before passing the same file descriptor to libpcap with nanosecond timestamp precision. Snaplen is bounded at 262144 bytes. The packet view is consumed before the next read. There is one libpcap read buffer, a preallocated reorder heap, and a capacity-limited ordered map of flow-window aggregates. There is no retained packet history or exported-row history. Limits apply to entries, with implementation-dependent container overhead. Defaults are 4096 reorder slots and 4096 active flow-window slots, with a maximum of 65536 each. Offline exports stream directly to the caller's output streams.

A watermark is maximum observed valid timestamp minus configured lateness. Packets at the watermark are admitted, and older arrivals are counted and excluded. Reorder entries are processed by timestamp and source sequence. Eligible old windows expire before admitting a newer flow, allowing slot reuse. Window rows are streamed in window-start and canonical-key order. Duplicated observations and retransmissions count as observations.

The first observed window and the trailing window are marked incomplete because external capture coverage bounds are unavailable. A packet with truncated payload remains usable when every required header field and original wire length support the IP byte calculation. A separate truncation counter records that condition.

Diagnostics contain the schema, textual configuration fingerprint, capture profile, quality corrections and final counters. Malformed/uncertain supported input, flow rejection, reorder rejection, and late arrivals conservatively degrade subsequent rows for the rest of the capture. Definitively out-of-profile Ethernet or transport protocols are counted separately as intentional exclusions and do not degrade supported-flow coverage. Unsupported decoder traversal depths retain rejection semantics because the inner traffic could be supported. A window correction also invalidates any earlier emitted row in that interval. A correction with scope equal to capture invalidates the entire capture. Complete flags are provisional until consumers apply the full diagnostics stream and check read_complete. This handles retroactive late arrivals with bounded memory. Capture loss counters are unknown because classic PCAP does not establish upstream collection loss.

A successful invocation produces CSV on stdout and JSON Lines on stderr. A fatal error returns status 1 and appends a human-readable error. An error after reader initialization also emits an incomplete-read summary. Header/open failures produce an error before feature output. Only exit status 0 with final read_complete and output_complete values both true is a successful export. Output is flushed before completion is reported.

## Acceptance audit refinements

On-disk record envelopes are checked before each libpcap read, using a 16-byte header and saved/restored position on the same seekable FILE. This rejects caplen above snaplen or original length and validates timestamp fractions in native microsecond/nanosecond precision. libpcap can otherwise trim malformed records before the application sees them. After reading, returned lengths and timestamps must equal the validated envelope. Partial headers/payloads abort with capture-wide invalidation.

The decoder assigns the observed VLAN stack to the existing observation-domain field. Canonical keys already include that field. This prevents flow merging across literal VLAN domains and preserves the context for packet-level alignment. PCP and DEI bits are excluded from identity, allowing priority changes within a flow.

A caller-supplied PacketObserver receives each successfully decoded packet exactly once in source order before late/queue/flow admission, including packets that are later discarded by those policies. The caller provides capture/session identity externally and can pair it with the source record sequence. No packet history is retained by the adapter. The callback is synchronous, may copy the packet, and must preserve the floating-point environment and avoid reentering the same pipeline. A callback exception aborts processing, emits capture-wide invalidation and propagates to the caller.

Engine input invariants are validated before counters, watermark or flow state change. Numeric stream flags and locales are normalized for both output streams. Aggregate extrema initialize on their first packet and remain correct for out-of-order direct updates. Counter exhaustion is an explicit failure.

## Phase 3 dataset path

The optional --packet-events output serializes the existing packet observer to a new CSV file with exclusive creation. It contains source record ordinal, original nanosecond timestamp, C++-assigned window start, observation domain, IP version, protocol, original oriented endpoints and IP length. The same address serializer is used by feature and packet exports, and the same C++ window-start helper is used by the engine and sidecar. Existing packet sidecars and source captures are protected from overwrite.

A standard-library Python pipeline invokes the C++ executable once per session, streaming features, packet evidence and diagnostics to staging files. It uses disk-backed SQLite with a bounded page cache for original connection intervals, packet matches, corrections and window evidence. Feature values are copied from C++ CSV. Python implements label matching and provenance, with no feature calculations or analysis-window assignment.

A window is accepted only when C++ coverage is complete after corrections, packet counts reconcile and every observed packet has one compatible usable binary label. Zeek missed_bytes, missing durations, unknown labels, ambiguous/reused tuples and competing intervals have explicit quarantine outcomes. Data and audit artifacts are published by a directory rename after successful generation. Failures clean incomplete staging and preserve source files and prior generations. Each session has a configurable bounded processing deadline.

Split planning forms transitive components across device groups, capture groups and duplicate PCAP digests. A deterministic class-support search freezes assignments before fitting. The pilot conservatively links infected Raspberry Pi captures because scenario 8 lacks a verified physical-device identity. Baseline training consumes only the feature whitelist and uses training-only scaling. Public-real provenance, dataset hashes, manifest hashes and frozen split policy are checked before fitting.


## Phase 3 resumed construction and evaluation

Screen complete source framing with the existing C++ engine before assembly. A read error excludes the entire capture. Content-addressed per-session checkpoints bind source manifest, engine binary and processing-code digests. Atomic assembly retains a separate SQLite audit store per source. File-backed indexes bound source joins and coalesce duplicate correction intervals. Already incomplete windows have explicit coverage_incomplete outcomes and cannot become supervised observations.

The protocol fixes complete independent components, input digests, feature whitelist and validation selection. Training-only group/class hash quotas protect the200,000-row cap. Evaluation has an explicit200,000-row partition bound and4096-row predict batches. Selection is exclusively written and fsynced before test features are loaded. A consumed test cannot be used to tune a subsequent experiment. The present negative result keeps Phase4 closed.

## Revised selective feature engine (implemented)

One features::Plan registry resolves ordered supported IDs/names before capture. Both adapters pass the same flag-retention requirement to the strict decoder and the same plan to the existing event-time Engine. Optional bounded statistic vectors use stable flow slots and allocate only required groups; the original bounded map/reorder queue, coverage and checked totals remain. One value finalizer supplies legacy default10 and selective v2 outputs. No separate training formulas, new worker topology, model loader or kernel component is added. [Implementation/contracts](revised/SELECTIVE_FEATURE_IMPLEMENTATION.md), [actual validation/cost](revised/SELECTIVE_FEATURE_RESULTS.md).
# Final college demonstration architecture

The current passive v2 system diagram, process boundaries and coverage contract are in [FINAL_SYSTEM.md](FINAL_SYSTEM.md). Its unprivileged loopback dashboard launches the root-owned capability-limited native sensor on one configured Ethernet interface and consumes bounded JSON events. It uses the frozen nine-feature tree and stores limited SQLite alert/session history. The historical architecture and compatibility notes below describe earlier project stages; they do not establish independent live accuracy.
