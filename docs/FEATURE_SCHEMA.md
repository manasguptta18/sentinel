# Feature schema

Revised-project notice: this document preserves earlier work. The current scope is [Network Traffic Analysis](revised/NETWORK_TRAFFIC_ANALYSIS.md) under the [revised specification](PROJECT_SPEC.md). Existing engine/schema details are reused; old kernel, dataset and dual-model plans are not current requirements.

Implemented Phase 2 schema `sentinel.flow-window.v1`. Dataset export and inference share a single finalizer. Model manifests declare the schema, ordered feature list, numeric conversion, preprocessing version, and supported observation profile.

## Normalized packet input

Each accepted event carries integer timestamp in nanoseconds, observation domain, IP version, TCP or UDP protocol number, source and destination addresses and ports, IP-layer length in bytes, and source metadata such as observation direction when known. Decode addresses and ports consistently across capture adapters. Use IPv4 total length or 40 plus IPv6 payload length. Exclude fragmented traffic, IPv6 jumbograms, unsupported protocols and link types, missing transport headers, and malformed lengths, with explicit counters. A record truncated after the validated transport header can supply these fields when trustworthy original length and the IP header agree with available metadata. Count supported packet observations as delivered, including genuine retransmissions. Audit known collector duplicates and offload artifacts at source level.

Use one key per transport protocol and canonical endpoint pair in an observation domain. Each endpoint is an IP address and port. Order endpoints by network-order IP bytes then unsigned port. Sum both directions in each window and retain directional information for diagnostics and label transfer. Ingress and egress are observation properties independent of that canonical order.

## Timing

Use fixed 1-second tumbling event-time windows aligned to a fixed epoch in a shared timestamp domain. Window start is `floor(timestamp_ns / 1_000_000_000) * 1_000_000_000`. Assign a boundary event to the later window. Use 100 ms maximum lateness as the initial configuration. Order equally timed events by source sequence for reproducible replay. Close once the watermark reaches the window end, after dispatching all admitted records preceding it. Count later arrivals and record corrections to coverage for affected windows. Exclude the first and last partial windows and any window with known loss from training and baseline evaluation. Use known coverage intervals to distinguish a complete final window from EOF with unknown trailing coverage.

## Ordered tensor columns

| Index | Feature | Calculation |
| --- | --- | --- |
| 0 | `protocol` | IP transport protocol number, 6 or 17 |
| 1 | `packets` | Total accepted observations |
| 2 | `ip_bytes` | Sum of IP lengths |
| 3 | `min_ip_bytes` | Minimum IP length |
| 4 | `max_ip_bytes` | Maximum IP length |
| 5 | `mean_ip_bytes` | `ip_bytes / packets` |
| 6 | `span_ms` | `(last_ts_ns - first_ts_ns) / 1_000_000`, zero for one packet |
| 7 | `mean_gap_ms` | `span_ms / (packets - 1)` for multiple packets, otherwise zero |
| 8 | `minor_direction_fraction` | Smaller directional packet count divided by total count |
| 9 | `is_bidirectional` | 1 if both directions occur, otherwise 0 |

Store integer counts and durations with checked arithmetic. Divide in binary64 and convert in schema order to finite float32 once, with round-to-nearest ties-to-even. Quarantine overflow or invalid numeric data. Emit rows only for observed nonempty flow windows. Use feature indices 0, 1, 2 and 8 as the initial lightweight model candidate and all ten as the detailed candidate. Any training-fitted transform must be reproducible through the deployed model pipeline.

Keep addresses, ports, absolute timestamps, capture IDs, interface labels, source records, completeness, join confidence, and class labels as metadata outside the model input. Keep topology-dependent and application-layer fields outside this schema. Include exact schema/configuration fingerprints in export and inference.

## Offline export contract

The C++ finalizer emits the ten tensor columns after eight metadata columns and a completeness flag. Float32 values use nine significant decimal digits for round-trip recovery, the classic locale, and round-to-nearest ties-to-even. Integer accumulation is checked before mutation. An overflowing observation is excluded and counted, with a coverage correction that quarantines the affected window and subsequent output.

The diagnostic configuration record contains a stable textual identifier encoding window length, lateness, flow capacity and reorder capacity, along with the packet schema, feature schema and observation profile. The offline adapter uses nanoseconds from classic PCAP timestamps and source-order sequence numbers. Capture start/end bounds are unknown, so first and last observed windows are conservatively incomplete.

Apply every window correction retroactively to its half-open interval. A capture-scoped correction invalidates every row. The summary exposes persistent degradation, rejected records by reason, truncation with sufficient headers, aggregation, each capacity loss, late arrivals, overflow, emitted/incomplete rows and peak occupancy. Source capture loss is unknown. Source identifiers, original capture digests and external coverage intervals will belong to later dataset manifests.

## Observation profile and diagnostic schema v2

The ten model features and their formulas remain sentinel.flow-window.v1. The audited adapter declares classic-pcap.ethernet.ip-length.v2, a sentinel.offline.v2 configuration fingerprint and sentinel.offline-diagnostics.v2 diagnostics. The completeness policy and literal VLAN domain encoding are part of this profile and must match any later dataset or deployment profile.

The normalized packet retains original source/destination orientation, nanosecond timestamp and zero-based raw capture record sequence. A caller-supplied capture/session identifier plus source_sequence uniquely identifies a record within that source. The optional reader PacketObserver exposes these values before aggregation reordering and admission. Original timestamps and tuples remain available for a later interval/label join. This interface supplies evidence for alignment, while actual label reliability and mapping remain Phase 3 responsibilities.

For up to two VLAN tags, observation_domain equals tag_count shifted left by 26, OR the outer VID shifted left by 12, OR the inner VID (zero for a single tag). TPID 0x88a8 sets bit 25 for the outer tag and bit 24 for the inner tag. TPID 0x8100 leaves those bits zero. VID uses the low 12 TCI bits. PCP/DEI do not affect identity. Untagged Ethernet uses 0. This encoding is collision-free for the supported literal tag stacks. Capture identity is external to this per-source domain.

Non-IP Ethernet II/LLC traffic and resolved non-TCP/UDP outer transport protocols are intentional model-profile exclusions, reported under excluded. This includes ARP and ICMP and makes no detection-quality claim about them. Malformed headers, potentially supported fragments, excessive VLAN/extension traversal, invalid timestamps, and admission losses remain rejections or losses with quality corrections. Empty IPv6 with No Next Header is an intentional exclusion.

For successful input processing, records equals decoded plus the sums of rejected and excluded counts. At final drain, decoded equals aggregated plus late, reorder_dropped, flow_dropped and overflow. capture_truncated is a subset of decoded. rows counts serialized rows, and incomplete_rows counts false completeness flags at emission. Those counts do not retrospectively incorporate corrections, which remain authoritative for final row quality. Unknown upstream loss stays null. Consumers must reject exports with nonzero exit status or unsuccessful read/output completion.

## Dataset sidecars and model inputs

--packet-events writes metadata from normalized packets before aggregation admission. Its window_start_ns is assigned by the shared C++ helper. Dataset assembly copies the ten ordered features exactly from the C++ export. Decimal Zeek times are converted to integer nanoseconds solely for label interval matching.

The binary mapping is Benign or benign to 0 and Malicious to 1. Original case, detailed labels, UID, source line and row SHA-256 remain in the SQLite evidence. Other labels are unknown and quarantined. Connection intervals include their exact start and last timestamp. Matching policy zeek-interval.v2.single-packet-point maps a missing duration to a point interval only when original orig_pkts plus resp_pkts explicitly equals one. Multiple observations claiming that source are ambiguous. Missing duration without this evidence remains unbounded/ambiguous, and overlapping same-class intervals remain ambiguous. Nonzero missed_bytes makes the source connection incomplete.

The generated dataset has row/session/group/digest/label metadata followed by the ten feature columns. Estimators select the explicit feature whitelist, with Eco indices 0,1,2,8. IPs, ports, capture IDs, UIDs, source timestamps and label evidence stay outside predictor matrices. The default split support threshold is configurable at 20 windows per class per partition, with at least three independent components for each class. This is an engineering guard, and its satisfaction alone does not establish useful detection performance.


The publisher det_label spelling is an explicitly supported alias for detailed-label. Original source-row hashes are unchanged by field-name normalization. Dataset packet outcomes include coverage_incomplete for windows already excluded by authoritative C++ completeness/corrections. Those observations are retained without attempting a supervised label join. This exclusion precedes matching and does not create usable rows. Evidence sampling and clock anchors apply to qualified joins.

## Revised selective contract design (not implemented)

The existing v1 ten-feature order, formulas and units above remain authoritative. [The DIAD checkpoint](revised/DIAD_VALIDATION_DECISION.md) does not certify native DIAD feature equivalence. A separate proposed v2 supports an initial28-feature catalogue selectively:10 preserved features, IP version, four directional totals, IP-size population standard deviation, three overall gap statistics and nine TCP flag counters.18 additions remain unimplemented. See [48-candidate retain/defer ledger](revised/diad-validation/feature-decisions.csv), [exact proposed28 definitions](revised/diad-validation/feature-plan-design.json) and [dependency/storage/version design](revised/SELECTIVE_FEATURE_ENGINE.md). Unknown plans must not be accepted by the existing dataset builder or silently labelled v1.

## Implemented selective v2 contract,28 November2026

Explicit --features selects1..28 ordered unique supported names, all, or legacy (ten values under v2). The complete28 definitions/stable IDs and dependency/storage behavior are documented in [implementation](revised/SELECTIVE_FEATURE_IMPLEMENTATION.md). The v1 default remains unchanged. One shared C++ finalizer supplies both versions and both recorded/live adapters. V2 emits ten metadata columns (including flow_ip_version and ordered plan_id) followed only by requested float32 features. The feature named ip_version is distinct from metadata flow_ip_version, keeping CSV headers unique. Names/IDs and units are listed in config; window/lateness/capture profile are explicit.

The in-memory normalized packet optionally retains TCP flags only when requested. V2 packet sidecars append nullable tcp_flags (blank for UDP or unrequested flags;0 is a valid TCP observation). Default v1 packet events stay byte-identical. Inputs to future models are only the config’s ordered features, never metadata. The frozen dataset builder still rejects v2, intentionally; future ingestion must explicitly validate/adapt this new whitelist/configuration rather than accept it as v1. No native DIAD formula or detection compatibility is implied.
