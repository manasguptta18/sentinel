# Selective feature engine design

Implementation follow-up,28 November2026: [the28-feature engine is implemented](SELECTIVE_FEATURE_IMPLEMENTATION.md); [actual validation and measurements](SELECTIVE_FEATURE_RESULTS.md). The dated design/decision below is preserved as historical context. Native DIAD compatibility and training-data adequacy remain unverified.

Status: design only,27 November2026. No new CLI flag, normalized field or C++ feature implementation is introduced by this document. [Dataset decision](DIAD_VALIDATION_DECISION.md) approves28 own-schema available features for implementation, not native DIAD compatibility. [The design manifest](diad-validation/feature-plan-design.json) lists their formulas and units. Preserve the current v1 executable defaults and all historical results.

## Small interface

Use one compile-time registry with stable feature IDs/names, units, version, output conversion and dependency bits. IDs0..47 follow the preserved48-row proposal; only the28 retained IDs are initially supported. Reserve deferred IDs; do not renumber by a particular model's subset. The runtime model manifest contains an **ordered** unique list of names, contract version and window/capture profile, with an artifact digest. In this phase no model artifact exists; use hand-written test lists only.

At initialization, resolve names, reject unknown/deferred/duplicate/empty/oversized lists and incompatible versions/profiles, calculate dependency union and storage bounds, then freeze the plan. Export order follows the model's list exactly; do not silently sort. Bind preprocessing order and selected features to the same contract. A model whose input count/order does not agree must fail before monitoring. No implicit zero substitution for unsupported features.

Conceptual C++20 interface, not implemented:

```cpp
// At most28 outputs; IDs retain their global meaning.
struct FeaturePlan {
    std::array<FeatureId, 28> output_order;
    std::uint8_t output_count;
    DependencyMask dependencies;
    std::uint8_t requested_tcp_flag_bits;
    bool need_syn_without_ack;
};
FeaturePlan compile_plan(std::span<const FeatureId> ordered_ids);
// One engine instance uses one immutable plan; no per-packet string lookup.
```

Compile a small ordered updater list or group mask once. Share packet parsing, windows and the finalizer between offline and live. Implement only one formula per feature; no separate Python training extractor. A new normalizer version carries TCP flag bits only if the selected plan needs them; always validate enough transport headers to preserve parser coverage. Pass the same decode plan to both adapters. A schema field being omitted must not turn malformed/unsupported traffic into accepted traffic.

## Dependency closure

| Requested outputs | Necessary statistic state/operations |
| --- | --- |
| protocol, ip_version | Existing validated key metadata; no moment state |
| packets | Observed packet count, also mandatory for reconciliation |
| packets_a/b, minor_direction_fraction, is_bidirectional | Packet count plus directional count; derive complement and ratios at finalize |
| ip_bytes, mean_ip_bytes | Checked byte sum and packet count; no variance/min/max work unless requested |
| min/max_ip_bytes | Only requested extrema |
| ip_bytes_a/b | Only requested directional byte totals (or a documented shared total/complement dependency) |
| span_ms, mean_gap_ms | First/last accepted event time plus N; no gap-distribution state |
| ip_bytes_stddev | Stable length mean/M2 plus N; do not also calculate sample variance |
| gap_stddev_ms | Previous event time and gap mean/M2/count |
| gap_min/max_ms | Previous event time and only requested extrema |
| individual TCP flag counts | Parse flags once, mask requested bits, increment only enabled counters |
| syn_without_ack_count | Parse SYN and ACK bits; increment one dedicated count; no need to maintain syn_count/ack_count outputs |

Some counters/timestamps are needed to enforce membership, watermarks, lateness, overflow and diagnostics even when no model requests their associated feature. That mandatory correctness work is not a violation of selective feature calculation. A plan must never disable loss accounting or completeness merely to improve a resource result.

For example, `[protocol, packets, mean_ip_bytes, syn_count]` needs byte sum/count and SYN counting; it does not require gap moments, extrema, all eight flag counters, directional bytes or size M2. Conversely, exporting `[mean_gap_ms]` still needs accepted packet count and first/last times. Never infer that deselecting a derived value removes shared prerequisite work.

## Bounded storage, without a feature framework

Keep the existing bounded flow/reorder lookup and quality state. Use stable flow slots plus a few optional statistic blocks allocated **once at initialization**, sized by the configured maximum flow slots and enabled groups. A vector for an inactive group remains unallocated. Allocate counters only for requested flag bits; constant-time slot offsets are precomputed. No per-packet heap allocation, unbounded packet lists, cross-flow history or runtime dependency graph traversal is needed.

A small block layout can hold length moments, gap moments/extrema, directional bytes and selected flag counters. Check every `slots * block_size`, alignment and total-budget calculation for overflow before allocation. Explicitly initialize/reset every selected block when a flow slot is reused and at window boundaries. Do not let partial initialization leak previous-flow state. Keep iteration/export deterministic. Metadata/key/map/reorder/export/capture-buffer memory remains bounded and reported separately.

Target the initial28 feature additions at **≤256 extra bytes per active flow-window** (≤1MiB for4096 slots), plus normalizer/reorder padding and allocator/group-container costs. This is a design ceiling, **not measured RSS**. Confirm actual block sizes, allocations and whole-process peak RSS during implementation. If stable slots require a larger engine refactor, first implement CPU gating with the existing bounded aggregate, explicitly report that its fixed layout saves no per-slot RAM, and defer storage specialization until justified. Do not claim memory savings from unused fields in a fixed C++ struct or `std::optional`.

Retain checked integer counters, finite floating moments, existing first/last boundary incompleteness and loss propagation. Reject unsupported fragment/jumbogram/extension cases under the same profile. Mask selection must not change which packets contribute to a flow/window or which windows are eligible for labels.

## Versioning and output

Keep `sentinel.flow-window.v1` and its ten-column default unchanged. The new selective contract needs an explicit v2 identity/configuration including ordered selected IDs, units, float32 conversion, window1s, lateness100ms and capture profile. A record must identify its plan; a dataset builder must reject a mixed/unknown plan. Update the packet sidecar version if new normalized fields change that interface; never relabel old exports. Adapt the existing labelled dataset builder's exact version/feature-order checks only when the new C++ output is verified.

Do not write raw addresses, MACs, ports, capture/device IDs, labels or absolute time into the model vector. Keep them in bounded flow identification or external audit/provenance metadata only. UDP uses0 for TCP flag outputs; protocol remains available to express applicability. Do not create one model per IP version or two runtime models. Verify both IP versions with one semantics contract while reporting absent labelled IPv6 evaluation support honestly.

## Acceptance gates for implementation

1. Each of18 new outputs has independent hand-derived vectors, including UDP zero applicability, all TCP bit combinations, equal timestamps, singleton/one-sided cases, population variance and bounded numeric failure. Tests must not simply call the same production helper for expected values.
2. For many requested subsets/permutations (including one output and all28), selected output equals the corresponding full-contract projection on identical packets. Compare every value and output order, not only hashes or counts. Unknown/duplicate/deferred/mismatched plans fail before capture.
3. Test-only updater instrumentation proves disabled moments/flag counters do not execute and unneeded blocks are not allocated. Record active state bytes; plan construction and max-slot overflow/budget failures are tested. CPU speedup is a separate measurement, never inferred from instrumentation alone.
4. Offline/live-fixture adapters yield byte-identical values under the same plan. Cover IPv4/IPv6 TCP/UDP, supported extensions/options, boundary/late/reorder behavior, malformed packets, full/empty queues, slot reuse and reset. Rejection, loss and incomplete counts match across feature subsets.
5. Release and ASan+UBSan with optional libpcap ON/OFF pass. Disabled builds must still handle the absence of PCAP explicitly. No real interface is needed for software tests; authorized laptop checks follow separately.
6. Benchmark current10/full28/model subset on identical synthetic and cached replay workloads, fixed build/warm-up/repetitions and laptop settings. Report CPU, RAM, wall time, allocations, packets/s and all drops/exclusions. Include extraction and inference as separate future costs. No optimization is accepted solely because a model file is smaller.
7. Before training, acquire adequate independent labelled groups, audit source/label alignment and quarantine, freeze transformations/selection and reserve a new untouched test. Do not reuse historically consumed groups to select feature subsets, models or compression tolerance.

Implement this one registry and dependency plan before adding deferred features or any dataset-specific compatibility mode. No model fitting, eBPF, reassembly, DPI, dual-model system or extra deployment infrastructure is part of this design.
