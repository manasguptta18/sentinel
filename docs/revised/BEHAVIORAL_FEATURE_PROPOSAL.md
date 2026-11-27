# Proposed lightweight behavioral context

28 November 2026. **Design only. No new feature is implemented, selected by a trained model or benchmarked.** The current supported catalogue remains28. This proposal responds to [verified loss of context](ACQUISITION_STRATEGY.md#why-identical-vectors-have-both-labels), not to held-out model scores.

## Keep the first experiment small

If implementation is later authorized, first compare the unchanged28-feature baseline with **three optional context candidates**: observed SYN count, unique destination IP count and unique destination service-port count over ten seconds. Add a bounded distinct-attempt/outcome tracker only if label-valid new data justifies it. Do not require every future model to use all candidates, and do not change the input plan during a compression comparison.

These features ask whether a host is repeatedly contacting many peers or services, rather than judging one ordinary-looking SYN in isolation. They may distinguish scans/rate abuse from normal isolated requests. They do not promise detection of encrypted application exploits, low-rate distributed scans, normal-looking exfiltration or login failure; those can require longer context or evidence unavailable to a header-only detector.

## Proposed semantics

For a one-second output window ending at integer event time **T**, use only observations before T. Host key is `(observation domain, IP version, observed initiating/source host)`; destination metadata is used internally for counting and never exported as model identity. Declare the monitored subnets/probe and NAT/tunnel limitations. Canonical endpoint A is not an initiator, local host or ingress label.

The three first-stage candidates summarize **[T−10s,T)**, using ten one-second event-time buckets. Exactly-at-T events belong to the next output. They are host context attached to the appropriate directional host, not a replacement flow identifier. A future schema must state which endpoint's context is exposed (for example, a verified SYN initiator); flows with unknown initiator need an explicit missing/context status, not an arbitrary choice of A. For UDP, declare source-host context and the association rule separately; UDP has no handshake-proven initiator. Keeping host context in a separate optional record is an alternative, but requires a frozen deterministic join before model use.

| Candidate | Exact proposed calculation and units | Why it may help | Limits |
| --- | --- | --- | --- |
| `observed_initial_syn_packets_10s` | Count packets from the host with TCP SYN=1 and ACK=0 in the ten-second interval. Integer packets, **including retransmissions**. | Shows repeated connection pressure across flows/windows with almost no extra arithmetic. | It is a SYN-packet count, not a count of unique connections. Normal retries/server outages can increase it. Existing per-flow syn_without_ack_count covers only the flow-window, not host history. |
| `unique_destination_ips_10s` | Exact cardinality of destination IPs in that interval for host-sourced admitted TCP/UDP packets. Include protocol/version/domain in the counting contract where needed; the destination-IP cardinality itself merges repeated contacts to the same address. | Horizontal scans often fan out to many hosts. | Browsers/CDNs/DNS clients also fan out. Loss/limited visibility undercounts; NAT merges devices; IPv6 temporary addresses affect later dual-stack use. |
| `unique_destination_services_10s` | Exact cardinality of `(transport protocol,destination port)` in that interval, across host-sourced TCP/UDP packets. Integer services. | Vertical scans contact many ports; protocol is necessary to distinguish TCP53 from UDP53. | A port does not prove an application, and normal discovery/administration can fan out. This is a count, not a raw port input. |
| Later: `distinct_tcp_attempts_10s` | Count distinct tracked initial-SYN attempts starting in[T−10s,T). A future attempt key should include domain, directed tuple and initial sequence number. Repeated identical initial SYNs during a fixed3s tracking horizon are one observed attempt; reuse after expiry is another. | Avoids treating the traced three SYN retries as three independent connections. | Needs sequence metadata and a precise retransmission/reuse policy. It is a defined observation count, not perfect reconstruction of all TCP connection incarnations. |
| Later: `observed_refusal_ratio_10s` | Among mature attempts whose starts lie in[T−13s,T−3s), fraction with a valid reverse RST before any valid SYN/ACK and no later than start+3s. Denominator is **all mature attempts in that cohort**. | Repeated refused services plus fan-out can support scan detection. | The traced benign example is also refused. RST after establishment is not an initial refusal; forged/uncorrelated RSTs must not qualify. No application/login-success interpretation. |
| Later: `observed_no_response_ratio_10s` | Same mature start cohort; fraction with no matching SYN/ACK or qualifying RST observed through start+3s. | Measures unanswered-attempt pressure without waiting for a long full-flow timeout. | Means **no response observed**, not proven network/server failure. Local drops, asymmetric routing, upstream loss and latency can all mimic it. Reject incomplete local context and retain unknown upstream-loss metadata. |

For zero mature attempts, ratio values are undefined: publish missing/validity status and avoid fabricating zero “failure.” A future model contract can require a valid cohort or define a validated missing-value policy; neither is chosen here. Do not count UDP silence as connection failure.

The fixed3s horizon is an initial engineering hypothesis, not a validated timeout optimum. At row time T, the latest counted attempt began at least3s earlier, so its outcome through start+3s is already observable. No feature may use responses arriving after T. This avoids assigning future knowledge to a past row. Alternatively delaying row emission would change latency and the contract; that is not silently substituted.

Existing100ms lateness/watermark logic would govern all context updates. Stop/count late arrivals consistently and mark affected host histories incomplete; do not hide a past late drop by clearing a counter. Reset context between captures/splits. The first13s of each independent recording cannot have the full mature-history contract; quarantine warm-up and boundary-affected rows. Do not borrow history from a different session to fill it.

## Packet fields and required interface work

The existing normalizer exposes timestamp, source ordinal, addresses, ports, IP version/protocol/length, domain and selectively retained TCP flags. That suffices for the first three proposed counters/cardinalities. Required header parsing and quality accounting remain mandatory even when a model asks for only one feature.

**Source ordinal is not TCP sequence number.** The present normalized interface does not export TCP sequence/ACK values. Reliable retry/outcome association would require a later, versioned optional decoder/packet-event extension for those fields, independently tested for wraparound and SYN sequence accounting. They are available in TCP headers but have not been added here. Flags-only RST/SYNACK heuristics must not be sold as exact connection outcomes. Successful TCP response is also not successful SSH/HTTP authentication; encrypted login failure needs independent server logs for labels, not an imagined packet field.

No payload inspection, stream reassembly, DPI, process attribution, kernel hooks or extra libraries are proposed. Address/port keys stay internal and source identities stay out of model inputs. Cross-flow state is still a real new dependency and needs its own quality/expiry accounting; it cannot be obtained merely by requesting another scalar from today's per-flow finalizer.

## Bounded state and arithmetic budget

A possible laptop pilot budget, **not a measured allocation or RSS result**:

| Fixed-capacity component | Assumed slot layout/capacity | Logical state target |
| --- | --- | ---: |
| Host metadata and ten counter buckets |128 hosts ×256B|32KiB|
| Exact destination-IP membership |8,192 slots ×32B|256KiB|
| Exact protocol/port membership |8,192 slots ×16B|128KiB|
| Optional attempt/outcome tracking |8,192 slots ×64B|512KiB|
| First three candidates together |Host + destination + service tables|**416KiB**|
| With later outcome tracking |All above|**928KiB ≈0.906MiB**|

These are explicit **design-size assumptions** to verify with `sizeof`, capacity tests and measured process RSS before acceptance. Metadata/alignment/hash support and an optional sequence-bearing packet/reorder extension add overhead; an initial total additional-state cap of1.25MiB is a proposed engineering gate, not an achieved bound. Process RSS includes allocator/libpcap/CSV/runtime overhead and cannot be predicted by adding these numbers to the user's6.49MiB run.

Use preallocated open-addressing tables with an occupancy threshold (for example≤70%, roughly5,734 usable entries in an8,192-slot table), bounded probes and no rehash/allocation during updates. A ten-bit bucket-membership mask per key can represent exact membership across ten aligned buckets. When advancing time, clear the outgoing bucket bit and delete only entries with no remaining bits. **Do not sum ten per-bucket unique counts:** repeated destinations would be overcounted. A period of idle time must rotate/expire the appropriate number of buckets using event time, including jumps larger than10s.

The capacities are global, not8,192 destinations per host. A busy scan can saturate them; mark the impacted context unknown/incomplete, count admission/host/table/probe failures and quarantine dependent rows. Do not report a capped unique count as exact or evict history silently. If the affected host cannot be identified after saturation, degrade all relevant context for that observation domain/horizon. Checked counters and explicit overflow handling remain mandatory. Approximate sketches are not needed for this first proposal; they would require a separate error/model contract.

## Expected CPU work, not invented utilization

- SYN history requires a host lookup plus an integer/bucket update for relevant packets. Flag retention is already optional; enable it only when a selected output depends on it.
- Exact destination/service counts add one membership lookup/update **each per admitted host-sourced packet** when selected. They are more expensive than arithmetic counters, but remain bounded. Shared lookups/dependencies should be reused by a selected plan.
- The later outcome tracker adds tuple/sequence state lookup on relevant TCP packets and bounded expiry. It does not parse application content.
- Straight table expiry scans would inspect at most16,384 membership slots per second, plus8,192 attempt slots per second if that stage is enabled. Bounded lookup probes and expiry scans matter under adversarial table load. Timer-wheel or incremental optimizations are future choices, not necessary architecture now.
- Snapshot/ratio export runs once per relevant row/host bucket; CSV formatting and traffic rate can dominate. Selective plans must allocate/update only required optional state, while retaining all quality validation.

No cycles, CPU percentage, RAM saving or detection improvement has been measured for these candidates. The prior laptop0.26% CPU observation measured today's28 features on light traffic and cannot be extrapolated into a context-feature claim.

## Validation plan before adoption

After explicit implementation authorization:

1. Define one versioned formula/schema for each approved candidate, direction/host association, exact event-time boundaries, missing values and context-completeness rules. Keep the old28/v1 contracts unchanged. Separate annotation evidence from runtime model inputs.
2. Independent synthetic expected cases: repeated SYN versus distinct attempts, tuple/sequence reuse/wraparound, reverse SYNACK/RST, RST after response, normal failed connection, no replies/asymmetry, zero denominator, simultaneous opens, warm-up, bucket rotation, idle jumps, late data, split reset, saturated tables/probe bounds and arithmetic overflow. Do not count synthetic accuracy as detection evidence.
3. Replay the same complete PCAP through shared offline/live adapters; require identical selected/full projections and recorded dependency-work counts. New context requires complete host traffic, not a selected collection of already-labelled flow rows.
4. Benchmark existing28 versus each candidate subset and full proposed subset on identical traffic. Record executable/input hashes, toolchain, repetitions, CPU seconds, wall time, peak RSS, packets/s, state peaks, quality losses and expiry costs. Include normal load, idle, bursts and saturation; report failures instead of dropping difficult traffic.
5. On fresh independently grouped real/lab data, later compare unchanged28 against the smallest justified extension using training/validation only and a reserved final test. Check legitimate fan-out and failures, attack-family support, source shortcuts and uncertainty. Features do not fix bad labels.
6. Once an input plan and credible baseline are frozen, compare compressed and uncompressed versions of the **same model/input pipeline**. Extraction-state cost must remain in the end-to-end resource report; do not trade a smaller model for hidden large context state and call it a resource win.

This is a proposal, not a recommendation to implement all six outputs immediately. The simplest first experiment is the three counters/cardinalities; outcome ratios are conditional on reliable packet association and source evidence.
