# CICIDS2017-to-live compatibility audit of FlowGuard and SENTINEL

Date: 1 December 2026. Branch: `research/cicids-live-compatibility`.

## Decision in simple English

**CICIDS2017 CSVs are a conditional candidate for a new, small live classifier. They cannot be connected correctly to either capture engine as it stands.** FlowGuard is useful as an example of pipeline organization, not as proof that its eleven training inputs mean the same thing during capture. The current SENTINEL one-second feature windows are also a different observation unit from CICIDS2017 flows.

**NO-GO for training now or advertising CSV-to-live compatibility. GO for one narrowly scoped compatibility checkpoint using the already chosen CICIDS2017 source.** First establish the CSV variant and producer contract, then compare a small corresponding recorded packet sample with CSV rows. This is not a renewed dataset search. No such paired comparison was performed in this documentation task, so **zero columns have demonstrated end-to-end release-row parity**. That is different from saying no useful feature can be calculated.

The simplest prospective implementation is one passive libpcap collector, the existing checked packet decoder, a separate bounded bidirectional **completed-flow** aggregation profile, a small verified subset of direction-independent header statistics, and one compact tree. It needs neither XDP, a four-model ensemble, graph processing, VMs nor an ML web service in the hot path. Keep the completed UNSW model, native inference and offline dashboard independently usable. A new CIC model must have its own schema and artifact; never feed CIC vectors to the UNSW tree.

## Scope and evidence

Preservation parent: remote dashboard commit `a1b0b2ee2f119d851d222a8c4b616f053980d3df`, tree `ab8f4d0c32efe6e271f04b52d3165bfb650e7fe7`. The corresponding local parent is `d4a06fe281475e16180888242df95acd39b04de3`; existing local/plugin histories differ and are both preserved. This branch contains research documents and receipts only. No detector, feature extractor, model, threshold, dashboard or build configuration was changed. No model was loaded or fitted; no raw final-test data was read; no packets were captured or sent; no VM/kernel/network changes were made.

Sources were inspected at these immutable versions:

- **F:** [FlowGuard `cb6523d1f104f0272b7995e7bc25ff13b4f7b29c`](https://github.com/puneetdixit200/flowguard/tree/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c). GitHub reports no repository license. We document behavior and link sources; no upstream implementation, weights or datasets are copied into SENTINEL.
- **L:** [Legacy CICFlowMeter `15b379ae8db327172cb4e2dd0831e0ccf6ff805c`](https://github.com/ahlashkari/CICFlowMeter/tree/15b379ae8db327172cb4e2dd0831e0ccf6ff805c), February 2018. This is inspected legacy evidence, **not a proven build identifier for the 2017 published files**.
- **C:** [CICFlowMeter current master pin `98a5ebad0df579cc8b43eedd3421b3ae87699901`](https://github.com/ahlashkari/CICFlowMeter/tree/98a5ebad0df579cc8b43eedd3421b3ae87699901). Later code differs materially from L; today's source does not establish an old CSV's producer semantics.
- **P:** [UNB CICIDS2017 publisher page](https://www.unb.ca/cic/datasets/ids-2017.html), retrieved successfully. It documents five July 2017 recording days, paired PCAP/labelled-flow/ML CSV products, schedule and endpoint-based labels, and research availability with paper citation. It does not pin every CSV to a producer commit. Different archive products retain different identity metadata.
- **E:** Engelen, Rimmer and Joosen, [Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study, WTMC 2021](https://intrusion-detection.distrinet-research.be/WTMC2021/Resources/wtmc2021_Engelen_Troubleshooting.pdf), full paper inspected; [author material](https://intrusion-detection.distrinet-research.be/WTMC2021/). This establishes documented flow/label faults; its metrics are not SENTINEL results.
- **S:** Preserved SENTINEL `src/capture/{packet.hpp,decoder.cpp}`, `src/offline/{engine.hpp,engine.cpp,features.cpp}`, `src/inspection/main.cpp`, [feature schema](../../FEATURE_SCHEMA.md) and [prior live audit](../../ml-research/LIVE_COMPATIBILITY_AUDIT.md).

`source-manifest.json` records 45 source/text objects whose retrieved bytes matched their upstream Git blob IDs and SHA-256 hashes. Third-party caches and a disposable source-check harness stay outside Git. The publisher's ISCX repository link returned a GitHub move response; the maintained ahlashkari repository was inspected directly. No claim of a publisher-authenticated CIC CSV download is made.

## What FlowGuard actually does

### Dataset preparation and training

F's [`prepare_real_only.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/training/prepare_real_only.py) is distinct from the synthetic sample generator and older preparation/evaluation paths. It reads selected CIC columns in 100,000-row chunks, strips header whitespace, converts numerics, derives eleven float32 inputs, removes nonfinite/negative feature rows, preserves attack names and samples each class with deterministic random-key reservoirs.

It assigns Monday–Wednesday to training, Thursday to validation and Friday to testing, aiming at 10,000/10,000, 2,000/2,000 and 5,000/5,000 benign/attack rows respectively. Day separation is better evidence than a random row split, but it also changes attack families across partitions. Balanced evaluation is not the natural prevalence of laptop traffic. Attack-family evaluation and uncertainty are essential. It retains neither original row IDs nor source-file/time metadata in the derived table, making later duplicate/session investigation harder. Labels use `label != 'BENIGN'`: unknown/missing/unrecognized strings can silently become attacks. A synthetic unknown-label probe confirmed this behavior. SENTINEL must instead use an explicit verified label map and quarantine unknowns.

The inspected [`train_evaluate_real_only.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/training/train_evaluate_real_only.py) fits a supervised StandardScaler on training only and an anomaly scaler on benign training only. It trains a 500-tree RF, 300-estimator Isolation Forest, autoencoder and a feature-similarity GraphSAGE; validation selects thresholds/vote rules. There are separate operational RF threshold scripts/artifacts. This is substantially more machinery than SENTINEL needs. Scaling is generally unnecessary for a standalone axis-aligned tree, provided a future training/export contract deliberately agrees on raw inputs. Do not alter the completed UNSW preprocessing.

Older [`generate_sample_dataset.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/training/generate_sample_dataset.py) explicitly synthesizes feature rows; [`train_random_forest.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/training/train_random_forest.py) uses that sample path and a random stratified split. Their historical results must not be mixed with real-day results. No FlowGuard estimator/pickle was deserialized or executed in this audit.

F's public aggregate `docs/real_only_metrics.json` reports RF confusion matrix [[3662,1338],[53,4947]] on a balanced 10,000-row test, or **26.76% false positives** despite 98.94% malicious recall and 86.09% accuracy. Those are upstream-reported results, not independently reproduced measurements or live accuracy. Low thresholds and a changed live feature distribution cannot be justified by high aggregate recall. No FlowGuard final-test rows were acquired.

### Capture and flow aggregation

F's [`PacketParser.cpp`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/capture-cpp/src/PacketParser.cpp), [`FlowStats.hpp`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/capture-cpp/include/FlowStats.hpp) and [`FlowAggregator.cpp`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/capture-cpp/src/FlowAggregator.cpp) show:

- Ethernet/IPv4 parsing, not IPv6/VLAN compatibility. After checking only the Ethernet header capture length, the parser casts and dereferences IP/transport headers without the required captured/IP/transport-length validation. Do not replace SENTINEL's checked decoder with it.
- `header->len` is added as bytes: complete captured-link-layer frame length, **not transport payload** or SENTINEL IP bytes. Timestamp conversion assumes libpcap microsecond timestamps.
- Ordered source/destination keys: a reply creates another map entry. This is **unidirectional**, while CIC's intended rows are bidirectional.
- All-packet SYN/ACK/FIN/RST bit counts, including SYN+ACK in both applicable counters. This is reasonable telemetry but differs from L's CSV behavior.
- A bounded 1,000-entry blocking queue but an unbounded map. No session timeout, FIN/RST finalization, tuple-reuse separation or periodic completed-flow emission exists in this C++ path. `main.cpp` opens an **offline** PCAP, joins threads and flushes all flows at EOF. The header comment saying flows emit on every update is contradicted by implementation.

The separate XDP path exports IPv4 packet events and userspace prints them; its event lacks capture timestamp and TCP flags. It is not the same complete flow/inference input pipeline. It observes ingress, not both directions of host traffic. More importantly, [`xdp_filter.c`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/capture-ebpf/xdp_filter.c) **drops packets after a source exceeds 500 packets over a map entry's lifetime**, not a per-second window. Do not deploy this as a passive sensor. Nothing was attached or run here.

### Preprocessing and inference paths differ

F's [`real_only_predictor.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/app/ml/real_only_predictor.py) loads the real RF, scaler and operational threshold; it orders eleven float32 values and calls `predict_proba`. For raw counters it uses positive actual duration, zero rate when duration<=0, SYN/(ACK+1) and RST/(N+1). It accepts supplied derived features as authoritative rather than verifying them.

But [`feature_normalizer.py`](https://github.com/puneetdixit200/flowguard/blob/cb6523d1f104f0272b7995e7bc25ff13b4f7b29c/ml-service/app/services/feature_normalizer.py) clamps duration to at least 0.0001 seconds, uses SYN/max(ACK,1) and RST/max(N,1). The legacy `/analyze` and `/analyse/real` routes normalize then score the older ensemble. `/analyze/compare` normalizes the legacy path but passes the raw flow to the real-only predictor. A function named “real” is not proof that it uses the real-only classifier. `flow_reader.py` reads the whole JSONL file into memory and silently skips malformed lines. The newer `/real-model/analyze` shadow route in `app/routes/real_analysis.py` does use the real-only predictor directly. It keeps a bounded deque of the last requested lines (limit<=5,000), scans the file on each request and reports malformed/prediction errors. Its warning correctly says predictions are not verified attacks. This is an improvement over the legacy reader, but neither route demonstrates packet/CSV feature parity or a continuous bidirectional live detector. Its operational balanced threshold is0.0235, not the rounded threshold from a different experiment. These distinctions are reasons to keep the new SENTINEL data contract explicit and bounded rather than copying the service stack.

## Actual bounded checks

### Source behavior, without network activity

An unmodified FlowGuard aggregator/serializer/emitter was compiled with a disposable C++ harness. Three synthetic PacketInfo records represent a SYN, reverse SYN+ACK and forward ACK over two milliseconds, with frame lengths 74,74,54 (IP lengths 60,60,40; no transport payload). The actual aggregator emitted **two** records: one packet/74 bytes/duration0 and two packets/128 bytes/duration0.002. A bidirectional view would contain three packets, 202 frame bytes, 160 IP bytes and **zero payload bytes**. Actual all-packet flags would be SYN2/ACK2; L first-packet values would be SYN1/ACK0. These expected layer totals are analytical fixtures, not measured traffic or a CIC release-row replay.

Only selected pure upstream conversion functions were executed via AST extraction, avoiding all training, top-level services and model loads. With duration50 microseconds, N=3, bytes100, SYN2, ACK2, RST1:

| Value | Raw real-only predictor input | Normalizer then predictor |
|---|---:|---:|
| Duration | 0.00005s | 0.0001s |
| Bytes/s | 2,000,000 | 1,000,000 |
| Packets/s | 60,000 | 30,000 |
| SYN ratio | 2/3 | 1 |
| RST ratio | 1/4 | 1/3 |

With zero duration, raw fallback bytes/s is0, while normalization produces1,000,000 for100 bytes. The original training converter removes nonfinite rates; neither fallback is demonstrated equivalent to that missing/invalid-row policy. Seven bounded source-check groups passed. See `source-probes.json`; the values include actual float32 rounding where applicable. They are research checks, not a new extraction implementation.

### Accessible derived training table

The eight original `data/cicids2017/*.csv` paths in F's Git tree are **Git LFS pointers**, not the CSV bytes. Monday's pointer names SHA-256 `852c4beb34eda186f32561fa79df7a0747e92e1a6535b01270820dd9ffe17f34`, size176,927,918 bytes. We did not resolve/download the large originals or restart acquisition. There is no verified full CIC release in the inspected local workspace.

A small **derived training-only** CSV was accessible through F's pinned Git blob `b8056db4caaafde352f09c2bfa92f7c50372bdc6` (1,445,741 bytes). An initial raw-file fetch was rejected as too large/unsupported; fetching the known blob succeeded. It was audited in memory and is not committed here. Its provenance to original packets is not independently established. `training-sample-audit.json` records the actual results:

- 20,000 rows;10,000 normal and10,000 malicious;13 columns (eleven inputs plus attack name and label).
- Seven malicious families; **8,692/10,000 attacks are DoS Hulk**. Only one Heartbleed row is present. More families in a label list do not imply useful support.
- Each SYN/ACK/FIN/RST column is exclusively0/1 across all20,000 rows. Nonzero counts:868/9,350/2,402/3. This is consistent with inspected legacy first-packet behavior, not proof of the producer revision or every source row's flags.
- 16,221 distinct numeric eleven-feature vectors;3,779 extra rows repeat a vector. **116 vectors occur with both labels**, involving2,510 rows. These are representation collisions, not proof of duplicate packets or invalid labels. Never majority-relabel them or delete evaluation errors.
- No nonfinite or negative selected values; no zero-duration rows in this already filtered sample. This does not audit exclusions from the original files.
- Maximum stored-rate relative residual (denominator floor1) is about0.00465 for bytes and1.33e-7 for packets compared with recomputation from rounded stored duration/totals. This is an arithmetic observation, not proof of byte-layer compatibility; source rate precision/rounding must be audited on original rows.

## The five compatibility traps

### 1. Direction and membership

CICFlowMeter's forward direction starts with the first observed packet (usually but not invariably the initiator); reverse packets belong to the same bidirectional flow. Forward is not “outgoing”, “lower IP”, attacker or authenticated client. Timeout continuation can inherit direction. E documents a legacy direction/appendix fault affecting labels.

SENTINEL correctly uses a canonical bidirectional tuple for lookup, but its A/B direction is **lexicographic endpoint order**, not first-packet orientation. Reversing A/B to mean forward/backward will silently corrupt directional columns. F's ordered tuple instead splits the exchange. Use separate canonical identity and first-observed orientation if directional features are later admitted. Simpler first candidates are invariant totals/minima/maxima. Invariant direction does **not** solve different packet membership.

### 2. Three different byte layers

For nonfragmented valid IPv4/TCP, payload length = IPv4 total length - IPv4 IHL - TCP data offset. For UDP it is UDP length -8. Account for options/padding using declared checked lengths, not captured frame bytes. IPv6 requires traversing checked extension headers and subtracting the TCP/UDP header at the final transport offset; extension bytes are not payload. No decryption is needed to count encrypted transport bytes.

L/C PacketReader sets payload bytes from TCP/UDP payload length; BasicFlow directional totals accumulate those bytes. It separately retains transport-header length. SENTINEL's `ip_bytes` includes IP and transport headers; F adds full frame length. None can be substituted for another. In particular, `sum(IP bytes)-40*N` is not a general TCP payload formula: IP/TCP options vary. The existing normalized SENTINEL record omits per-packet transport payload/header lengths, so they cannot be reconstructed exactly from its exported aggregate CSV.

Payload-only truncation can still permit declared length extraction if all required headers/lengths are present, but this is not proof that the historical parser treated a truncated record identically. Preserve coverage diagnostics and distinguish header-complete length inference from captured payload contents. Reject or quarantine fragmentation, malformed length chains and unknown membership; do not turn missing bytes into zero.

### 3. TCP flag “counts” are version-dependent

In L BasicFlow, `firstPacket` calls `checkFlags(packet)`, while `addPacket` has **`//checkFlags(packet);` commented out**. These fields therefore describe the first packet's bits, not all-packet counts. In C this call is active. The method/column name did not make the contract stable. Replaying current CICFlowMeter or correct per-packet flags does not repair an existing legacy CSV column.

SENTINEL and F count every accepted TCP packet with each bit set, including SYN+ACK in SYN and ACK and retransmissions as observed packets. They must **not** be treated as compatible with legacy flag columns. `syn_without_ack_count` also differs from SYN bit count. Ratios derived from bad/mismatched counts inherit the mismatch. First-packet flags are reproducible telemetry if explicitly named, but using them as legacy “counts” invites shortcut learning; exclude the legacy columns from the initial candidate rather than silently replicating an error. Keep true all-packet flags as possible features for a later consistently regenerated representation.

### 4. Flow lifetime and rate denominator

E describes original CICIDS2017 flows using an active timeout of120s and ending at the first FIN (on an existing TCP flow), ignoring RST termination. L confirms timeout-before-add/first-FIN/no-RST branches; the timeout continuation inherits endpoints. EOF and single-packet emission paths must also be pinned. C contains changed closure logic and must not be assumed equivalent. These source versions are evidence, not a substitute for pinning the actual release producer.

SENTINEL instead emits epoch-aligned half-open **one-second flow windows**, with100ms bounded lateness. FIN/RST counts do not end the window. `span_ms` is observed last-first within that window, not window width. An exchange crossing a one-second boundary becomes several rows. F accumulates a direction until EOF without the CIC session splits. Whole-flow columns cannot be divided into one-second rows, or computed live from prefixes and called the same features.

For a matched flow, D_us=last_timestamp_us-first_timestamp_us; seconds=D_us/1e6. Rates are total accepted packets or **transport payload bytes** divided by that positive observed span. They are not per120s, per1s, capture-duration or wall-clock rates. Converting timestamps from ns must mimic source timestamp precision at each endpoint. Negative/out-of-order timestamps, equal timestamps, <=1 packets, infinity and arithmetic overflow need an explicit admission policy shared offline/live. Do not use an epsilon clamp in one path only. A complete-flow model may take up to120s plus finalization to alert; it is streaming collection, not immediate per-packet detection. An idle eviction policy that changes membership requires new training rows, not just a runtime setting.

### 5. Aggregation statistics and exporter bugs

SENTINEL's size/gap standard deviations are population values; CIC BasicFlow uses Commons Math sample standard deviation. For an otherwise identical set of n>1 values, sample_std=population_std*sqrt(n/(n-1)); for gaps n=N-1, not N. This conversion cannot correct different byte layers, missing packets or grouping.

L/C also add the initial packet **twice** to the combined flow-length statistic, while directional payload totals/statistics add it once. The legacy combined mean is therefore (S+first_payload)/(N+1), and its “Average Packet Size” helper divides that duplicated sum by N. Min/max are unchanged by this duplication; combined variance/std are not. Do not select published global means/std/average-size fields merely because their names resemble SENTINEL's IP-size statistics. Directional means and a **new explicitly derived S/N** have cleaner formulas, conditional on matched membership. Bulk/subflow, active/idle, initial TCP window and header fields require their own versioned state; they are unnecessary for a first lightweight prototype.

## Feature compatibility and lightweight candidate set

`feature-compatibility.csv` gives the eleven reference features and additional families. **No currently emitted SENTINEL column is certified a plug-in CIC release column.** Reusable primitives are packet counts, protocol, timestamps, canonical lookup, bounded queues/state, diagnostics and checked TCP flags. Some arithmetic is already available once packet membership/layer match; other calculations require new implementation, which is not authorized or done here.

For the first compatibility checkpoint, nominate only the following **six measurements**, not a mandatory final count:

| Candidate | Derive from a verified CSV | Future live calculation |
|---|---|---|
| Observed flow duration seconds | Flow Duration/1e6 | Matched final microsecond endpoints, subtract then /1e6 |
| Bidirectional packet count N | Total Fwd Packets + Total Backward Packets | Count admitted packets in both directions |
| Transport payload bytes S | Total Length of Fwd + Bwd Packets | Sum checked transport payload lengths |
| Payload minimum | Minimum of directional minima whose directional count>0 | Min payload length, including zero-length TCP packets |
| Payload maximum | Maximum of populated directional maxima | Max payload length |
| Mean inter-packet gap seconds | Derive D_us/(N-1)/1e6 for N>1 | Same flow endpoints and admitted packet count |

The IAT candidate is derived from endpoints/counts to avoid assuming a published statistic's missing-value behavior. Admit N>1 and D_us>0 initially for a finite contract; quarantine everything else and publish exclusions by class. Losing very short scan flows is a real detection limitation; it is not permission to silently call those packets normal. A different zero-span profile would need its own agreed training representation.

All six are direction-invariant and visible in encrypted TCP/UDP traffic. Per-packet work is O(1), no payload content storage or decryption; min/max/totals take a few integers and two timestamps per flow. State is O(F) bounded active flows, plus queue/reorder/diagnostic overhead. These are design estimates, not measured costs of a new engine. Identity tuples stay in state/provenance, outside model inputs.

Optional *derived* candidates S/N, S/D and N/D are O(1) at finalization, add almost no persistent state and mostly duplicate existing information. Add only if a future fixed validation experiment demonstrates benefit; they are not required to imitate eleven columns. Directional counts/payload means need stored orientation and per-direction counters. Per-direction IAT, header lengths and initial windows add small fixed state but more compatibility tests. Source-destination diversity/history requires bounded multi-flow state and is **not recoverable** from the identity-stripped ML CSV alone. It cannot be included in a model trained on invented values. Payload text/authentication outcomes in encrypted traffic remain unavailable to a passive header sensor.

## IPv4, IPv6 and capture coverage

An initial **IPv4 TCP/UDP baseline** is the honest scope for the inspected CIC source evidence. SENTINEL already parses IPv6 with a bounded extension chain, but F's C++ and XDP paths are IPv4-only. L/C's inspected IPv6 reader defaults to disabled, uses millisecond timestamps where IPv4 uses microseconds, omits TCP flag assignment in that path and contains a UDP header-length reference to TCP in one reader path. That is further evidence against assuming protocol-family parity from a feature name. An IPv4-trained classifier accepting an IPv6 record is not validation of IPv6 detection.

Use an authorized libpcap interface with ingress and egress visibility; SENTINEL requests `PCAP_D_INOUT`, non-promiscuous capture and snaplen256. The Linux `any` interface's cooked link format is not supported by the current Ethernet-only normalizer. IPv4/IPv6 fragments and unsupported encapsulation must retain explicit exclusion/rejection coverage; never classify these omissions as normal. Snaplen, loss/drop counters, queue/flow overflow, late events, capture start/end, offload effects (GRO/GSO/TSO) and duplicated observations across interfaces can change counts, segmentation and sizes. Freeze and record capture conditions, and do not make privileged offload changes in this research task. Header statistics remain visible over TLS; traffic padding/tunnelling and encrypted exploit contents limit detection meaning.

## CSV quality and evaluation safeguards

Prepared CSV availability is not label truth. P's labels come from attack schedule/endpoints; E documents imprecise intervals, direction-induced benign mislabelling, TCP appendices (25.9% in its analysis), unsuccessful/empty attack attempts and a flawed Hulk implementation. That matters particularly when86.92% of F's sampled attacks are Hulk. A “corrected” release changes flows/labels and requires the matching corrected producer; do not combine its labels with original numeric rows. Prior [acquisition strategy](../../revised/ACQUISITION_STRATEGY.md) already records corrected labeller caveats. This audit does not reopen its downloads.

Before any future fit: pin existing CSV files/archive variant, checksum, raw header/schema, code/release mapping, label map and research citation. Preserve source file/day, original row identity, category, session/episode and original fields in sidecars, excluding them from model inputs. Audit class counts, exclusions, duplicate vectors across partitions, conflicting labels and near-duplicate sessions. Equality of a feature vector is not proof two recordings are the same event. Do not infer independence from absent metadata.

Use independently documented recording/session groups where available. Monday–Wednesday/Thursday/Friday is a possible **predeclared cross-day/unseen-family stress protocol**, not evidence of same-family generalization or independent devices/networks. Freeze it before performance access, keep a test-use ledger and report absent train/validation family support. Avoid artificially balanced final-test prevalence: retain natural held-out class proportions, plus optional separately labelled balanced diagnostics. If sampling training, bound it deterministically within real groups and preserve rare-family support without oversampling before splitting. Validation-only thresholds/model choice; final evaluation once, no test-driven retries.

Report precision, recall, FPR, macro-F1, PR average precision, confusion matrix and per-day/per-family support. Include Dummy and a small tree initially, with a bounded RF comparator only if justified later. No new model is chosen here. Report calibration/score limits, feature ablations, natural benign false alarms per observation/time and ingestion coverage. Compare complete extraction+inference CPU/RAM/latency on identical traffic; the old28-feature laptop measurement and standalone UNSW benchmarks are not costs of this unimplemented profile.

## Recommended implementation path, gated and simple

1. **Next task: a bounded compatibility proof, not training.** Inventory the CICIDS CSVs already available to the project, identify original ML vs labelled-flow vs corrected variant, pin exact headers/bytes and producer evidence. No wholesale download/search is needed. If originals are only LFS pointers, state that before claiming availability. The derived eleven-column FlowGuard subset cannot recover missing clean candidates, tuple/time grouping or all raw fields.
2. Fix the intended observation contract in a separate schema: bidirectional identity, first-observed orientation only when needed, transport payload accounting, timestamp precision/order, finalization and exclusions. For **legacy original CSV reuse**, the compatibility profile would need legacy120s/FIN segmentation and explicit documentation of its TCP weaknesses, even if legacy flag/statistical columns are excluded. A correctly closed TCP flow is desirable operationally but cannot be substituted into old rows. Do not implement either closure profile until corresponding packet/CSV evidence resolves the choice.
3. Compare small corresponding packet/CSV cases: normal TCP/UDP; reverse orientation; SYN+ACK and retransmitted flags; first and second FIN/RST; exactly120s and >120s; same-tuple reuse; EOF; zero span; same-timestamp reorder; TCP/IP options; VLAN; truncated payload/header; IPv4 fragments; supported/unsupported IPv6. Require exact counts/integer units and documented float tolerances, plus complete reconciliation. Use analytical fixtures as unit checks and **real paired rows** as the separate compatibility gate. No percentage match claim may hide unmapped/quarantined cases.
4. If the gate passes, implement a **separate** bounded completed-flow mode reusing SENTINEL's decoder/capture/diagnostics and calculating only admitted features. Preserve existing one-second output and UNSW/dashboard paths. Emit incomplete/evicted/lost observations as unscored/unknown, never normal. Reuse identical offline/live aggregation; test selected vs full calculations. Keep libpcap passive, authorized-interface-only, both directions; no XDP or service stack is required.
5. Only after correctness and split/label audits, separately authorize a small training comparison and one native export with schema hash, input order and threshold parity. Do not carry the UNSW0.6 threshold or weights into a different classifier. Do not use completed UNSW tests for any new selection.
6. **If the original CSV producer or paired-row evidence remains unavailable, stop direct CSV deployment.** The sound alternative *within CICIDS2017*, without renewed hunting, is to regenerate a small subset from corresponding already available raw PCAP using one pinned corrected producer/shared C++ contract and reliably aligned labels. CSV-only filtering cannot repair incorrect flow membership/labels. If those packets/labels are not available, retain offline CSV feasibility only and report live compatibility blocked; do not invent a matching feature set or initiate lab collection.

This plan makes real progress toward live classification while avoiding the earlier mistake of training first and discovering later that similarly named live inputs mean something else.

## Verification and limits

- Seven bounded source-check groups passed, including compiling the original upstream C++ aggregator and executing pure original preprocessing functions on synthetic values. They are recorded in `source-probes.json`; no original FlowGuard program with network/kernel/service/model side effects was started.
- Actual F training-only table audit:20,000 rows, reported above. No original full CIC table or paired PCAP was downloaded. No training or accuracy experiment occurred.
- Preserved regressions:14/14 libpcap-enabled capture checks,14/14 disabled,1/1 native inference and21/21 dashboard backend/API checks pass. Existing build trees were reused; source hashes were checked against this branch. Browser UI was not changed or retested in this documentation-only task.
- `verification.json` pins preservation and the evidence files. The original engines, frozen model/preprocessor, trusted benchmark kit, dashboard and prior reports remain byte-identical. Only the explicitly listed current-scope documents change. All prior branch heads must remain unchanged at publication.

There is no measured detection accuracy, RAM/CPU result, IPv6 attack evaluation or real packet/CSV parity for the proposed new profile. These remain acceptance gates, not claims of completion.
