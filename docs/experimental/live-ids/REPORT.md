# SENTINEL experimental live detection research

30 November2026 (Asia/Kolkata). Separate branch: **experimental/live-detection-research**. Remote parent: `d9329294e29957d19499383a9cccdb0256ae81df`. This is a fresh research extension, not a replacement of the college project. The trained UNSW tree, threshold0.6, C++ capture/inference engines, trusted artifacts and earlier experiments remain preserved. No feature extractor, model, classifier, capture service or training pipeline was implemented here. No final model was selected.

## Main recommendation

Start from **observable attack behavior**, not the old28-column table. Prioritize reconnaissance, connection/flood abuse and coarse traffic anomalies that leave observable header/timing/context evidence. Encrypted application exploits, successful password guesses and silent compromise are not universally detectable from this evidence. A reliable narrow claim is better than a universal normal/malicious claim unsupported by the sensor.

The first experimental feature hypothesis is **12 simple per-flow-window measurements plus5 inexpensive bounded context measurements**, with a sixth context ratio only after connection-outcome and missing-value handling are validated. This yields17 initial measurable candidates and18 if the conditional ratio is retained. The catalogue studies32 candidates in total,including14 optional/deferred possibilities. These are research hypotheses for later ablation,not an implemented schema,compulsory feature target or selected baseline. The previous28 features are not the baseline and the frozen UNSW model is not a candidate automatically.

**First new raw-data pilot:** Kitsune packet-indexed captures/labels,using an accessible author-hosted single-file distribution. It is unusually convenient for recomputing our own metadata features without reverse-engineering another extractor. However truncated packets,attack-period label semantics,shared devices and temporal dependence make it a limited engineering pilot,not deployment-ready evidence. Reuse IoT-23 caches only for construction checks,not more rows from the same dominant capture. Seek genuinely new normal sessions and independent attack contexts before training. HIKARI is an encrypted challenge candidate only after its existing alignment problem is solved. If independent data remains unavailable, a small authorized isolated lab is the practical next source; do not restart an unbounded public-download loop.

## What was actually done

- Inspected earlier experimental failures and existing compatibility/benchmark reports without changing them or accessing a consumed test cohort.
- Reviewed six relevant primary papers/methods,with relevant full-text passages for Kitsune,N-BaIoT,DÏoT,Whisper and HIKARI. The Sommer/Paxson review is publisher-abstract/metadata only; no full-text review is claimed. This is a focused review,not an exhaustive systematic survey.
- Mapped12 attack/abuse cases to packet-visible evidence,normal confounders and limits;specified32 feature candidates with formulas,dependencies,encryption visibility and unmeasured CPU/state estimates.
- Reviewed eight dataset options. Performed bounded metadata/header/range access checks;downloaded only one complete small2,292,409-byte packet-label file,not a full PCAP or feature dataset. Complete label audit:764,137 rows,121,621 label0 and642,516 label1;no unknown label values and one0-to1 boundary. No accuracy was measured.
- Created an isolated Git worktree/experimental branch. Publication uses the manasguptta18 connection and explicit new-commit author/committer;no other user credentials/defaults or earlier history are changed.

## 1. Threat model and live observation

The intended first deployment is a passive Linux laptop or authorized sensor interface. Observe both directions where available;never block,inject,redirect traffic or attach kernel programs as part of this research. A normal laptop on a switched network sees its own/explicitly delivered traffic,not all LAN conversations. A future gateway/SPAN capture is a different observation profile. Fix the monitored role and scope before comparing datasets.

Under ordinary TLS,network/transport headers and arrival timing remain visible. A VPN/ESP tunnel hides inner endpoints,ports and application transactions;outer observations describe the tunnel. QUIC is outer UDP,not a TCP connection with an imagined handshake RTT. IPv6 addresses and hop limits can be parsed, but parser support is not evidence of labelled IPv6 attack detection. Support for IPv4/IPv6 in the future extractor should be designed without treating IP version as an attack label;evaluate each separately.

| Packet information | Live availability | Cost / limitation |
| --- | --- | --- |
| Capture timestamp,captured/original lengths,interface/domain |Available from capture metadata|Timestamp units do not establish clock accuracy;queueing,reordering and unknown upstream loss affect interpretation|
| Ethernet/VLAN,MAC,ARP |Available on a suitable L2 interface|Not generally visible across routers;MAC/addresses are internal keys/diagnostics,not default predictor identities|
| IPv4/IPv6 addresses,lengths,protocol,TTL/hop limit |Visible outer headers,including ordinary TLS|Bound extension traversal/fragment handling;TTL/device/topology shortcuts are a risk|
| TCP flags,ports,sequence/ACK,advertised window;UDP length/ports |Visible when required transport headers are captured|Parsing needed;sequence association matters for attempts/outcomes,not merely counting flags|
| HTTP methods,uncompressed content,authentication results |Unavailable reliably from passive HTTPS/SSH/DoH|Ports,ciphertext lengths or absent parsers cannot substitute for plaintext or endpoint evidence|
| DNS names/rcodes,TLS ClientHello fields |Conditional on protocol,encryption and complete framing|DoH/DoT/ECH/segmentation limit visibility;TLS1.3 negotiated fields/certificates are often encrypted|
| Flow/context statistics |Calculated,not present as packet fields|Need causal histories,normalization,coverage and bounded expiry;not free merely because headers exist|

### Attacks,normal behavior and limits

**A01 — Horizontal/vertical reconnaissance.** Many destinations/services or repeated failed transport attempts; can be slow or distributed. Useful candidates: F13,F14,F15,F16,O20. Encryption: TLS leaves tuples/control headers visible. Normal confounders: Authorized vulnerability scans,inventory,P2P and broken services. Limit: Transport discovery only; no proof of vulnerability/exploit success. Evidence: MITRE T1046;P1;L1.

**A02 — SYN/connection floods.** Many new attempts or repeated SYNs,low observed response/completion,high destination fan-in. Useful candidates: F02,F10,F12,F13,F16,F18,O23,O24. Encryption: Ordinary TLS does not encrypt TCP setup. Normal confounders: Flash crowds,retries,loss,firewall filtering. Limit: Differentiate packets from attempts; preserve destination-level context and loss status. Evidence: MITRE T1498;P1.

**A03 — UDP/ICMP and reflection floods.** High observed packet/byte rate,uniform sizes or asymmetric unsolicited replies. Useful candidates: F01,F02,F03,F04,F05,F07,F17,O23,O24. Encryption: Outer rates/sizes visible; ICMP needs a separate supported profile. Normal confounders: Streaming,backups,gaming,telemetry and asymmetric capture. Limit: IP source may be spoofed; high traffic alone does not prove maliciousness. Evidence: MITRE T1498;P4.

**A04 — Repeated authentication attacks.** Repeated sessions or request patterns against a service; sometimes everything occurs inside one encrypted session. Useful candidates: F13,F16,O19,O20,O29. Encryption: Network repetition visible; credential status/content generally hidden by SSH/HTTPS. Normal confounders: Automation,password-manager retries,health checks and users with bad passwords. Limit: TCP failure is not failed authentication; independent server logs needed for success/failure labels. Evidence: MITRE T1110;D3.

**A05 — Bot propagation and C2.** Scanning plus repeated low-volume contacts or stable beacon cadence. Useful candidates: F13,F14,F15,F17,O22. Encryption: Outer timing/peer relationships survive many encryption schemes. Normal confounders: Normal IoT telemetry,DNS,keepalives and software agents. Limit: Anomaly/C2 suspicion,not universal bot attribution; per-device profiles may help but require clean calibration. Evidence: P1,P2,P3;D2.

**A06 — Exfiltration or unusual transfer.** Unexpected outbound volume,asymmetry or novel repeated destinations; can be low and slow. Useful candidates: F04,F05,F17,O21,O22. Encryption: Ciphertext volume/timing visible; contents/intent hidden. Normal confounders: Cloud backup,video upload,software sync and legitimate telemetry. Limit: Cannot infer stolen data or destination intent from volume alone; fresh normal coverage critical. Evidence: P5;L2.

**A07 — DNS tunneling/DGA-like activity.** Long/encoded names,high query diversity or abnormal response patterns. Useful candidates: O25,O26,O27,F14. Encryption: Detailed names/rcodes unavailable in encrypted DNS. Normal confounders: CDN/tracking names,typos,ad blockers and resolver outages. Limit: Optional plaintext profile; do not zero hidden DNS features and claim equivalent detection. Evidence: L2,T1.

**A08 — Web exploits/fuzzing/malicious payload.** Content or malformed transaction semantics can differ; sometimes packet statistics are identical to normal requests. Useful candidates: F07,F08,F09 only weak proxies;O32 requires plaintext. Encryption: Encrypted individual exploit content is not reliably observable. Normal confounders: Unusual but legitimate requests,uploads and application changes. Limit: Not a promised coverage target for the metadata-only core; endpoint/app evidence required. Evidence: L1,L3;D3.

**A09 — ARP spoofing/MitM.** Conflicting neighbor claims or altered paths/timing; packet contents may remain valid. Useful candidates: O31;O22 only weak timing hint. Encryption: ARP remains visible locally; payload encryption still hides application content. Normal confounders: DHCP/failover,virtualization,bridges and MAC changes. Limit: Local-L2 profile; Kitsune MitM labels mark traversing traffic,not every packet as an exploit. Evidence: D1;P1.

**A10 — Low-rate/distributed abuse.** Many individually ordinary events spread over longer time or sources. Useful candidates: F13-F18,O22,O24. Encryption: Metadata visible but longer histories increase state and inference delay. Normal confounders: Scheduled maintenance and broad legitimate audiences. Limit: One short flow can be indistinguishable; longer context is a hypothesis,not a guarantee. Evidence: P4,P5.

**A11 — Encrypted malware traffic.** Length/timing/direction relationships may differ,with no plaintext signature. Useful candidates: F01-F18,O22,O29. Encryption: Outer metadata only; VPNs hide inner peers and multiplexer semantics. Normal confounders: Ordinary encrypted browser/app/device activity. Limit: No generic encrypted-malicious detector guarantee; test cross-tool/capture/device transfer. Evidence: P1-P5;D1,D3.

**A12 — Passive sniffing or host-only compromise.** May produce no changed observable traffic at the probe. Useful candidates: No guaranteed packet feature.. Encryption: Encryption may protect content but does not create an observable attack signal. Normal confounders: Normal traffic can be observationally identical. Limit: Outside guaranteed passive network detection; do not invent a network signal. Evidence: P5;T1.

A single60-byte SYN can legitimately belong to normal connection establishment or to scanning. Encryption is not the only reason for indistinguishability: some attacks have no distinct network observation at the sensor. Context may separate some cases,but it cannot manufacture missing evidence or attacker intent. Failed authentication and exploit success need independent server/application labels,not a TCP refusal heuristic.

## 2. Lessons from previous SENTINEL work

| Observed earlier result | What it means for this extension |
| --- | --- |
|344,852 accepted own28 rows;93.67% malicious;97.33% of malicious windows from Muhstik [L1]|Rows were plentiful but behavior/device independence was weak. Do not acquire more of the same capture to manufacture diversity.|
|90.47% repeated feature vectors;28 vectors carried both labels. One single-SYN vector occurred197,309 times,including1,029 normal and196,280 malicious [L1]|Feature equality is not duplicated packets or automatically bad labels. Keep original labels and investigate contextual information. Do not majority-relabel/delete difficult negatives.|
|Three conservatively independent source/device components but only one malicious component;historical tests consumed [L1]|No valid fresh three-way split existed. New features or a new branch do not make old observations an untouched test.|
|Fragment/coverage exclusions removed all accepted Mirai DDoS windows in that cohort [L1]|Report admission by attack and reason. A restricted header profile cannot claim attack-family coverage after excluding its packets. Do not relax real loss rules just to increase acceptance.|
|Two extra normal recordings had no accepted original label fields [L1]|A README/file name saying benign is not a trustworthy per-connection label. Keep unknown records outside supervised evidence.|
|Corrected CIC endpoint503,other raw download forms;AIT raw reachable but packet/log mapping and probe scope unresolved [L2]|Distinguish transient access failure,source size,label availability and format support. New reader freedom can solve SLL/PCAPng later;it does not solve labels.|
|Frozen UNSW tree uses27 inputs with Argus/Bro/custom context/content semantics;current capture schema is not compatible [L3]|Define new formulas once and share offline/live extraction. Do not reuse a trained tree merely by renaming/padding columns or guessing original formulas.|
|15.29KiB model still had roughly160MiB user-reported laptop Python RSS;separate native pipeline substantially reduced cloud RSS [L4]|Measure the entire deployed pipeline. Model file size alone is not the resource objective. Preserve prior receipts;they are not measurements of this proposed extractor.|
|Bounded direct/distilled MLPs failed the previously frozen promotion rule [L5]|Preserve unsuccessful outcomes. This does not prove neural methods always fail;neither does a famous paper justify choosing one now.|

Previous quarantine percentages refer to different cohorts/contracts and must not be combined into an invented before/after improvement. This research found no new matching defect and regenerated no dataset rows. It does not overwrite the earlier labelled collections,features or reports.

## 3. Feature hypotheses independent of the old28

The following precise calculations are **proposed research contracts**,not implementations or proven sufficient features. Core quantities use IP bytes,seconds and checked counts. Transport protocol is nominal. Identities,timestamps,labels,capture IDs,device IDs and annotation-derived metadata remain outside model inputs;addresses/ports are still necessary internal keys for producing context.

### Proposed timing,direction and missingness contract

Use B for a flow-record start and T=B+1s for its decision event time. Flow statistics cover [B,T);all context is frozen at T. Actual emission can wait for the declared lateness watermark T+L,but must not incorporate observations whose event time is after T. This separates causal evidence from processing delay.

- Working hypothesis:non-overlapping epoch-aligned1s flow-observation records,with trailing10s source/destination context and a3s response horizon. Optional cadence uses60s. These choices trade latency/state against evidence;they are not inherited requirements or established optima. A future comparison may preregister5s or first-N-packet representations before fitting,using training/validation only.
- TCP role is anchored only when the initial SYN/connection association is observed;UDP uses a declared first-observed orientation,which is not proof of application client identity. Keep orientation across window boundaries through a bounded episode state. Midstream TCP,tuple reuse,missing SYN and ambiguous concurrent episodes need explicit validity/coverage handling rather than lexical A/B pretending to be client/server.
- Direction means observed initiator/responder within this contract,not Linux ingress/egress. Host context means observed sender/destination at the probe,not an inferred physical device. NAT,IPv6 temporary addresses and different probes affect these keys. Dataset group identity must be independently documented.
- The illustrative attempt dedup key includes domain,IP version,tuple and initial TCP sequence. A source capture ordinal is NOT TCP SEQ. Pin retransmission,sequence reuse/wrap,simultaneous-open and expiry rules before implementation. TCP SYN/RST packet counts are intentionally weaker/different quantities.
- At row time T,no feature may look at a response after T. F16 observes attempts started in [T-13s,T-3s),with outcomes frozen at their3s horizon. It is deliberately lagged. Zero mature attempts gives an undefined fraction,not0% failure. F16 is conditional and must be dropped or given a validated explicit missing-value/validity policy before it becomes a model input. Do not remove all normal UDP rows just to make a TCP ratio defined.
- Known protocol inapplicability and singleton conventions are explicit (e.g.TCP flag counts0 for known UDP,IAT0 when fewer than2 observed packets). Unknown/truncated/lost input is not inapplicability. A capture-validity flag does not become the label. No late-capture repair may silently change previously used features.
- Preserve original capture ordinals through parsing/filtering/reordering and record row membership. Fix a bounded lateness/watermark policy from pilot observations before dataset generation;100ms can be a starting hypothesis,not an inherited proof of adequacy. Reset context between independent sessions/splits;quarantine warm-up,boundaries and known-loss histories.

### Initial flow candidates (12)

| ID / feature | Proposed definition | Incremental work/state estimate |
| --- | --- | --- |
|F01 `transport_protocol`|Categorical terminal transport after bounded IP extension traversal; start with TCP/UDP.|One bounded header dispatch/packet; literal category at export. Existing key field; approximately1 byte logical ID.|
|F02 `initiator_packet_count`|Count all admitted packet observations in initiator direction during [B,B+1s). Retransmissions remain packets.|O(1) checked increment/packet. 8 B/active flow-window.|
|F03 `responder_packet_count`|Reverse-direction admitted packet count over the same1-second record.|O(1) checked increment/packet. 8 B/flow-window; may share total-minus-forward.|
|F04 `initiator_ip_bytes`|Sum IPv4 total_length or40+IPv6 payload_length for admitted initiator packets. IP headers included; Ethernet excluded.|O(1) checked addition/packet. 8 B/flow-window.|
|F05 `responder_ip_bytes`|Same IP-byte sum in reverse direction.|O(1) checked addition/packet. 8 B/flow-window.|
|F06 `observed_span_s`|(last_ns-first_ns)/1e9 for packets inside the record;0 for a singleton. Not full connection duration.|O(1) timestamp updates and one final division. 16 B first/last times, shared.|
|F07 `ip_size_population_stddev`|sqrt(M2/n) using stable running moments on IP lengths in the record;0 for singleton.|O(1) floating updates/packet; square root/export. 16-24 B shared moments/count.|
|F08 `initiator_mean_iat_s`|Mean adjacent initiator packet gaps within the record; gap seconds=(next_ns-prev_ns)/1e9;0 for n<2 under this proposed schema.|O(1) delta/sum update; one division/export. 16 B previous time/gap sum; directional count shared.|
|F09 `responder_mean_iat_s`|F08 on responder packets only, never combined bidirectional gaps.|O(1) delta/sum update. 16 B, shared directional count.|
|F10 `tcp_syn_without_ack_packets`|Count observed TCP packets with SYN=1,ACK=0;0 for a known non-TCP record.|One bit test and checked increment/TCP packet. 8 B/flow-window.|
|F11 `tcp_rst_packets`|Count TCP RST-bearing packets,including packets with additional flags.|One bit test and checked increment. 8 B/flow-window.|
|F12 `tcp_synack_packets`|Count TCP packets with SYN=1 and ACK=1; no handshake-completion claim.|Two bit checks and increment. 8 B/flow-window.|

### Context candidates (five initially,one conditional)

| ID / feature | Why it may help | Proposed definition and cost |
| --- | --- | --- |
|F13 `source_distinct_tcp_attempts_10s`|Scan rate,rapid reconnect,connection floods.|Count distinct initial SYN attempts in trailing10s; deduplicate retransmissions using observation domain,IP version,tuple and initial sequence,with explicit attempt lifetime. Bounded tuple/sequence lookup on relevant TCP packets; expiry. Shared attempt table planning target128 B/slot,example8192 slots globally;includes IPv6 tuple,sequence,time/outcome and table metadata only if layout checks confirm.|
|F14 `source_unique_destination_ips_10s`|Horizontal scans,fan-out,bot propagation.|Exact cardinality of destination IPs touched by observed source packets in trailing10 aligned1s buckets. One bounded membership update/packet; bounded expiry. Shared exact-membership table planning target64 B/slot including source/destination and bucket mask;layout must be checked.|
|F15 `source_unique_transport_services_10s`|Vertical scans,service discovery.|Distinct (transport protocol,destination port) pairs for each source in trailing10s,with exact cross-bucket deduplication. One bounded membership update/packet. Shared table target48 B/slot; example8192 slots globally.|
|F16 `source_matured_no_transport_reply_fraction`|Unresponsive scanning,failed setup,flood symptoms.|At T,use TCP attempts started in [T-13s,T-3s); denominator=complete tracked attempts; numerator=no matching SYNACK or RST observed by start+3s. Undefined for denominator0. Bounded state-machine updates and expiry; fraction at row emission. Shared F13 attempt table plus deadline/outcome flags; no second table.|
|F17 `source_ip_byte_rate_10s`|Flood/exfiltration or unexpected device activity.|Sum observed IP bytes emitted by the source over trailing10 aligned1s buckets divided by10 seconds,including all covered traffic in the declared scope. O(1) bucket addition/packet; sum bounded10 buckets/export. 80 B/source for ten uint64 byte buckets plus shared host metadata.|
|F18 `destination_syn_attempt_rate_1s`|Distributed SYN abuse that source-only features miss.|Number of distinct initial TCP attempts targeting a destination during [T-1s,T),across observed sources; SYN retries deduplicated. Shares F13 state; one destination counter update/new attempt. 8 B/destination/bucket plus bounded destination-key slots; shared attempt records.|

The proposed first ablation is12 flow features versus those12 plus F13,F14,F15,F17,F18 (17 total). Add F16 as a separate conditional18th candidate only after attempt association,coverage and missingness pass. This does not preselect which features or model will win. Directional sums/rates contain deliberate dependencies;later ablation must test information gain per resource cost rather than reward more columns.

F13/F14/F15 directly address the earlier singleton collision:many otherwise ordinary attempts to many peers/services produce different source history from one ordinary connection. F18 adds a destination view when no individual source looks extreme. Those differences are hypotheses to validate against normal browsers,CDNs,updates,P2P and authorized scanners;they are not a promise to distinguish all attacks.

### Additional candidates:conditional,expensive or deferred

| ID / feature | Visibility and calculation | Reason to defer / expected cost |
| --- | --- | --- |
|O19 `matched_synack_delay_s`|Matched SYNACK timestamp minus initial SYN timestamp,seconds; absent unless both observed and association is valid. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Not application RTT; healthy path variation and retransmission policy must be defined. Small state machine; normally setup only. Shared attempt state;0-16 B additional timestamps.|
|O20 `matured_rst_refusal_fraction_10s`|Matched pre-establishment RST refusals divided by mature observed attempts; separate from timeout and successful response. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Not encrypted login failure; do not count every RST as refusal. Shares outcome tracking; one counter/fraction. Shared attempt table/counters.|
|O21 `responder_byte_fraction`|reverse_bytes/(forward_bytes+reverse_bytes) for nonzero total. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Deterministically redundant; test only if the chosen model benefits,not to inflate feature count. One final division. No independent state.|
|O22 `peer_attempt_gap_cv_60s`|Population stddev/mean of up to16 most recent inter-attempt gaps in trailing60s; require at least4 gaps and positive mean. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|IoT telemetry,keepalives and scheduled jobs are also periodic; no universal malicious periodicity threshold. O(1) append; O(16) stable recomputation/export in simple design. Approximately128-160 B/bounded peer key plus key/table overhead.|
|O23 `peak_packet_rate_100ms`|Maximum count/0.1s among ten aligned100ms sub-buckets inside trailing1s. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Legitimate transaction bursts compete; smaller windows increase update/output/timer cost. O(1) bucket update,ten-value max at export. 80 B/key counters plus rotation metadata.|
|O24 `destination_source_cardinality_10s`|Exact unique observed source IPs per destination over trailing10s. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Spoofed addresses are observations,not independent attack hosts; reverse NAT changes interpretation. Extra bounded membership update/packet. Separate shared membership capacity roughly64 B/key.|
|O25 `dns_query_name_length`|Decoded query-name length under one pinned wire-name/case/compression convention. Not available from DoH/DoT or hidden tunnel DNS; sometimes available from ordinary port53 DNS.|CDN/tracking names and DNSSEC traffic can be long; port53 alone is not proof of DNS. O(query bytes) bounds-checked DNS parsing. Small query buffer and bounded TCP reassembly if needed.|
|O26 `dns_query_name_entropy`|Shannon entropy under a declared alphabet/normalization over the decoded query name. Unavailable for encrypted DNS content.|Benign randomized names have high entropy too; not a standalone attack label. O(L+alphabet) counting plus logarithms/query. Alphabet histogram up to256 counters,shared scratch; names bounded by protocol.|
|O27 `dns_nxdomain_fraction_60s`|NXDOMAIN responses divided by matched complete responses over60s; missing responses are not NXDOMAIN. Not available from passive encrypted DNS.|Typos,search suffixes,misconfiguration and resolver outages create normal NXDOMAIN bursts. Bounded transaction lookup and counter updates. Approximately32-64 B/outstanding query plus host buckets,hard cap required.|
|O28 `visible_clienthello_category`|Only visible advertised ClientHello version/ALPN or other explicitly named fields; no inference of hidden negotiated protocol. Conditional: ECH/fragmentation hide parts; TLS1.3 negotiated ALPN/certificates are not generally passive plaintext.|Version/tool/library fingerprints may become environment shortcuts; no default fingerprint-based predictor. Bounded stream/handshake parsing; O(inspected bytes). Shared bounded reassembly,illustrative16-64 KiB/inspected flow plus parser state.|
|O29 `tls_record_length_moments`|Statistics of actual parsed outer TLS record lengths,not TCP segments or plaintext application sizes. Record framing may be visible; inner HTTP content remains hidden.|Often redundant with packet statistics; record splitting,coalescing,padding and protocol changes hurt generalization. Linear parsing/reassembly; final moments. Bounded stream state,typically more than simple packet counters.|
|O30 `observed_ttl_or_hoplimit`|Observed header values under a declared first/min/max policy; IPv4 TTL and IPv6 hop limit kept distinct. Available for observed outer TLS/DTLS/QUIC traffic where applicable; not inner tunnel traffic.|Low cost but strong device/testbed shortcut risk,as frozen UNSW root demonstrates; exclude from first recommendation. One header read/update per packet. 1-8 B/direction depending on representation.|
|O31 `arp_mapping_conflicts_60s`|Count observed same IPv4 address with conflicting sender MAC claims under a bounded neighbor/change policy. Visible at local L2 under ordinary TLS; not across routers/tunnels.|DHCP,failover,virtualization and MAC randomization are legitimate changes; mapping change is not cryptographic proof of attack. One bounded map update/ARP event. Roughly32-64 B/neighbor entry plus timer state.|
|O32 `HTTP_semantics_or_payload_ngrams`|Methods,status,request paths,uncompressed body lengths or bounded content distributions only under an explicitly plaintext-aware task. Not reliably available for passive HTTPS,SSH,DoH or end-to-end encrypted applications.|Outside the simple lightweight metadata detector; no ciphertext-to-plaintext or port-based substitute. Potentially O(input+decoded bytes); DPI/decompression must be capped. Often tens of KiB/flow or more; adversarial expansion needs independent caps.|

Exact formulas/dependencies,cost estimates and caveats for every candidate are in [CSV](feature-candidates.csv) and [JSON](feature-candidates.json). Some optional entries are feature families rather than one scalar;categorical encoding may also expand tensor width. The catalogue count is not a fixed model-input dimension. The recommended first packet interface need not retain payloads. Header validation and loss accounting remain mandatory even when only a small feature subset is requested. Do not expand the existing28 catalogue or change its formulas to fit this proposal.

## 4. CPU,RAM and bounded state

No new overhead was benchmarked. O(1) arithmetic does not mean zero cost,and hash-table O(1) is an average-case assumption. A practical design needs preallocated capacities,bounded probes,explicit admission failures,checked arithmetic and expiry work caps. A scanning attack can deliberately stress the same cardinality/attempt state useful for detecting it.

One **illustrative logical state budget**,not a measured allocation or process-RSS prediction:

| Shared component | Planning size | Logical payload |
| --- | --- | ---: |
| Active flow/window slots,keys and selected summaries |4096 ×256B|1,048,576B|
| Source metadata and10 time buckets |256 ×256B|65,536B|
| Destination counters/rotation |256 ×128B|32,768B|
| Exact source/destination-IP memberships |8192 ×64B|524,288B|
| Exact source/transport-service memberships |8192 ×48B|393,216B|
| TCP attempt/outcome table,shared F13/F16/F18 |8192 ×128B|1,048,576B|
| Total shared logical payload |Before unaccounted layout/allocator/reorder/pcap/output/runtime costs|**3,112,960B ≈2.97MiB**|

Validate layouts/capacities and a provisional≤4MiB extractor-state budget later;do not promise a total RAM number from this table. A provisional≤32MiB whole-process research goal may be reviewed after an actual laptop measurement,not treated as already achieved. No F16 state table is added twice. Optional60s per-peer cadence can add approximately128-160B per retained key;8192 such keys already approach another1-1.25MiB before keys/overhead. DNS/TLS stream reconstruction can dwarf these scalar states and is excluded from the first hypothesis.

At≤70% occupancy,an8192-slot membership table admits roughly5734 entries,not8192 guaranteed unique values. The caps are global,not per host. A bucket-membership bitmask can retain exact distinct membership across10 buckets;never add ten bucket-cardinalities and call the sum unique destinations. If later sketches are used,declare error/saturation semantics and validate their effect;approximate estimates must not be called exact.

With simple once-per-second scans,three8192-slot context tables require at most24,576 slot checks per second,plus bounded flow/host/destination expiry. Incremental expiry may later improve work,but is not needed as speculative infrastructure. A full-table scan on every packet is unacceptable. Long idle time jumps must expire all affected history;no stale counters after sleep/restart. Resource exhaustion marks dependent output unknown and increments counters;never cap a value silently and claim it is an exact small cardinality.

Expected CPU ranking:header reads/counters < running moments < cardinality/attempt association < sequence/frequency processing < TCP reassembly/DPI/decompression. Feature rates,concurrent identity count,parser format,log serialization and collection point can dominate. Measure the combined capture/extraction/preprocessing/inference/logging process later,on identical traffic and declared CPUs,not a classifier microbenchmark alone.

Future resource experiments should cover idle,normal interactive traffic,bursts,increasing active-key counts,fragmentation,reordering,loss and saturated capacities. Replay controlled files at several offered rates and report wall/CPU time,peak RSS,packets/s,p50/p95 feature/alert latency,state peaks,expiry cost and drop/abstention rates. High-rate live tests require separate authorized isolated scope;none was run here.

## 5. Lightweight approaches and papers

No model is selected. Simple transparent rate/cardinality rules,linear models,small trees,bounded ensembles and one-class methods are future comparators,not current implementations. Complex methods need a measured quality/resource benefit over the simplest eligible comparator. Alert persistence/suppression can reduce alert volume but adds delay and must not hide errors.

### P1. Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection (2018;NDSS)

Source:[paper](https://arxiv.org/abs/1802.09089). Review depth:Abstract and relevant full-text passages; author implementation README.

Approach:AfterImage streaming host/channel/socket statistics at five decay rates;115 inputs feed small autoencoder ensemble. Useful lesson:Incremental summaries and sender/channel context can distinguish the same SYN observation under normal versus scan/flood conditions.

Resource/validity caution:Multiple keys and decay states per packet; expected hash O(1) is not a hard memory/worst-case CPU bound. Include parser,feature extractor and runtime in measurements. Anomalous is not automatically malicious; clean grace training/calibration,device/workload drift and finite evaluation environments matter.

Implication:Borrow causal bounded summary/context ideas; do not select KitNET or115 features by default.

### P2. N-BaIoT: Network-based Detection of IoT Botnet Attacks Using Deep Autoencoders (2018;IEEE Pervasive Computing)

Source:[paper](https://arxiv.org/abs/1805.03409). Review depth:Abstract and full-text method/calibration/lab passages;canonical UCI dataset description.

Approach:115 behavioral snapshots;separate autoencoder per device,benign calibration and temporal voting. Useful lesson:Diverse normal operating modes and persistence matter; packet-only decisions can raise many false alerts.

Resource/validity caution:Per-device models/state and115 statistics cost more than a model file suggests; vote windows add latency. Canonical release is prepared features,not a verified raw-PCAP pair. Nine lab IoT devices,two botnet families; device-specific results do not establish laptop/campus/general-network transfer.

Implication:Study normal-mode calibration and alert persistence without adopting the architecture or dataset as a raw source.

### P3. DÏoT: A Federated Self-learning Anomaly Detection System for IoT (2019;IEEE ICDCS)

Source:[paper](https://arxiv.org/abs/1804.07474). Review depth:Abstract and full-text representation/adversary-assumption passages.

Approach:Device-type-specific packet-symbol sequences and GRU-based normal-behavior models,federated learning. Useful lesson:Peer/context/order can matter when single-packet values collide. Normal behavior is device/workload dependent.

Resource/validity caution:Sequence buffers,recurrent inference,device classification and federation add dependencies and operational state. Assumes initial clean benign behavior,device-type identification and trusted gateway; adaptation can be poisoned.

Implication:Context motivation only; no federation or recurrent runtime needed for this first laptop experiment.

### P4. Realtime Robust Malicious Traffic Detection via Frequency Domain Analysis (2021;ACM CCS)

Source:[paper](https://arxiv.org/abs/2106.14707). Review depth:Abstract and full-text implementation/evaluation passages.

Approach:Whisper transforms packet length,timestamp and protocol sequences into frequency features and clusters them. Useful lesson:Useful encrypted-traffic information may exist in temporal patterns without plaintext payload.

Resource/validity caution:Prototype uses DPDK,C/C++,Python/PyTorch,mlpack and parameter tooling. Sequence storage and transforms differ from scalar counters; throughput claims are hardware/setup-specific. Reported evasion/throughput results are not our laptop measurements or a guarantee against adaptive traffic.

Implication:Reserve cadence/sequence ablation for later only if cheap context leaves a demonstrated gap; no DPDK adoption.

### P5. Outside the Closed World: On Using Machine Learning for Network Intrusion Detection (2010;IEEE Symposium on Security and Privacy)

Source:[paper](https://www.computer.org/csdl/proceedings-article/sp/2010/05504793/12OmNA0dMRJ). Review depth:Publisher metadata and abstract only;full-text lookup returned no indexed passages and attempted old author PDF URL returned404.

Approach:Operational critique and guidelines for ML-based network anomaly detection. Useful lesson:Treat operational detection as an open-world problem,not a closed-table accuracy contest.

Resource/validity caution:No SENTINEL resource figure can be inferred from this source. We do not claim a full-text review of this paper. Base-rate arithmetic and the proposed split protocol below are our explicit engineering analysis.

Implication:Use narrow claims,fresh evaluation and realistic false-alert reporting.

### P6. Generating Network Intrusion Detection Dataset Based on Real and Encrypted Synthetic Attack Traffic (2021;Applied Sciences11(17),7868)

Source:[paper](https://www.mdpi.com/2076-3417/11/17/7868). Review depth:Full publisher text,especially sections4.3-4.9 and canonical release metadata.

Approach:HIKARI2021: real background plus synthetic HTTPS benign/bruteforce/probing;Zeek-based features and flow labels. Useful lesson:Encrypted-traffic labels must come from independent generation/endpoint evidence,not an imagined plaintext packet field.

Resource/validity caution:Raw files can be gigabytes;packet-to-prepared-label identity still needs an authoritative join or producer replay. Background had rule-identified XMRIGCC; remaining background is not universal proof of normality. Metadata omitted from the prepared CSV blocks a straightforward packet join.

Implication:Conditional encrypted challenge set;do not repeat the earlier full-download path before alignment is solved.

A maintained signature IDS can provide an operational comparison or independent alert channel,but its rules/labels are not ground truth by default,and its alerts must not be attributed to a newly proposed ML detector. No external sensor was installed or started in this task. Neither DPDK,eBPF,federation,a message broker nor a dashboard is needed to answer the present feature/data questions.

## 6. Raw packet datasets:access is not admission

Three evidence levels are separate:publisher description/file catalog;actual bounded raw/label reachability;and complete integrity/packet-to-label/group validation. Only the last supports training admission. A response prefix is not a complete capture. An observed SHA256 pins retrieved bytes;it is not a publisher signature or proof that two releases/mirrors are identical.

### D1. Kitsune Network Attack

**Labels and coverage:** UCI documents one0/1 label per packet,capture order. MitM labels mean traffic passed through MitM,not every packet contains malicious payload. Nine attack recordings,benign prefixes,recon/fuzzing/MitM/DoS/Mirai;commercial surveillance and IoT settings.

**Format,size,rights:** PCAP/PCAPng,packets truncated to200 bytes per source documentation. Mirai filename .pcap actually starts with PCAPng section magic. UCI advertised full ZIP17.7GB;author file list Mirai raw75075844B,labels2292409B. Canonical UCI release CC-BY-4.0;author-hosted alternative pins are observed bytes,not proven bit-identical to UCI.

**Actual access finding:** UCI page available;HEAD timed out and bounded GET ignored Range (HTTP200). Author public file metadata and single-file query download both work,HTTP206;full small label file acquired.

**Independence and IPv6:** Nine files are not nine independent devices or laboratories;benign-prefix/attack chronology and shared testbeds create shortcuts. Legacy SSL-renegotiation traffic does not establish coverage of modern TLS1.3 or QUIC attacks. Labelled malicious IPv6 not verified;no coverage claim.

**Recommendation:** Best first NEW small packet-label acquisition/engineering pilot. Not yet admitted training data: full packet count/index/integrity and independent groups are unverified. No final dataset commitment.

Sources:[1](https://archive.ics.uci.edu/dataset/516/kitsune+network+attack+dataset) · [2](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune/) · [3](https://github.com/ymirsky/Kitsune-py).

### D2. IoT-23

**Labels and coverage:** Original labelled Zeek connection logs with tuple,time,duration and detailed labels; strict packet/interval matching needed. 20 malware scenarios and3 benign-device captures;real malware,scanning,C2 and some floods.

**Format,size,rights:** Raw classic-PCAP plus Zeek logs. Canonical full archive21510801277B;individual files available and prior complete cached pairs preserved. Zenodo CC-BY-4.0;university notices also retained in earlier provenance.

**Actual access finding:** Canonical metadata and individual labelled-log prefix reachable now,HTTP206;do not repeat prior successful raw downloads.

**Independence and IPv6:** Earlier accepted collection93.67% malicious;97.33% of malicious windows from Muhstik;conservative malicious device grouping collapses independence. Old tests consumed. Prior Somfy cache has labelled normal IPv6;malicious IPv6 not established.

**Recommendation:** Reuse caches only for engineering/label-adapter checks or a clearly limited secondary study. Do not expand same source merely to gain rows or call a rebuilt representation a fresh test.

Sources:[1](https://www.stratosphereips.org/datasets-iot23) · [2](https://zenodo.org/records/4743746).

### D3. HIKARI-2021

**Labels and coverage:** Paper flow labels use tuples and generation/day evidence. Previously inspected prepared header lacks explicit start timestamp/protocol;UID is absent from packets. Real background,synthetic HTTPS benign traffic,bruteforce,XML brute force,probing and rule-identified XMRIGCC.

**Format,size,rights:** Ethernet classic-PCAP example verified;ground-truth ZIP contains six anonymized PCAPs,not a timestamped packet-label table. Original2021 example271079071B;ground-truth.zip97345155B;v1.4 release mixes2021/2022 and totalsabout27.4GB. CC-BY-4.0 canonical release.

**Actual access finding:** Zenodo API metadata and exact raw/header/ZIP-tail byte ranges work,HTTP206. Existing ZIP member/header findings reused.

**Independence and IPv6:** Multiple dates share lab/device/profile generators;anonymization and producer identity must be reconciled. Native labelled IPv6 attack support unverified.

**Recommendation:** Encrypted-traffic challenge candidate only after a documented raw-label map is recovered. Access success does not remove the earlier alignment blocker.

Sources:[1](https://zenodo.org/records/5199540) · [2](https://zenodo.org/records/6463389) · [3](https://www.mdpi.com/2076-3417/11/17/7868).

### D4. Corrected CICIDS2017

**Labels and coverage:** Corrected flow/scenario rules and original capture metadata,not universal packet-by-packet truth;some rules depend on measured traffic fields. Multiple weekdays,normal office-like activity,scans,DoS/bruteforce/web/bot behaviors;dated testbed.

**Format,size,rights:** Raw PCAP and corrected labelling/flow products if obtained. Multi-GB raw days;no small validated pair newly obtained. Release-specific attribution/terms and raw publisher access must be verified on acquisition.

**Actual access finding:** One bounded recheck of corrected endpoint stillHTTP503. Prior official raw download was a registration form. No submission or repeated loop.

**Independence and IPv6:** Days are not different networks;scenario schedules,IPs/ports/TTL and correction rules may be shortcuts. Labelled IPv6 attack support not verified.

**Recommendation:** Conditional independent-behavior source if official access is restored;not an immediate acquisition plan.

Sources:[1](https://github.com/GintsEngelen/CNS2022_Code) · [2](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/).

### D5. CICIoT2023

**Labels and coverage:** Scenario/attack folders and provided feature labels need exact victim/attacker/time/packet attribution before own-feature supervision. Publisher105 devices,33 attacks in7 families including floods,recon,web,bruteforce,spoofing,Mirai;catalog claims,not newly measured coverage.

**Format,size,rights:** Raw PCAP plus prepared CSV and supplementary collection/feature code. Large raw distribution;actual smallest suitable raw+label pair not verified here. CSV ZIP sizes are not raw PCAP sizes. Publisher release-specific use/citation terms must be pinned before acquisition.

**Actual access finding:** Official description available;current bounded download request returns HTML registration content,not a raw listing.

**Independence and IPv6:** 105 devices is not105 independent capture groups;split/merged shards of one experiment stay together. Native labelled malicious IPv6 not established by description.

**Recommendation:** Potential later attack-diversity source;not a basis for all-packets-in-folder labels or random-row evaluation.

Sources:[1](https://www.unb.ca/cic/datasets/iotdataset-2023.html) · [2](https://cicresearch.ca/IOTDataset/CIC_IOT_Dataset2023/).

### D6. AIT-LDSv2

**Labels and coverage:** Attack events and labelled host/application/DNS logs;raw PCAP-to-event attribution still required. Eight synthetic enterprise-like environments with multiple hosts/background and multi-step attacks;some steps have no visible network signal.

**Format,size,rights:** ZIP archives containing PCAP,logs and scenario metadata. Prior raw examples include Ethernet andLinux SLL;new research does not reject it merely because the frozen parser lacks SLL. Smallest listed archive russellmitchell.zip7132670599B;othersabout10-26.5GB. CC-BY-NC-SA-4.0 canonical metadata;respect noncommercial/share-alike terms.

**Actual access finding:** Canonical API and archive prefix reachable,HTTP206. Prior bounded archive/member evidence reused;no new multi-GB acquisition.

**Independence and IPv6:** Environment groups are promising but generator/template and attack-phase dependence must be audited. Labelled malicious IPv6 not verified.

**Recommendation:** Potential richer event-ground-truth source if packet alignment is proven. Format support is an engineering task,not a dataset-quality disqualifier;label correspondence remains the main gate.

Sources:[1](https://zenodo.org/records/5789064).

### D7. CTU-13

**Labels and coverage:** Detailed bidirectional NetFlows distinguish Botnet,Normal andBackground. Background is not a normal label. 13 botnet scenarios,older but useful behaviors.

**Format,size,rights:** Publisher explicitly withholds complete raw background/normal/botnet PCAPs for privacy;public raw PCAP is botnet-only. Publisher advertises1.9GB bundled release;not downloaded. Confirm individual scenario notices if used.

**Actual access finding:** Publisher documentation reachable;complete mixed raw traffic is explicitly unavailable,not a transient download error.

**Independence and IPv6:** Scenario/device overlaps and missing mixed raw background limit context reproduction. No malicious IPv6 support verified.

**Recommendation:** Unsuitable as the primary raw two-class source. Optional positive-only behavior check;never reconstruct raw context from NetFlow or label Background benign.

Sources:[1](https://www.stratosphereips.org/datasets-ctu13).

### D8. N-BaIoT prepared release

**Labels and coverage:** Benign/malware prepared feature files organized bydevice/attack. Nine commercial IoT devices,two botnets.

**Format,size,rights:** Canonical files are115-feature CSV/archive products;no paired raw PCAP was verified in this release. UCI advertises1.7GB prepared archive. CC-BY-4.0.

**Actual access finding:** Canonical page/list/license verified;no large prepared download needed.

**Independence and IPv6:** Per-device train/test assumptions differ from a general laptop sensor. Raw IPv6 attack evidence not verified.

**Recommendation:** Methodology reference,not a source for regenerating our independently defined packet features.

Sources:[1](https://archive.ics.uci.edu/dataset/442/detection+of+iot+botnet+attacks+n+baiot).

### Concrete Kitsune access finding

The public UCI archive HEAD attempt timed out;bounded GET returnedHTTP200 without honoring Range,so it was closed after65,537 bytes. The original kitsune.ml domain failed DNS. These are observed limitations of those access routes,not proof the dataset vanished. The public author-owned Kaggle file-list API works. An initial filename-in-path API route returned404;the correct single-file query route succeeded for BOTH files:

`https://www.kaggle.com/api/v1/datasets/download/ymirsky/network-attack-dataset-kitsune?fileName=Mirai+Botnet%2FMirai_pcap.pcap&raw=true`

`https://www.kaggle.com/api/v1/datasets/download/ymirsky/network-attack-dataset-kitsune?fileName=Mirai+Botnet%2Fmirai_labels.csv&raw=true`

HTTP206 ranges report75,075,844 and2,292,409 total bytes. The raw prefix begins with PCAPng magic `0a0d0d0a`,section length52,little-endian byte-order marker and version1.0,despite its .pcap filename. No full raw capture was downloaded or parsed. Future code must support the actual container;do not reject PCAPng simply because the frozen offline reader deliberately whitelists classic PCAP,and do not relabel file extensions as conversion.

The complete small label file is kept outside Git. SHA256 `190d5cc70c35e11000f98f5e508d0d5e50eed82c0ea3acd1abefda8d18a95817`. Its764,137 labels contain121,621 zeros and642,516 ones,with the sole change at zero-based index121,621. These are **packet-label counts,not newly extracted rows or detection results**. The chronology itself is a major shortcut risk. A contiguous attack-phase label is not proof that every labelled frame contains malicious application semantics. Preserve the source-defined attack-associated/exposure target and reconcile it explicitly before mixing with tuple/interval labels from another dataset. No timestamp/index/capture ID may become a predictor. Full PCAP packet-count/index equality,original interface ordering,truncation coverage and cross-distribution byte equivalence remain unverified;this pair is not yet training-admitted.

For a packet-index label source,assign original ordinal before filtering unsupported packets or reordering by event time. PCAPng section/interface blocks are not packets. Any parser skip,conversion,duplicate removal or corrupt record can shift a naive join. Trace all admissions/exclusions to original packet ordinal and stop if identity cannot be established. Source ordinals remain provenance,not model inputs.

### HIKARI recheck did not solve its old blocker

We deliberately reused the existing ZIP member inventory and prepared CSV header. The97,345,155-byte archive named ground-truth.zip contains six anonymized captures,not a ready packet-label table. Header/UID/tuple presence cannot establish exact matching without timestamps/protocol/producer provenance. A successful271,079,071-byte raw file range does not remove that problem. The1.4.0 release mixes2021 and2022 files;pin versions rather than silently merging them. We did not download the97MB ZIP or a full HIKARI capture again.

### Recommended acquisition strategy

1. Use one small Kitsune pair as a **construction pilot only**,with a complete-capture budget under128MiB plus labels under3MiB. It has been inspected here and should not become the final untouched evaluation simply by renaming it. A later acquisition task must verify complete size/hash,packet-count/label-index equality,timestamps/clock domains,all packet rejection counts,and source-defined label semantics. Do not download the17.7GB UCI archive or huge prepared feature matrices merely to access raw packets.
2. Before expanding,inventory all available recordings/devices/roles and class support. Seek a different attack mechanism AND independently documented normal operating sessions. Multiple shards,rotations,anonymized copies or repeated malware on the same device stay one leakage component. Existing IoT-23 caches can help engineering without implying new evaluation independence.
3. Only if useful fresh groups are actually reachable,add a targeted second source. Corrected CIC remains blocked;HIKARI/AIT need a packet-label/event join first;CICIoT2023 needs official access and precise scenario attribution. Put each attempt under a small byte/time budget and a fixed number of source gates. Do not return to the old cycle of acquiring more scan packets.
4. If three-way independent class support cannot be established,report training blocked and move to a small separately authorized isolated lab plan. Capture varied normal modes (browser,downloads,updates,DNS,video,idle,startup,failed connections,local services),and controlled benign-safe scan/connection/flood-like scenarios on different days/clients/targets. Record actor/target,times,event outcomes,server logs and capture point. No live malware,public targets or uncontrolled attack traffic is needed. This task did not create the lab or generate packets.
5. Maintain a separate IPv6 evidence track. Packet extraction can be designed for both versions,but labelled malicious IPv6 was not verified from these sources. Use a credible declared IPv4 research baseline first if needed;retain IPv6 observations as unvalidated rather than calling them normal. A later isolated dual-stack collection is preferable to fabricating IPv6 accuracy.

## 7. Labelling,grouping and a credible future evaluation

Choose the actual supervised question before generating rows:attack-associated packet/flow/window versus successful compromise are different targets. Use original packet ordinals for D1,or pinned tuple+time+connection intervals for D2. For scenario/event sources,require independent actor/target/time evidence and join ambiguity checks;file names alone are not packet labels. For an aggregate containing different labels,predeclare an appropriate attack-presence target or quarantine policy with coverage reporting;do not silently majority-vote,erase inconvenient normal observations or conflate control traffic with successful exploitation.

Host context must be generated from the complete observed traffic scope,not only flows whose labels survived filtering. Keep traffic-presence state separate from supervisory eligibility. If uncertain/missing records prevent trustworthy context,mark it incomplete;do not substitute a short clean subset as if it were a whole host history. Actual loss may invalidate related rows/histories;intentional protocol exclusions must be tracked with the declared support profile and not automatically poison unrelated traffic indefinitely. None of these quality refinements was implemented here.

Later freeze disjoint recording/device/episode/derivative components for training,validation and an untouched test,with both-class support reported per component. If device identities are undocumented,do not invent independence from filenames or IPs. A within-testbed leave-session-out experiment may be reported under that limited claim when justified;it is not new-device/network generalization. At present no new valid three-way split or training-ready collection is claimed.

Use training only for fitted scaling,encoding,sampling or imputation. Choose thresholds/features/model on validation only under a small preregistered budget. Keep the test out of tuning,including feature-window choices. Reset state and account for warm-up across split boundaries;never borrow prior-session context into a test. Preserve a test-use ledger. Prior SENTINEL consumed tests stay consumed even if the input representation changes.

Inspect duplicate captures/derivatives separately from duplicate feature vectors. Stable patterns can occur independently and be genuinely ambiguous;do not merge every independent capture solely because both contain the same SYN vector. Predeclare any training-only repeated-pattern weighting and report unweighted natural-prevalence test results too. Fix sampling deterministically by group/class if a future row cap is necessary;do not let one long capture dominate a chronological first-N cap.

Future quality reporting should include malicious precision/recall,macro-F1,PR-AUC,confusion matrices,per-attack/device/session/source support,FPR,abstentions,admission coverage and alert latency. Also report false alerts/hour or per observed normal activity at natural class priors. Hypothetically,0.1% FPR over1,000,000 legitimate decisions/day still means1,000 false-positive decisions/day before suppression;this arithmetic is not a measured SENTINEL outcome. Packet-level FPR,flow-window FPR and episode-level alert rates are not interchangeable. Tune any persistence/suppression only on validation and report the added latency/missed episodes.

Threshold/rate heuristics,supervised compact models and normal-only anomaly models are possible future comparators. No final model or universal90%/5% live target is selected here. The old research gate cannot be silently reused as operational suitability. A detector may abstain on unsupported or degraded input;its accepted-only quality must be accompanied by the amount of traffic it declined.

## 8. Proposed next steps and stop conditions

**Next authorized task should be a data/contract validation pilot,not model training.** Confirm the complete small Kitsune pair/labels and independent-group inventory;finalize which threat/observation profile is supportable. Freeze formulas,direction,windows,missingness,quality and state caps only after that evidence. Then request a separately scoped extractor prototype and synthetic/replay parity tests. Do not modify the preserved college engine or infer new fields by substituting old names.

Only after shared offline/live formula and provenance gates pass should a separate future experiment train a few bounded comparator families,select on validation and evaluate fresh grouped data. No need for eBPF,advanced compression,dual models,complex infrastructure or a deep network to validate whether useful features and credible labels exist.

Stop and report a concrete blocker if:the raw/label packet count does not match;labels lack identity/time semantics;all independent malicious groups collapse;new normal modes are absent;capture loss/fragment/truncation removes the target attack;context capacity systematically fails;or intended encrypted attacks are observationally indistinguishable. Do not hide failures with a random split,constant padding,larger data download or unsupported success claim.

## 9. Scope,artifacts and preservation

This branch contains documentation,research catalogues,source/access receipts and validation metadata only. All prior code,models,inference artifacts,benchmarks,raw caches and original branches are preserved. Root AGENTS receives only an experimental-scope preface;the old instructions remain byte-for-byte as historical project context. Preservation checks found251 other original tracked files byte-identical. Existing preserved Release capture regressions passed14/14 andnative inference units1/1;these are smoke checks of unchanged software,not new feature or detection validation. Research helpers and the small raw-label file remain outside Git. No feature/data construction or training script was added to the project.

[Feature CSV](feature-candidates.csv) · [feature JSON](feature-candidates.json) · [attack matrix](attack-feature-matrix.csv) · [papers](papers.json) · [dataset comparison](datasets.json) · [actual access evidence](data-access.json) · [staged research gates](PLAN.md) · [verification/preservation](verification.json) · [source index](sources.json).

## Sources

- **M1** [MITRE ATT&CK Network Service Discovery T1046](https://attack.mitre.org/techniques/T1046/).
- **M2** [MITRE ATT&CK Brute Force T1110](https://attack.mitre.org/techniques/T1110/).
- **M3** [MITRE ATT&CK Network Denial of Service T1498](https://attack.mitre.org/techniques/T1498/).
- **T1** [Zeek encrypted HTTPS/TLS observation limits](https://docs.zeek.org/en/current/reference/logs/ssl.html).
- **T2** [RFC9293 TCP semantics and sequence/handshake rules](https://www.rfc-editor.org/rfc/rfc9293.html).
- **L1** [Prior own28 collection,collision,bias and blocked-split evidence](../../revised/DATASET_EXPANSION.md).
- **L2** [Prior source acquisition findings](../../revised/RAW_DATASET_SELECTION.md),[final bounded data attempt](../../revised/FINAL_PUBLIC_DATA_ATTEMPT.md),and [behavioural-feature proposal](../../revised/BEHAVIORAL_FEATURE_PROPOSAL.md).
- **L3** [Frozen UNSW live-compatibility audit](../../ml-research/LIVE_COMPATIBILITY_AUDIT.md).
- **L4** [Frozen native inference/resource report](../../ml-research/NATIVE_INFERENCE_RESULTS.md).
- **L5** [Preserved direct/distilled MLP results and failed promotion](../../ml-research/NEURAL_RESULTS.md).

Paper P1-P6 and dataset D1-D8 links appear in their respective sections and machine-readable catalogues. Source availability was checked for this research date;access can change. Failed routes,partial inspections,unverified licence/label details and primary-versus-secondary evidence are deliberately retained. No paper’s accuracy/throughput result is claimed as an experimental SENTINEL measurement.
