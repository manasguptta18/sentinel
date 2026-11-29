# Live compatibility audit: frozen UNSW tree versus SENTINEL capture

29 November2026 (Asia/Kolkata). Base GitHub commit `f6e9b8b22404c48cb872e196f7e91e8aa0bf8e1f`; branch `research/ml-first-compression`. Documentation-only work. The179-node model, probability threshold0.6, learned preprocessing, native inference code and existing28-feature capture engine remain unchanged. Previous results/branches and the original Git bundle are preserved. No training, collection, packet transmission or consumed-test use occurred.

## Decision in simple English

**The fast C++ classifier is ready for compatible feature rows, but our packet engine does not currently produce those UNSW rows. Connecting their CSV streams would produce an unvalidated detector.** Having packet headers is not proof that training features can be reproduced. The dominant obstacles are original flow boundaries/direction, six connection-history counters, Argus-specific state/timing conventions and three plaintext HTTP-dependent fields. Buying more CPU cannot recover encrypted HTTP contents.

No full-domain field is certified as a drop-in original UNSW feature by this audit, and no paired original-PCAP/published-prepared-row numerical experiment was performed. That is a compatibility finding, not a claim that simple packet counts are impossible to implement. Protocol mapping is unambiguous for the supported TCP/UDP subset, but the raw input type/export and full protocol domain still differ.

| Group | Inputs | Interpretation |
| --- | ---: | --- |
| Reusable arithmetic/encoding building blocks |8|dur,spkts,dpkts,sbytes,dbytes,smean,dmean,proto; reusable mechanisms, not8 certified original fields|
| New header/timing/state handling |9|sttl,dload,sinpkt,dinpkt,sjit,tcprtt,synack,ct_state_ttl,state|
| Application semantics |4|trans_depth,response_body_len,ct_flw_http_mthd,service; the first3 cannot be recovered reliably from passive encrypted HTTP; service is conditional|
| Cross-record context |6|ct_srv_src,ct_srv_dst,ct_src_ltm,ct_src_dport_ltm,ct_dst_sport_ltm,ct_dst_src_ltm|

**Recommended route:** preserve the frozen UNSW model as the verified research baseline. If the immediate priority is working live security alerts, the shortest credible engineering path is one maintained passive IDS sensor (for example Suricata) and its existing JSON alerts, not rebuilding Argus+Bro+the custom dataset scripts. This is an optional, separately scoped product path; its alerts must be attributed to that sensor, never advertised as our tree predictions. If SENTINEL must perform its own ML detection, use the existing native28-feature schema for a separately authorized new training/evaluation task with matching live/offline extraction. That task has not begun. Attempt frozen-model deployment only if a time-limited reference compatibility gate below succeeds.

## What the original sources establish

UNSW states that the dataset combines Argus, Bro-IDS and12 custom algorithms [S1]. The canonical author thesis gives the actual Argus field-export list, Bro CONN/HTTP/FTP matching and additional-feature pseudocode [S3, printed pp95-104]. It does not provide a complete versioned sensor configuration, connection-timeout/record aggregation contract, executable joins or prepared-row-to-PCAP identity in the material reviewed. The dictionary witness [S2] supplies meanings/units, not all formulas. We recovered the canonical4,834,335-byte thesis document with SHA256 `667304ac97914003a28fb0f21052991a2ed34acab3cd84db65b6db907731394f`; it remains outside Git. The old publisher thesis URL no longer returned the PDF.

The ra3.0.8.2 manual [S4] is a useful older upstream reference, **not proof that this exact version/configuration produced our prepared tables**. Current Zeek9.0.1 documentation [S5-S7] explains application semantics and modern limitations, **not automatic parity with the original Bro deployment**. Exact byte layer, rate arithmetic, jitter normalization, singleton/absence rules and joins remain blockers until a trustworthy reference is recovered. No substitute extraction code from an unrelated repository is treated as original.

## Cross-cutting mismatches

1. **Records:** C++ keys observations by canonical tuple and an epoch-aligned1-second tumbling window, with100ms default lateness [C2]. UNSW inputs describe exporter flow records and additional joins. A long TCP connection can become many C++ rows. Simply extending the window or dividing span_ms by1000 cannot recover original active/idle timeouts, status records or completed-connection membership. Raw-record feature availability often occurs at close/timeout, not within one packet or one second; live alert latency includes that wait.
2. **Direction:** A/B are lexicographically sorted endpoint-address/port values [C1]. UNSW source/destination are the exporter-record orientation. Neither is the Linux ingress/egress flag. Source may be the initiator, but a first-observed midstream packet does not prove initiation. An adapter needs explicit orientation and policies for missing SYN, retransmissions, NAT and tuple reuse.
3. **Units and precision:** seconds for dur; dictionary milliseconds for sinpkt/dinpkt/sjit; bits/s for dload; bytes for packet/transaction means; uncompressed HTTP bytes for response_body_len. TCP setup fields need reference unit verification. The existing engine rounds its exported features to float32 BEFORE any external scaling [C2]; the frozen inference pipeline expects original raw values, scales in float64 and only then performs its original tree-input float32 conversion. Double rounding and unit conversion can change split decisions. The live adapter converts microsecond pcap timestamps to stored nanoseconds; a nanosecond container does not imply nanosecond measurement precision. Preserve the existing engine, but do not reuse its CSV as an exact original-value interface.
4. **Hidden dependencies:** dttl is needed for ct_state_ttl; ackdat/three timestamps and TCP sequence/ACK numbers for tcprtt; endpoints/ports/service/history for context. These are not extra trained predictors but necessary extractor metadata. They need bounded state and must not become identity/label inputs to the model.
5. **Capture scope and loss:** The existing live inspector captures both directions on one explicitly authorized Ethernet interface, with no promiscuous mode, snapshot256 bytes,1MiB pcap buffer and bounded run limits [C5]. It is not a continuous IDS daemon/alert engine. It cannot see all other LAN hosts from an ordinary switched laptop port. Both-direction support is not proof of both-direction visibility. Snapshot truncation can preserve trustworthy IP lengths yet makes full HTTP stream reconstruction impossible. User-reported1183/2377 truncated packets with zero header errors therefore support header analysis, not complete HTTP content [historical laptop record]. Upstream loss remains unknown even with zero pcap drops. A complete own-schema window is not necessarily a complete original Argus record or a model-ready observation; the standalone CSV classifier does not itself enforce network capture eligibility.
6. **Protocol population:** Current decoding supports direct TCP/UDP over IPv4/IPv6, with bounded extension traversal and explicit fragment/link/protocol exclusions [C3]. The model uses icmp,igmp,mobile,sun-nd,swipe and udp indicators. Missing those protocol records also changes100-record context for later TCP/UDP flows. Exclusions remain honest inspection exclusions; they cannot silently be treated as normal labels or ignored while claiming full UNSW coverage.
7. **Observation position:** GRO/LRO/TSO, retransmissions, capture duplicates, snaplen, timestamps, local versus mirrored interface, VLAN domain and packet loss change packet counts/timing/bytes. No offload or network settings were changed here. Future reference tests must declare the observation point and cannot claim wire equivalence from an endpoint capture by default.

## Per-feature audit

All costs below are **engineering estimates, not measured CPU percentages, cycles, memory benchmarks or guarantees**. B means logical scalar payload before padding/map/allocator overhead. Shared state is not added once for each feature. Encryption statements refer to passive observation of outer IP/TCP/UDP traffic with adequate headers; a VPN/IPsec tunnel hides its inner traffic. TLS does not hide outer lengths/timing, but that does not make their original UNSW statistics compatible.

### 1. `dur`

**Meaning and units:** Total duration of the original exported flow record. Unit: seconds.

**Existing engine:** span_ms = (last_ns-first_ns)/1e6 inside an epoch-aligned 1-second window. **Original compatibility:** No: milliseconds versus seconds, tumbling window versus exporter record, float32 export before scaling.

**Additional work:** Match original record boundaries/start-stop/timeout policy and precision; seconds conversion alone is insufficient.

**Encrypted traffic:** Yes for observed TLS transport record timing; inner VPN flows are hidden.

**Expected additional cost:** Low: two timestamp comparisons per packet, one subtraction/division at finalization. State: 16 B/flow for first/last timestamps, shared; lifecycle metadata extra.

Evidence: S2,S3 pp95-97,S4,C2,C4.

### 2. `spkts`

**Meaning and units:** Packets sent in original source-to-destination orientation. Unit: packets.

**Existing engine:** packets_a counts source==canonical lexicographic endpoint A. **Original compatibility:** No: A is not necessarily the recorded source, and the one-second record boundary differs.

**Additional work:** Preserve original originator/direction policy, full record packet membership, retransmission/duplicate policy.

**Encrypted traffic:** Yes for outer TCP/UDP packets with complete observation; not proof of application requests.

**Expected additional cost:** Low: one checked counter increment per source packet. State: 8 B/flow counter; shared orientation/state required.

Evidence: S2,S3 p97,C1,C2,C4.

### 3. `dpkts`

**Meaning and units:** Packets in the reverse of the recorded source direction. Unit: packets.

**Existing engine:** packets_b = total-packets_a per window. **Original compatibility:** No: same orientation/segmentation mismatch as spkts.

**Additional work:** As spkts; retain two-direction coverage and never assume missing reverse traffic means zero.

**Encrypted traffic:** Yes for visible outer transport, if both directions observed.

**Expected additional cost:** Low: one checked counter increment per reverse packet. State: 8 B/flow counter, or total-minus-source when record contract matches.

Evidence: S2,S3 p97,C1,C2,C4.

### 4. `sbytes`

**Meaning and units:** Original source-to-destination transaction byte total. Unit: bytes; exact accounting layer must be pinned.

**Existing engine:** ip_bytes_a sums IPv4 total_length or IPv6 40+payload_length, including headers/extensions. **Original compatibility:** Unverified: dictionary/ra say transaction bytes, not a guarantee of this IP-byte convention; orientation and boundaries also differ.

**Additional work:** Pin Argus sensor version/link-layer/accounting configuration and handle retransmissions, padding and offload exactly; do not substitute payload bytes.

**Encrypted traffic:** Yes for outer on-wire lengths, including encrypted payload; cannot reveal inner/decrypted byte totals.

**Expected additional cost:** Low: one checked integer addition per source packet once the byte definition is known. State: 8 B/flow sum, shared counts/lifecycle.

Evidence: S2,S3 pp95-97,S4,C1,C2,C3.

### 5. `dbytes`

**Meaning and units:** Reverse-direction transaction byte total. Unit: bytes; exact accounting layer must be pinned.

**Existing engine:** ip_bytes_b sums IP-layer lengths. **Original compatibility:** Unverified for byte layer; no match of orientation/record boundaries.

**Additional work:** Same byte-accounting/reference validation as sbytes.

**Encrypted traffic:** Yes for visible outer packet lengths, not plaintext byte totals.

**Expected additional cost:** Low: one checked integer addition per reverse packet. State: 8 B/flow sum, shared.

Evidence: S2,S3 pp95-97,S4,C2,C3.

### 6. `sttl`

**Meaning and units:** Source-direction IP time-to-live selected by the original exporter. Unit: integer IPv4 TTL; exporter flow selection policy unresolved.

**Existing engine:** IPv4 TTL and IPv6 hop limit are in captured headers, but neither is retained in NormalizedPacket or exported. **Original compatibility:** No implementation; first/min/max/last TTL is not specified by a column name.

**Additional work:** Retain observed TTL, preserve original per-record selection policy and orientation; also dttl as a hidden dependency for ct_state_ttl.

**Encrypted traffic:** Yes for outer IP under TLS; IPv6 hop limit is observable but is not certified training-equivalent.

**Expected additional cost:** Very low: one header read and update/selection per relevant packet. State: 1-8 B/flow per direction depending on policy/alignment; shared with ct_state_ttl.

Evidence: S2,S3 pp97,101,S4,C1,C3.

### 7. `dload`

**Meaning and units:** Original destination-direction load. Unit: bits/second.

**Existing engine:** Directional IP-byte sums exist; per-direction active spans and load exporter do not. **Original compatibility:** Unverified: 8*dbytes/dur is only a possible estimator, not an established Argus/prepared formula.

**Additional work:** Recover reference rate denominator, direction-specific duration, first-packet treatment, zero-duration and output precision.

**Encrypted traffic:** Yes from observed outer lengths/timing under TLS, if the original rate contract is known.

**Expected additional cost:** Low: timestamp/byte bookkeeping; division at record finalization. State: 0-24 B/flow beyond shared counters, depending on directional times/endpoint-packet treatment.

Evidence: S2,S3 pp95,97,S4,C2,C4.

### 8. `sinpkt`

**Meaning and units:** Original source-direction inter-packet arrival-time statistic. Unit: milliseconds.

**Existing engine:** mean_gap_ms is (last-first)/(n-1) across BOTH directions in each window. **Original compatibility:** No: wrong directional population and record boundaries; Argus active/idle/statistical selection also needs verification.

**Additional work:** Track ordered source timestamps only; reproduce the exact ra sintpkt variant, singleton behavior and precision.

**Encrypted traffic:** Yes for visible transport timing; precision, drops and reordering still matter.

**Expected additional cost:** Low: timestamp delta and running sufficient statistics per source packet. State: 16-24 B/flow for directional time/accumulator; count can be shared.

Evidence: S2,S3 p98,S4,C2,C4.

### 9. `dinpkt`

**Meaning and units:** Original reverse-direction inter-packet arrival-time statistic. Unit: milliseconds.

**Existing engine:** Only combined-direction gap statistics exist. **Original compatibility:** No: same population/exporter-policy problem as sinpkt.

**Additional work:** Track reverse direction separately, with original record/active-idle/zero rules.

**Encrypted traffic:** Yes for outer timing, subject to visibility/loss.

**Expected additional cost:** Low: constant work per reverse packet. State: 16-24 B/flow, shared directional count.

Evidence: S2,S3 p98,S4,C2,C4.

### 10. `sjit`

**Meaning and units:** Original source jitter statistic, exported by Argus. Unit: milliseconds in dictionary and ra manual; exact prepared conversion not packet-verified.

**Existing engine:** gap_stddev_ms is population standard deviation of all adjacent bidirectional-window gaps. **Original compatibility:** No: not a source-only Argus jitter implementation; active/idle variants and denominator must be established.

**Additional work:** Pin the actual Argus jitter field/algorithm and state enablement; no assumed equivalence to generic standard deviation or RFC3550 RTP jitter.

**Encrypted traffic:** Yes from timing metadata; TLS does not hide arrival times, but observations may be biased by offload/loss.

**Expected additional cost:** Low-to-medium: constant numeric updates per packet; possibly separate active/idle statistics. State: Planning range 24-80 B/flow for required directional moments/timestamps; exact algorithm unresolved.

Evidence: S2,S3 p98,S4,C4.

### 11. `tcprtt`

**Meaning and units:** TCP connection-setup elapsed interval: synack + ackdat. It is not average application RTT. Unit: setup time; seconds expected from exporter, but original numeric timebase must be verified.

**Existing engine:** Optional TCP flag COUNTS only, no sequence/acknowledgment values or handshake tracker. **Original compatibility:** No: flags alone cannot pair SYN/SYN-ACK/final ACK under retransmission or midstream start.

**Additional work:** Correlate sequence/ack numbers and three handshake timestamps; reproduce original missing/non-TCP/simultaneous-open rules and units. ackdat is an internal dependency even though not a model input.

**Encrypted traffic:** Yes for ordinary TLS-over-TCP setup; no TCP setup exists for QUIC/UDP, and inner tunnel TCP is hidden.

**Expected additional cost:** Low-to-medium: small TCP state machine; normally bookkeeping only during setup. State: Shared handshake budget roughly 32-64 B/active TCP flow for times, seq/ack and flags; not additive with synack/state.

Evidence: S2,S3 p98,S4,C1,C3,C4.

### 12. `synack`

**Meaning and units:** Elapsed time between the selected SYN and matching SYN-ACK; not a boolean flag. Unit: setup time, expected seconds; exact exporter unit/rounding needs reference check.

**Existing engine:** SYN/ACK bit totals exist but timestamp/sequence association does not. **Original compatibility:** No. Matching a SYN count to an ACK count is not this measurement.

**Additional work:** Same shared handshake tracker as tcprtt; verify retransmission selection and absence policy.

**Encrypted traffic:** Yes for TLS-over-TCP with complete handshake capture; not QUIC or hidden inner TCP.

**Expected additional cost:** Low-to-medium: shared constant-state handshake work. State: 0-16 B incremental if shared handshake state already exists.

Evidence: S2,S3 p98,S4,C1,C3,C4.

### 13. `smean`

**Meaning and units:** Mean packet size transmitted by the original source; dictionary/Argus alias smeansz. Unit: bytes; prepared field is integer-valued.

**Existing engine:** Directional IP sums/counts provide an arithmetic starting point; mean_ip_bytes is BOTH directions. **Original compatibility:** Unverified: accounting layer, packet population, zero case and integer rounding must match the original exporter.

**Additional work:** After byte/direction/record compatibility, reproduce exact mean/rounding; do not simply relabel mean_ip_bytes.

**Encrypted traffic:** Yes for outer packet sizes; this is not mean plaintext payload size.

**Expected additional cost:** Very low: one final division and matching rounding policy. State: No independent state beyond source sum/count.

Evidence: S2,S3 p97,S4,C2,C4.

### 14. `dmean`

**Meaning and units:** Mean reverse-direction packet size; alias dmeansz. Unit: bytes; prepared field is integer-valued.

**Existing engine:** Reverse sums/counts available per canonical window. **Original compatibility:** Unverified for same reasons as smean.

**Additional work:** Use compatible reverse sum/count and original zero/rounding semantics.

**Encrypted traffic:** Yes for outer packet sizes, if observed.

**Expected additional cost:** Very low: one final division/rounding. State: No independent state beyond reverse sum/count.

Evidence: S2,S3 p97,S4,C2,C4.

### 15. `trans_depth`

**Meaning and units:** Pipelined depth of an HTTP request/response transaction within its connection. Unit: transaction depth count, not TCP packet count.

**Existing engine:** No payload retention, stream reassembly, HTTP parser or Argus/Bro transaction join. **Original compatibility:** No; TCP flags and ports cannot determine this.

**Additional work:** Reassemble sufficient plaintext HTTP stream, track transaction association and match Bro-to-flow reduction/join; single-value reduction of multiple HTTP rows is unresolved.

**Encrypted traffic:** No reliable passive value for HTTPS/HTTP2-over-TLS/HTTP3; plaintext HTTP requires complete sufficient application data.

**Expected additional cost:** High/variable relative to counters: stream reassembly and HTTP parsing, proportional to inspected bytes/transactions. State: 8 B counter plus SHARED bounded stream/HTTP state; illustrative cap64 KiB per inspected flow, not an exact requirement.

Evidence: S2,S3 pp95-97,S5,S6,C1,C3,C5.

### 16. `response_body_len`

**Meaning and units:** Actual UNCOMPRESSED HTTP response content length; dictionary alias res_bdy_len. Unit: uncompressed application bytes, not dbytes or encrypted record length.

**Existing engine:** No application parser/decompression; raw payload discarded after decoding. **Original compatibility:** No; IP-byte sums, Content-Length alone, or TLS record lengths are not a universal substitute.

**Additional work:** Match HTTP framing, response association, content decoding and original record join; bound reassembly/decompression and abstain on exhaustion.

**Encrypted traffic:** No for passive HTTPS without separately authorized endpoint plaintext/keys. Ciphertext lengths cannot uniquely recover uncompressed content.

**Expected additional cost:** High/variable: linear in input and potentially decompressed bytes, requiring explicit CPU/output-byte caps. State: 8 B length counter plus shared reassembly and decoder state; e.g. a DEFLATE history can add32 KiB, not a whole-process estimate.

Evidence: S2,S3 p97,S5,S6,C1,C5.

### 17. `ct_srv_src`

**Meaning and units:** Connections sharing recorded source address and recognized service in the original 100-record context. Unit: count over 100 connections, not packets or one second.

**Existing engine:** No completed-flow history or service classifier. **Original compatibility:** No: key ingredients, order, inclusivity, batching/reset and causality are not certified.

**Additional work:** Match the authoritative original context order and service/orientation definitions before implementing a bounded history.

**Encrypted traffic:** Conditional: IP context observable under TLS, exact service is not guaranteed.

**Expected additional cost:** Simple bound: scan up to100 history entries at record emission; hash counts are an optional optimization, not required initially. State: Shared100-entry ring; no full payload. One extra count scalar or query result. See budget below.

Evidence: S2,S3 pp99,102-103,C1,C2,C4.

### 18. `ct_state_ttl`

**Meaning and units:** Dataset-specific state/TTL rule code 0..6 per thesis Algorithm3.3, not a rolling traffic-volume counter. Unit: integer rule code; predicates below.

**Existing engine:** No TTL retention or Argus state semantics; flag counts are insufficient. **Original compatibility:** Rule predicates documented; implementation/prepared-row parity not established. Needs dttl although dttl is not one of the27 model inputs.

**Additional work:** Retain both TTL directions and reproduce state assignment, then apply the documented ordered rules; establish absence policy and IPv4 scope.

**Encrypted traffic:** Yes for observable outer IPv4 TTL+transport state; IPv6 hop-limit substitution is NOT validated.

**Expected additional cost:** Very low after dependencies: at most six fixed predicates once per original record. State: No history; result can be1 byte before numeric export; shares TTL and state storage.

Evidence: S2,S3 p101 Algorithm3.3,S4,C1,C3.

### 19. `ct_src_dport_ltm`

**Meaning and units:** Connections sharing recorded source IP and destination port in the original last-time-ordered 100-record context. Unit: connections per100-record context.

**Existing engine:** IP/ports are packet metadata, but are not retained as a completed-flow history. **Original compatibility:** No: one-second canonical aggregation is not this ordered context.

**Additional work:** Preserve ordered source/destination roles, ports, context record identity, last-time tie/reset policy and no-future-data rule.

**Encrypted traffic:** Yes for visible outer transport tuple; inner VPN/application targets hidden.

**Expected additional cost:** O(100) comparisons per emitted record with a ring; small constant work per packet for tuple identity. State: Shared100-entry ring and key comparisons; no independent100-entry allocation per feature.

Evidence: S2,S3 pp99,104 Algorithm3.9,C1,C2.

### 20. `ct_dst_sport_ltm`

**Meaning and units:** Connections sharing recorded destination IP and source port in the original 100-record context. Unit: connections per100-record context.

**Existing engine:** Endpoint data exist; no corresponding contextual count. **Original compatibility:** No: canonical port_a is not necessarily source port.

**Additional work:** Same ordered-history contract, using destination IP and source port as the key.

**Encrypted traffic:** Yes for outer tuple with full visibility; not the inner tuple of a VPN.

**Expected additional cost:** O(100) comparisons per completed record in the simple ring implementation. State: Shared ring; no additional per-flow payload buffer.

Evidence: S2,S3 pp99,104,C1,C2.

### 21. `ct_dst_src_ltm`

**Meaning and units:** Connections sharing recorded source and destination addresses within the original 100-record context. Unit: connections per100-record context.

**Existing engine:** Canonical endpoint pairs identify a window; they do not count other completed connections. **Original compatibility:** No: ordered IP-pair history differs from a canonical IP+port+protocol window.

**Additional work:** Match address-pair key, original direction and all record/context ordering rules; do not include ports unless reference does.

**Encrypted traffic:** Yes for outer IP pairs; encryption does not reveal inner pairs.

**Expected additional cost:** O(100) record-key comparisons, or bounded hash counts if justified. State: Shared ring; address-key state shared across context features.

Evidence: S2,S3 pp99,104,C1,C2.

### 22. `ct_flw_http_mthd`

**Meaning and units:** Count derived from HTTP-method-bearing flows keyed by tuple and method; thesis Algorithm3.4 compares adjacent keyed records. Unit: flow/method count; exact ordering/reset/reduction still unresolved.

**Existing engine:** No HTTP method extraction or method-bearing flow history/join. **Original compatibility:** No; not packet GET/POST count and not automatically a generic100-record counter.

**Additional work:** Match original HTTP log generation, keyed equality/ordering and reset behavior; do not invent a time window from the ct prefix.

**Encrypted traffic:** No reliable value for encrypted HTTP methods from passive traffic; plaintext analysis still needs sufficient complete stream.

**Expected additional cost:** Medium/high: HTTP parsing/reassembly dominates; count comparison itself is cheap per transaction. State: 8 B counter per tracked HTTP key plus shared parser/history. Key cap/eviction must be explicit.

Evidence: S2,S3 pp100-101 Algorithm3.4,S5,S6,C1,C5.

### 23. `ct_src_ltm`

**Meaning and units:** Connections sharing recorded source address in the original last-time-ordered 100-record context. Unit: connections per100-record context.

**Existing engine:** Address is available on each packet; no 100-record context. **Original compatibility:** No: per-source packet count or number of currently open windows is different.

**Additional work:** Match source orientation, record boundaries, last-time order and context warm-up/inclusivity.

**Encrypted traffic:** Yes for outer source IP with visibility; NAT/capture point affects grouping.

**Expected additional cost:** O(100) comparisons per finalized record in simplest bounded ring. State: Shared ring; no unbounded map of all historic sources.

Evidence: S2,S3 pp99,103-104,C1,C2.

### 24. `ct_srv_dst`

**Meaning and units:** Connections sharing recorded destination and recognized service in the original100-record context. Unit: connections per100-record context.

**Existing engine:** Destination metadata available, service/history absent. **Original compatibility:** No: same service and context ambiguities as ct_srv_src.

**Additional work:** Match destination/service key and the source algorithms exact record order/reset.

**Encrypted traffic:** Conditional under TLS because service identification is not generally reproducible.

**Expected additional cost:** O(100) context comparisons per record plus shared service recognition. State: Shared ring and service IDs; count result only.

Evidence: S2,S3 pp99,102-103,C1,C2.

### 25. `proto`

**Meaning and units:** Original transaction-protocol string consumed by the encoder. Unit: nominal string; not the numeric IANA code.

**Existing engine:** Protocol enum/export supplies only6 TCP or17 UDP after IPv6 extension traversal. **Original compatibility:** Restricted tcp/udp value mapping is straightforward; full model protocol domain is unsupported. Existing CSV type/name is not the raw inference contract.

**Additional work:** Explicit6->tcp,17->udp adapter for a declared supported subset; reproduce full Argus protocol namespace only if later authorized.

**Encrypted traffic:** Yes for visible outer IP protocol/next-header chain. ESP or tunneling hides inner protocol; QUIC remains outer UDP.

**Expected additional cost:** Very low: fixed protocol dispatch/string literal at record export. State: No extra per-packet state beyond current protocol ID; no need for a heap string per packet.

Evidence: S2,S3 p96,S4,C1,C3,C4,F1.

### 26. `service`

**Meaning and units:** Recognized application service; - is a genuine unspecified/unrecognized category, not a generic missing value. Unit: nominal; the tree uses only indicator service_-.

**Existing engine:** No application/service classifier; destination port is only tuple metadata. **Original compatibility:** No: port80 does not prove HTTP, port443 does not expose HTTP, no payload parse does not prove service=-.

**Additional work:** Reproduce Bro/Argus matched-record service assignment, including unknown, absent log and normalization policy. Only the needed - distinction is encoded, but it still must be established.

**Encrypted traffic:** Conditional: some TLS/SSH/QUIC protocol metadata may be recognizable; original service and - distinction are not guaranteed for encrypted apps.

**Expected additional cost:** Variable: cheap known-header/port hints cannot certify the field; reliable recognition may require bounded protocol parsing/reassembly. State: Small category ID/flags plus shared bounded analyzer state; 2-8 B/flow excluding analyzers.

Evidence: S2,S3 pp95-97,S6,S7,C1,C5,F1.

### 27. `state`

**Meaning and units:** Argus protocol-dependent transaction state, e.g. FIN/INT/CON/REQ, not ingress/egress or an isolated TCP flag. Unit: nominal; the tree directly encodes only state_REQ.

**Existing engine:** Optional TCP flag counts, no per-connection Argus state machine or non-TCP state decoder. **Original compatibility:** No: Zeek S0/SF/REJ states are also not a drop-in mapping to Argus state.

**Additional work:** Reproduce relevant Argus protocol/state/timeout logic; full state predicates are additionally needed by ct_state_ttl, not just REQ.

**Encrypted traffic:** Yes in principle for visible outer transport control traffic, but incomplete handshakes/QUIC/tunnels require explicit applicability.

**Expected additional cost:** Low-to-medium: small state machine per packet with teardown/timeouts; no payload inspection needed for transport state. State: 1-8 B flags/state plus shared handshake/lifecycle storage; not a full additional reassembly buffer.

Evidence: S2,S3 pp97,101,S4,S7,C1,C3,C4,F1.

## Important original-algorithm details

### ct_state_ttl is a rule code

Thesis Algorithm3.3 (printed p101/PDF p130) assigns the following ordered cases. Curly-brace membership below is a clear reading of the thesis pseudocode OR lists, not C++ literal `x==(a||b)` syntax. Other cases return0. This corrects any assumption that the ct prefix always denotes a history count; no runtime implementation was added.

| Code | State | Source TTL | Destination TTL |
| ---: | --- | --- | --- |
|1|FIN|62,63,254,255|252,253|
|2|INT|0,62,254|0|
|3|CON|62,254|60,252,253|
|4|ACC|254|252|
|5|CLO|254|252|
|6|REQ|254|0|
|0|All other combinations|—|—|

These are highly specific lab-state/TTL combinations. A zero reverse TTL may represent exporter absence semantics, not an observed packet TTL. Apply neither this default nor a mean/initial-hop estimate to missing live data without the original applicability contract. Prepared-row equivalence of the thesis algorithm is not experimentally certified here.

The frozen tree ROOT uses `numeric__sttl`, original encoded index6 [F1]. Its normalized threshold is `-0x1.2bd24e0000000p+0`. Inverting the frozen scaler only for interpretation gives approximately61.000002 observed TTL; actual inference must retain its original scaling/float conversion, not use a newly folded raw threshold. This is evidence that TTL compatibility matters immediately. It does not prove that every higher TTL is malicious or quantify modern-network false positives. The training median sttl=254 is not a justified substitute for unobserved live TTL.

### Context is100 records, not100 packets or100 seconds

Six required context features depend on source/destination addresses, ports and/or service across100 original connection records [S3 Algorithms3.7-3.9, printed pp102-104]. The thesis uses next-record comparisons, count resets and last-time ordering, but does not make every tie, boundary, current-record inclusion, batch/reset, global/per-source scope or causal availability rule executable. Some prose even says subsequent100 records. We cannot assert it is a clean trailing100-completed-connections FIFO or prove forward-looking leakage. A guessed past-only FIFO changes the feature distribution if the published algorithm used a different order. Original prepared tables omit endpoints/start/end times, so these contextual features cannot be replayed from their42 predictor columns alone.

Thesis Algorithm3.4 separately keys an HTTP-method-derived quantity by endpoints/ports/method and compares next records. It does not justify replacing ct_flw_http_mthd with a packet method count, generic HTTP requests/second or another assumed100-record counter. These are provenance/causality gates, not a reason to implement an elaborate feature store.

### Encrypted does not mean zero

Ordinary TLS leaves transport packet counts, observed IP length/TTL, TCP flags and outer setup timing visible. QUIC is outer UDP, not a TCP connection whose RTT is zero. Neither HTTPS nor encrypted HTTP/3 exposes transaction depth, HTTP methods or uncompressed response-body length reliably to this passive collector [S5-S6]. SNI/ALPN/port hints, even when visible, do not reveal these values or establish the original service categorization. ECH and tunnels can further reduce metadata. An endpoint plaintext sensor/key-log workflow would change observation scope, dependencies, privacy and resource cost; it is not recommended for the simple passive laptop project and was not attempted.

A known non-HTTP record may legitimately have HTTP fields set to0 under the ORIGINAL exporter contract. An unparsed, encrypted, truncated or missed HTTP record is not a demonstrated non-HTTP record. Do not blanket-fill unavailable fields with0, training medians, invented categories or unknown strings that encode as a known negative. Keep unknown/incomplete records in diagnostics and abstain from claiming a valid frozen-tree detection. The native program mathematical ability to impute NaN is not evidence that missing live sensors match the training distribution.

## Expected resource budget and measurements

Current measurements stay unchanged: the user-reported all28-feature laptop inspector used0.26% of one core and6.49MiB peak RAM for2377 packets/30s, with2373 processed and four intentional exclusions [L1]. This was about79 observed packets/s, not a load test or attack-detection result. The earlier frozen native classifier cloud result was about1.82MiB streaming RSS/3.01MiB benchmark RSS versus130.86MiB Python; it excluded network feature extraction [F1 report]. Neither measures the new missing features, a continuous IDS nor an Argus/Zeek/Suricata deployment. Do not sum unrelated process peaks or extrapolate these figures to high-throughput detection.

Proposed incremental bounds, to measure only after implementation authorization:

- Header/count/timing/setup arithmetic can normally use O(1) updates per packet and O(F) bounded flow state, with a small common lifecycle/handshake block. An illustrative additional scalar budget of256 B per active flow at4096 slots is1MiB before flow keys, maps, allocator/reorder/pcap/output/runtime overhead. This is a design budget, not measured allocation or a proof the reference extractor fits it.
- If the reference really uses a trailing100-record context, the simplest implementation is one bounded ring per declared observation scope and one scan testing six keys: at most roughly600 key comparisons per emitted record, not600 per packet. A planning64 B compact IPv6-capable context record makes the ring6400 B per scope; actual layout/key fields must be checked. Optional bounded hash counts could trade simplicity for lower average work. Do not allocate a fresh ring for each of the six features, or unbounded histories per source. One lost/evicted record can affect many subsequent contextual outputs; propagate uncertainty until the proven history is clean.
- HTTP analysis dominates risk/cost: an illustrative64KiB reassembly cap per inspected flow becomes256MiB at4096 simultaneous flows, before decoder/library buffers. Restricting concurrent inspectors and enforcing a shared cap can bound RAM but necessarily produces incomplete/abstained records on overflow. Decompression also needs a CPU/decompressed-output bound. Neither cap creates the plaintext missing from HTTPS. This is why adding HTTP reconstruction simply to reuse this tree is unattractive.
- End-to-end CPU/RAM/alert latency must include capture, record timeout/context wait, extraction, preprocessing, inference, logging and loss handling in one declared workload. Keep service time separate from wall time waiting for a flow to end. Underlying sensors need their own measured resource budgets; no claim of Suricata/Zeek/Argus being smaller than the current program is made.

## IPv4 and IPv6

The engine already parses supported Ethernet IPv4/IPv6 TCP/UDP headers and canonical16-byte endpoint keys. Header/timing/count concepts are available for both. However our prepared UNSW classifier does not contain an IP-version input or certified labelled IPv6 performance evidence. IPv6 hop limit is a similar header purpose, not a validated substitute for the specific IPv4 TTL rule code above. Extension traversal, fragments/jumbograms, IPv6 ICMP and tunnels have explicit decoder limits. A future IPv4-only product baseline is honest if declared; IPv6 observations must remain visible as a separate unvalidated/excluded category, never default normal. Enabling a packet parser does not certify an IPv6 detector.

## Simplest feasible implementation choices

| Path | What it buys | Cost / blocker | Recommendation |
| --- | --- | --- | --- |
| Rename the existing28 columns into27 UNSW inputs; pad missing values |Quick pipeline output|Invalid record, direction, byte, timing, context and content semantics; misleading predictions|Reject|
| Port every UNSW extractor into C++ and reuse frozen tree |Potential original-model parity if reference recovered|Custom lifecycle, state, service/HTTP/decompression/context joins; encrypted fields unavailable; substantial CPU/RAM and provenance work|Do not make this the default project route|
| Argus sensor/client plus Zeek and a small join/context adapter |Most direct reference investigation without reimplementing mature parsers|Still missing exact versions/config/joins/ordering; multiple sensors/processes and potentially delayed finalization; no automatic encryption solution|Time-limited reference gate only if frozen-tree deployment is mandatory|
| One maintained passive IDS, e.g. Suricata, with rules and EVE JSON |Functional live security alerts without retraining our model|Separate detector and rules, own resource/false-positive/encryption limits, not our ML output|Shortest alert-first route if use of an external detector fits the project|
| Existing C++28 features plus a separately trained native-schema model |Own lightweight ML system with shared offline/live formulas and no HTTP payload dependency|Needs future explicit training authorization, reliably labelled own-schema data and fresh independent evaluation|Recommended own-ML route; preserve frozen tree as research baseline|

## Practical staged plan (not implemented)

1. **Choose a product contract before coding.** Proposed first scope: binary passive monitoring on one authorized Linux Ethernet interface, both directions where observable; explicit supported IPv4 TCP/UDP baseline, IPv6 visible but detection-unvalidated; alerts only, no blocking/firewall/eBPF or traffic modification. Keep packet/flow exclusions and loss/unknown coverage visible. A signature detector can declare a broader supported profile independently of our C++ decoder. Do not claim continuous service from the current5-minute-bounded inspection CLI.
2. **If immediate functional alerts are required, use one maintained passive sensor.** A small proposed task is to pin an installed supported Suricata version/rules/config, cap streams/flows/log storage, and consume its existing EVE JSON alerts/stats. Use a local harmless alert fixture and negative control on authorized isolated hosts, then passive laptop capture. No cloud capture, rule download, installation or service changes occurred here. Accept this milestone only after an actual alert, counter reconciliation, bounded-memory soak, restart/output-error checks and measured laptop CPU/RAM/latency. These demonstrate plumbing, not a dataset recall score. No database, dashboard, message broker, inline mode or second ML runtime is necessary.
3. **If keeping this exact tree for live detection is non-negotiable, time-box a reference gate to at most two engineering days.** Recover/pin original Argus/Bro/custom scripts, timeout/configuration and one SMALL trustworthy original PCAP plus aligned feature rows. Check all27 values, record identity/orientation/timing precision and context warm-up/order; expand the fixture to both directions, singletons, zero durations, retransmissions, midstream starts, incomplete payloads, HTTP multiple transactions and encrypted traffic. Use a small replay before any real-interface prototype. Ordinary Internet feature-extractor repos are not substitutes for original code. Stop if opaque payload fields, non-causal contexts or missing provenance prevent parity. No blanket imputation or model surgery is an acceptable fallback.
4. **For an own-ML SENTINEL, authorize a separate native-schema training task rather than reproduce opaque UNSW fields.** Reuse the existing28-feature selector unchanged initially; preserve exact windows/units/coverage in offline and live paths. Acquire or collect only authorized reliably labelled data with independent sessions/devices for fresh training/validation/test, then freeze the compact model/preprocessing and repeat a new heldout/live evaluation. Do not repurpose the permanently consumed UNSW test. Dataset acquisition, feature additions, retraining and a new model export are proposed future scope, not actions performed by this audit.
5. **Only after an input-contract gate passes, integrate and operate.** Share existing extraction code between replay/live and use the proven standalone inference math through a small bounded interface or one-process module. Declare row schema/provenance and produce detector/model/version, flow interval, score/threshold and coverage status on each ML alert. Treat capture/queue/state/output overflow as observable degradation, not benign traffic. Validate inference probability/threshold parity on permitted data and end-to-end replay, then passive local observations. Measure combined CPU/RAM, throughput, p50/p95 alert latency, drops, abstentions and log size at agreed traffic rates; never call header inspection alone detection validation.

Under the current restrictions there is **no justified instant live-ML deployment of the frozen UNSW tree**. The next practical task is a small passive-alert prototype using a maintained detector if external detection is acceptable, or a separately authorized native28-feature model/data plan if own ML is mandatory. We do not need further tree compression, dual models or a kernel rewrite to resolve this.

## Verification and publication integrity

This audit changes documentation only. Static review covers all27 names exactly once against the frozen feature plan, all8 used categorical indicators and actual packet/feature source. Capture source/build/test/workflow blob inventory remains unchanged; all tracked inference, ML source, model archive and test files are pinned in the preservation receipt. No prepared cohort/model was loaded to produce new quality results. Existing Release regression suites passed14/14 with libpcap on and14/14 off; standalone inference unit suite passed1/1. Builds/tests are historical implementations revalidated here, not proof of new extraction logic or live attack detection. No new extraction tests are invented for a documentation-only change.

[CSV per-feature matrix](live-compatibility/feature-audit.csv) · [machine-readable audit](live-compatibility/feature-audit.json) · [source provenance](live-compatibility/sources.json) · [preservation and validation receipt](live-compatibility/verification.json).

The workspace inherited another person’s Git defaults. The new local commit explicitly overrides author/committer to `manasguptta18 <manasguptta18@gmail.com>` for that command only; global/default credentials and historical authors are preserved. Remote publication uses the manasguptta18 GitHub plugin connection, with author/committer checked on the resulting commit. Local and plugin-created commit IDs may differ because their histories/timestamps differ; the published tree must match exactly.

## Evidence index

- **S1** [UNSW official UNSW-NB15 dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) — Original packets plus Argus, Bro-IDS and12 additional algorithms; feature dictionary and thesis referenced. Page retrieval succeeded; not proof that all source files are accessible.
- **S2** [Previously pinned UNSW feature-dictionary witness](https://raw.githubusercontent.com/notsodubeyous/IoT-Network-Intrusion-Detection-System-UNSW-NB15/1a5f864d62f16bc74ceb8bcfc5cf4f710a431946/datasets/UNSW_NB15_features.csv) — Existing cached definition witness; names/units, not original executable calculations. Prepared aliases include smean/smeansz,dmean/dmeansz,response_body_len/res_bdy_len.
- **S3** [Nour Moustafa2017 PhD thesis, canonical UNSW repository](https://unsworks.unsw.edu.au/entities/publication/5b20a9b9-9907-423f-bbb2-076549283b2f) — Chapter3 printed pp95-104 (PDF pp124-133). Argus field export, Bro log join, exact six-rule TTL/state code, pseudocode for HTTP and100-record context. Pseudocode is not a versioned executable specification. Cached PDF only; not committed.
- **S4** [ra(1) upstream manual distributed by Debian bookworm](https://manpages.debian.org/bookworm/argus-client/ra.1.en.html) — Argus field names, units, active/idle jitter/IAT variants, setup-time definitions and state descriptions. Reference version, not a verified UNSW sensor/client version.
- **S5** [Zeek HTTP::Info documentation](https://docs.zeek.org/en/current/scripts/base/protocols/http/main.zeek.html) — trans_depth,method and actual uncompressed response_body_len; documents a current analyzer, not parity proof with2015 Bro configuration.
- **S6** [Zeek TLS/ssl.log documentation](https://docs.zeek.org/en/current/reference/logs/ssl.html) — Explicitly explains why passive encrypted HTTPS does not create a plaintext HTTP log; some TLS metadata remains visible.
- **S7** [Zeek Conn::Info documentation](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html) — Confirmed service, Zeek-specific state vocabulary, payload versus IP-byte counters, duration excluding some trailing TCP packets. A simple Zeek-only column mapping is not Argus parity.
- **S8** [Suricata stable8.0.8 quickstart](https://docs.suricata.io/en/suricata-8.0.8/quickstart.html) — Passive IDS operation, rules, alert output and EVE JSON statistics. Read only; no installation, daemon, ruleset download, internet test trigger or capture performed.
- **S9** [Official OpenArgus clients repository](https://github.com/openargus/clients) — Argus client architecture and companion sensor; not the complete UNSW custom extractor or a deployment parity certificate.

- **C1** [src/capture/packet.hpp](../../src/capture/packet.hpp) — Normalized timestamps, IP lengths, endpoints, TCP/UDP-only protocol and optional flags; no TTL, seq/ack or payload. Canonical sorting is not originator direction.
- **C2** [src/offline/engine.hpp](../../src/offline/engine.hpp) — 1-second tumbling windows,100ms default lateness, bounded4096 flow/reorder slots and canonical direction, float32 export.
- **C3** [src/capture/decoder.cpp](../../src/capture/decoder.cpp) — IPv4/IPv6 header validation; TCP/UDP-only, fragments rejected, IP-byte accounting, optional TCP flags. Other relevant header fields are not retained.
- **C4** [src/offline/features.cpp](../../src/offline/features.cpp) — Own28-feature catalogue; combined-direction gap moments and optional counters. No Argus lifecycle or100-record history.
- **C5** [src/inspection/main.cpp](../../src/inspection/main.cpp) — Passive nonpromiscuous256-byte snapshot, duplex capture, Ethernet-only, bounded duration/packets, loss counters and training_eligible=false.
- **F1** [docs/ml-research/native/FEATURE_PLAN.json](../../docs/ml-research/native/FEATURE_PLAN.json) — Frozen27 raw/32 encoded dependencies, model/preprocessor pins; inference/generated_tree.hpp embeds179 nodes and0.6 threshold.

- **L1** [User-reported Omarchy live results, exact counters and limits](../revised/LAPTOP_LIVE_RESULTS.md).
- [Frozen native inference report and earlier measured resources](NATIVE_INFERENCE_RESULTS.md).
