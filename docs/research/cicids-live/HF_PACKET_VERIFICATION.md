# CICIDS2017 Hugging Face packet-to-CSV pilot

Date: 2 December 2026. Branch: `research/cicids-live-compatibility`. Parent: remote `9fdccaf6f50057392d7712616cb44bcf0764ad75`; corresponding preserved local tree `341c0e64cea40b90b4bae0e6102af66b90ddb6d6`.

## Decision and what changed

**GO for a narrowly scoped C++ compatibility implementation.** The previously blocked packet check now has real evidence: **125 uniquely matched IPv4 TCP legacy flow segments,115 BENIGN and10 FTP-Patator-labelled**, comprising3,856 original packets. Duration, directional packet counts and directional transport-payload totals match the labelled table in every case. A clean nine-feature representation derived from those integer measurements has **1,125/1,125 binary64 comparisons matching** between independent packet calculations and a CSV adapter.

This is **not a GO for training immediately, production deployment or claiming live detection accuracy**. Only one Tuesday recording and one malicious family were verified. Labels are inherited scenario annotations, not proof of exploit success. UDP, IPv6, timeouts, RST-only termination, other attack families and independent evaluation groups remain outside this evidence. Existing C++ extraction and model/dashboard behavior were not changed, and no model was trained or loaded.

This supersedes the *access blocker* in [the previous attempt](PACKET_VERIFICATION.md), not its historical observations. It does not turn source-column names, legacy bugs or all unverified rows into compatible features.

## Mirror accessibility and provenance

| Mirror | Pinned revision | Observed products and limits |
|---|---|---|
| [bencorn/CICIDS2017](https://huggingface.co/datasets/bencorn/CICIDS2017/tree/811c007f08d693a8a8b4226c197c138391806ce6) | `811c007f08d693a8a8b4226c197c138391806ce6` | Original-style CSV ZIP archives and five daily recordings. Card explicitly calls this an unofficial mirror and points to UNB/paper/terms. Primary packet/CSV witness in this pilot. |
| [bvsam/cic-ids-2017](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea) | `70bac6246d99cf046186a02e1cce6883e2ffe7ea` | Five recordings plus machine_learning and traffic_labels Parquet conversions. Card says CSV timestamps were normalized to UTC. Treat this as a transformed table, not byte-identical original CSV. |

Both repositories advertise identical size and SHA-256 object IDs for each daily PCAP. Tuesday is11,048,283,608 bytes with advertised LFS SHA-256 `080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57`. Actual24-byte global headers and a65,536-byte selected packet range from the two mirrors are identical. **Full multi-gigabyte object hashes were not measured.** These are corroborating copies, not independent recording groups or publisher-certified canonical bytes.

Direct bounded requests returned HTTP206 with exact validated Content-Range. The complete range ledger includes revision,path,offset,length,hash and read time. Dataset payload transferred during discovery: **94,375,406 bytes,90.0034MiB**, well below the128MiB application-read cap. Metadata/viewer responses are additional small requests, separately retained/schema-recorded; the90MiB figure is not an exact TLS/network-wire accounting. No daily recording, complete ZIP or53GB corpus was downloaded.

`GeneratedLabelledFlows.zip` is283,876,488 bytes. Its65,557-byte tail supplies the central directory. Only Tuesday's46,075,117-byte compressed member was fetched in bounded resumable chunks, inflated to174,696,560 bytes and checked against its ZIP CRC32. The extracted CSV SHA-256 is `ae9c88e10c41a8eb1ff454ae98bc513454925097d0b0b57180f94e79de445815`. That is a measured member identity, not an upstream publisher checksum. Large data/cache files stay outside Git.

The publisher's [UNB research-use/citation terms](https://www.unb.ca/cic/datasets/ids-2017.html) and the ICISSP2018 paper remain the provenance starting point. Mirror cards do not independently establish new redistribution rights or fix original annotation faults. The research samples retain attribution and mirror provenance.

### Schemas and capture format

The original-style Tuesday `TrafficLabelling /Tuesday-WorkingHours.pcap_ISCX.csv` has **85 columns**, including directed endpoints,ports,protocol,Flow ID,Timestamp and Label. `Fwd Header Length` is duplicated. Both duplicate columns agree across all445,909 rows; the research adapter verifies this before using name-based projections. Labels measured from this member are432,074 BENIGN,7,938 FTP-Patator and5,897 SSH-Patator. No malformed-width rows were observed. It is not a corrected2022 release.

The bvsam viewer exposes85 feature-schema entries with normalized names,typed numeric fields and `Timestamp` as `timestamp[us]` without an explicit timezone in that type. Direct Tuesday table ranges have valid Parquet `PAR1` header/footer; metadata length24,253 bytes. A narrowly filtered matching-row request timed out after20 seconds and was not retried. **Parquet conversion values and UTC normalization were not independently certified** and were not used for the packet join. The non-revision-addressed viewer schema is labelled as such in its receipt; the pinned original CSV is preferred for this comparison.

The files named `.pcap` are actually **little-endian PCAPng**: a72-byte Section Header Block declaring Linux4.8.0-22-generic/mergecap, followed by one Ethernet IDB,link type1,snaplen262,144 and default microsecond timestamps. Supported samples use interface0 Enhanced Packet Blocks. Header/trailer lengths,alignment,capture/original lengths and timestamps are checked. The frozen SENTINEL offline reader intentionally accepts classic PCAP only; it must not be said to read these source files directly.

## Bounded sample selection and completeness

Packet bytes were addressed by immutable object revision and **absolute byte offsets**, not invented global packet ordinals. An arbitrary range start is resynchronized only after three chained,structurally valid EPBs. Headers/options establish timestamp units and link type. Incomplete leading/trailing blocks are excluded,not repaired. Data within admitted EPBs is unchanged.

| Useful source range | Byte start | Bytes | UTC interval of complete EPBs | EPBs |
|---|---:|---:|---|---:|
| Tuesday prefix |0|4,194,304|11:53:32.364079–11:58:11.708516|16,694|
| After FTP interval |8,101,491,628|8,388,608|13:20:47.736294–13:22:52.360675|12,178|
| Within FTP interval |7,128,602,428|16,777,216|12:49:51.857923–12:50:40.443012|18,611|

A first exploratory16MiB slice covered only1.77 seconds,insufficient for the one-second edge guards on both sides. It yielded no eligible segments and was excluded; the guard was not lowered. An initially targeted later slice contained no port21 packets and was correctly retained as benign evidence,not relabelled. The next location was chosen inside the table's FTP interval; bounded64KiB time probes found it. Seeking estimates candidate byte locations only; resynchronization and full record validation still determine actual packet boundaries. Reproduction uses the proven offsets and omits this discovery overhead.

### Join protocol

1. Decode IPv4 TCP/UDP headers with bounds/length checks;reject fragmentation and explicitly count other traffic. Construct bidirectional tuple identity while preserving the observed first-sender orientation.
2. Reconstruct the inspected **legacy exporter** segmentation: active age>120 seconds starts another segment; on an existing segment,the first FIN is included and closes it; RST alone does not end it. This is a compatibility convention,**not correct full TCP-session teardown**.
3. For this pilot,admit only initial-SYN-without-ACK segments whose first and last packet lie at least one second inside the range's complete-record time span and which close at first FIN. Require a full observed SYN/SYN+ACK/ACK handshake with sequence/acknowledgement consistency,nondecreasing per-flow time and complete captured packet records.
4. Match CSV protocol,canonical tuple,**observed source orientation** and timestamp minute. The original CSV's morning local clock agrees with packet UTC after adding10,800 seconds for these Tuesday witnesses. All125 match this one constant offset; do not extrapolate it to every day,afternoon12-hour ambiguity or Parquet conversion. No candidate feature values,counts,duration or labels resolve an ambiguous join.
5. Require exactly one row. Retain ambiguous joins separately. Only afterward calculate and compare counts,bytes,duration and the other statistics. Source row ordinals/hashes and every original EPB offset are retained.

The admitted observations are **complete CIC first-FIN segments** with independently checked source identity and membership,not full TCP connections. Remaining ACK/FIN appendices are separate legacy segments and are excluded by the initial-SYN rule. All3856 selected packets also pass the unchanged SENTINEL C++ decoder,matching timestamp,addresses,ports,protocol,IP bytes and TCP flags against the independent research decoder.

## Actual reconciliation and exclusions

Across the three useful ranges:

-47,483 complete EPBs;43,962 decoded IPv4 TCP/UDP observations. The remaining3,521 are explicitly excluded/rejected,including44 IPv4 fragments,IPv6,ARP,ICMP/IGMP and other EtherTypes. No capture-truncated packets were observed in these ranges. Upstream/interface packet loss remains unknown.
-43,962 decoded packets reconcile exactly as11,054 packets in883 first-FIN-closed segments,1,787 packets in14 active-timeout segments excluded from parity,and31,121 packets in2,444 still-open flows excluded from parity. No incomplete segment became a benign prediction.
-Of883 closed segments,321 meet the initial-SYN/interior selection;562 fail those selection conditions. Of321 candidates,**196 have multiple tuple/orientation/minute CSV candidates and are quarantined**. All125 uniquely joined candidates pass the independent structural and count/byte/duration comparisons. There is no suppressed set of feature-mismatching selected rows.
-The125 paired segments contain3,856 packets:115 BENIGN segments and10 FTP-Patator-labelled segments. All accepted per-flow timestamps are nondecreasing and all recorded handshakes validate.
-Trailing partial blocks excluded:1,380,1,432 and700 bytes. The initial92 bytes are known SHB/IDB metadata; random-range leading600 and956 bytes are excluded during structural resynchronization. Detailed per-range counters,join exclusions and offsets are retained.

These are compatibility acceptance rates for a deliberately restricted pilot,not class distributions of a finished training dataset. Open/ambiguous/boundary/unsupported observations have not been assigned fallback labels or silently removed from reported coverage.

## Feature comparisons: actual values

**Twenty-seven published measurements were compared on all125 paired segments.** Twenty-three columns agree in every case under the initial strict float tolerance(relative1e-6,absolute1e-7). Four have serialization rounding in some rows:

| Published column | Strict matches /125 | Compatible with printed decimal precision /125 |
|---|---:|---:|
| Flow IAT Mean |122|125|
| Flow IAT Max |114|125|
| Flow IAT Std |119|125|
| Flow Bytes/s |124|125|

Other compared columns include exact integer duration,directional counts,payload totals/min/max,Flow Packets/s,directional payload means/sample deviations,transport header sums and intentionally reproduced legacy combined-size statistics. The last group **matches a bug;it is not recommended as a clean feature**.

For rounding investigation,the raw CSV lexeme is retained. An example stores `6.00E+07` where packets give59,954,040 microseconds. Its last printed place is100,000us,so the discrepancy fits half a printed unit. A stored `1.56E+07` mean corresponds to15,624,728.7143us. This is explicit serialization precision,not an arbitrary relaxed global tolerance. It does not establish equality of rounded CSV values and full-precision live inputs;recommended derived features are recomputed from exact counts/duration instead.

### Two independently measured witnesses

| Measurement | BENIGN source row8 | FTP-Patator source row39893 |
|---|---:|---:|
| Published duration(us) / measured |572,849 /572,849|9,226,609 /9,226,609|
| Published fwd,bwd packets / measured |15,12 /15,12|9,15 /9,15|
| Published fwd,bwd payload bytes / measured |4,076,1,020 /4,076,1,020|101,188 /101,188|
| Total payload bytes / IP bytes / frame bytes |5,096 /6,224 /6,656|289 /1,553 /1,889|
| Published bytes/s |8,895.887049|31.3224501|
| Recomputed full-precision payload bytes/s |8,895.887048768524|31.322450100573246|
| Clean payload mean S/N |188.74074074074073|12.041666666666666|
| Published SYN Flag Count |0|0|
| Actual all-packet SYN count |4|2|
| Actual first-packet SYN bit |1|1|
| Published PSH Flag Count |1|1|
| Actual all-packet PSH count |14|13|

The byte-layer differences are now packet measurements,not inferred from names. Payload length excludes Ethernet,IP and TCP headers. Ethernet padding is not payload. TCP/IP options are decoded rather than assuming fixed40-byte IP+TCP overhead. Encrypted traffic still exposes these lengths and times without decryption.

### Confirmed legacy hazards

- **First-packet size duplication:** adding the first payload again reproduces the published combined mean,std,variance and Average Packet Size on all125 cases. Use clean S/N from directional totals/counts,not the similarly named legacy fields. Correct population/sample conventions alone do not remove the duplication.
- **Flags are worse than first-packet-only:** all125 witnesses begin with SYN,but published SYN=0 and PSH=1. The legacy exporter iterates an unordered `HashMap` of flag counters into fixed CSV headers. A small Java21 reproduction gives `[RST,PSH,ECE,SYN,ACK,FIN,URG,CWR]`,consistent with these observations. The original2017 JVM/build is not certified,so do not universalize this permutation or patch a model by renaming columns. Exclude legacy flag columns/ratios;current all-packet counters cannot substitute for them.
- **Repeated source frames:**250 byte-identical frame recurrences within100 microseconds occur across19 admitted segments. They were preserved. This is a measured recurrence criterion,not proof that every case is a capture duplicate rather than retransmission. The SHB identifies mergecap,but full observation-point lineage is not established. Source capture conditions can differ from a laptop and create shortcuts;do not deduplicate or halve counts without separately regenerated data and evidence.
- **Labels are still scenario labels:** raw numerical parity does not verify credentials,exploit success or the correctness of every original attack interval. Original labelling/direction/appendix faults documented in the previous report remain relevant.

## Final initial feature contract: nine clean measurements

The pilot supports this **new separate TCP-segment whitelist**,not FlowGuard11,SENTINEL28 or the UNSW27 schema. It is a contract for the next implementation,not implemented production extraction or a trained feature selection result.

Let D_us be exact positive duration,N=Nf+Nb>1,S=Sf+Sb,Lmax be the maximum payload length and d=D_us/1e6.

| Feature | Calculation | Unit/dependency |
|---|---|---|
| duration_s |d|seconds;first/last microsecond anchors|
| packets |N|packets;both directions|
| payload_bytes |S|transport payload bytes|
| payload_max |Lmax|transport payload bytes;not frame/IP length|
| payload_mean |S/N|payload bytes/packet;new clean derived value|
| mean_gap_s |d/(N-1)|seconds;derived from exact anchors/counts,not rounded Flow IAT Mean|
| minority_packet_fraction |min(Nf,Nb)/N|fraction;direction-invariant|
| payload_bytes_per_s |S/d|payload bytes/second;recomputed,not rounded published rate|
| packets_per_s |N/d|packets/second|

Independent packet and CSV adapters produce **binary64-identical values for all1,125 feature comparisons**. This applies to the admitted source profile and tested cases;it is not proof of every untested timeout/protocol boundary. Use explicit new names/schema and one shared C++ finalizer for future prepared-CSV and live/offline packet paths. Feed exact base statistics from the CSV to that finalizer so Python does not duplicate deployment arithmetic. Normalize live packet timestamps to integer microseconds at each endpoint before taking their difference;do not substitute an unquantized nanosecond duration.

Payload minimum matches but is zero in every admitted segment,so it is omitted from the initial practical set. Protocol is constant TCP and bidirectionality constant in these handshake-qualified cases. Directional counts/length statistics and header totals also match on these witnesses and remain inexpensive optional extensions;do not add them by default without validation evidence. Rates and means are algebraically redundant but cheap and may simplify tree boundaries;their detection value is not established by this non-training task.

All nine need O(1) arithmetic per admitted packet/finalization and bounded O(F) flow state. Length max,byte totals,two directional packet counts and time anchors take a few fixed-width fields;no payload contents or decryption are needed. Cost is a design estimate,not a CPU/RAM benchmark of a new engine. The existing C++ decoder already validates required headers but must expose transport-payload length in a new version;IP bytes cannot be converted from aggregates by subtracting a fixed header amount.

## Recommended implementation path and limits

1. Add a **separate bounded CIC legacy TCP-segment mode**,preserving all existing capture/window schemas and UNSW/dashboard behavior. Reuse checked decoding,canonical identity,bounded queue/state and explicit loss diagnostics. Model loading must enforce this new schema;never feed these nine values to the frozen UNSW tree or reuse its0.6 threshold.
2. Start with the verified initial-SYN/first-FIN profile and positive duration,N>1,with both directions captured passively. Preserve the source's packet observations. Timeout,RST-only,warm-start,tuple-reuse,out-of-order,fragmented and UDP/IPv6 cases need their own parity fixtures before admission;otherwise report them unscored/unknown. A timeout/idle eviction must not fabricate a complete row. First-FIN is legacy segmentation,not correct full TCP termination;changing it requires consistently regenerated training rows. The longest admitted segment spans109.861018 seconds;the example FTP segment spans9.226609 seconds. A completed-segment model waits for completion and must not score an ongoing prefix as if it were the full training flow. This is not a guarantee of immediate per-packet alerts.
3. Use identical C++ aggregation/finalization for recorded and live packets. For source PCAPng,provide a bounded lossless offline container adapter with original EPB/offset provenance,or a separately validated PCAPng reader. This pilot converted only selected packets to a classic research container for testing the unchanged decoder:frame bytes,caplen,wire length and microsecond timestamps were preserved. It did not change the frozen reader's format policy.
4. Export only requested features and their dependencies. Fixed flow/queue budgets,explicit overflow/truncation/loss/partial-segment reporting and finite arithmetic remain mandatory. No eBPF,graph stack,multiple models,VMs or new infrastructure is required.
5. A bulk prepared CSV does **not** certify the initial-SYN/three-way-handshake/full-capture admission used here. Its legacy flags are corrupt;do not select all rows with `PSH Flag Count=1` as an unverified repair. A restricted training cohort needs packet-backed admission evidence or a separately validated producer/admission mapping. Numerical feature parity alone does not prove the whole prepared table is ready to train this restricted live profile.
6. Before any separately authorized fit,audit the full intended training cohort's label rules,source recurrence bias,class support,exclusions and real recording/session groups. These125 observations span one Tuesday/one malicious episode,**not independent train/validation/test groups**. The two mirrors are copies,not extra groups. This pilot does not justify model accuracy or broad live-IDS readiness.

No model was retrained,no thresholds changed,no consumed UNSW final test accessed and no live traffic generated. The next practical task can be the separate nine-feature compatibility implementation and tests;actual packet-backed cohort admission,label quality and independent dataset/split readiness remain distinct gates.

## Checks,raw samples and reproduction

-13 cached research tests pass,including block/trailer/range handling,IP/TCP bounds,fragments,canonical direction,packet reconciliation,small-sample integrity,cache corruption and budget rejection. No successful downloads were repeated for tests.
-The unchanged C++ decoder agrees on all3,856 selected packets. Release and ASan/UBSan outputs are identical,with no sanitizer diagnostics. An initial harness assumed dotted addresses;it was corrected to compare the decoder's existing16-byte hex representation. Production code was unchanged.
-Preserved checks pass14/14 with libpcap,14/14 without,1/1 native inference and21/21 dashboard API. Browser UI was unchanged and not retested here.
-Two small source PCAPng segments and their original labelled CSV rows are available in `sentinel-cicids2017-pilot-samples.tar.gz`,with source EPB offsets/hashes and attribution. Raw captures/full CSVs are not committed to Git. These are research witness segments,not a training dataset or full TCP sessions.

See [reproduction commands](hf-pilot/README.md),[aggregate results](hf-pilot/results.json),[nine-feature parity](hf-pilot/feature-parity.json),[per-flow trace](hf-pilot/witnesses.jsonl),[download ledger](hf-pilot/ranges.json),[source/member metadata](hf-pilot/tuesday-label-receipt.json) and preservation/test receipts. All earlier failed attempts and reports remain intact.
