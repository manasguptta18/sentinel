# Dataset and feature compatibility audit

Research date: 27 November 2026. Scope: documentation only on `revised/phase-1-traffic-analysis`. The objective remains reducing the size and resource use of **one** intrusion-detection model with minimal quality loss. No new feature extractor, dataset processing, model fitting or compression was performed.

Latest follow-up: [DIAD validation and implementation decision](DIAD_VALIDATION_DECISION.md) records the blocked native pair/producer gate, cached regeneration proof and reduction to28 initial own-schema features. The original48-candidate research below remains preserved.

## Recommendation in simple English

**Best fit to investigate next: CIC IoT-DIAD 2024, specifically its AD flow-based track.** Its packet counts, sizes, timing and TCP flags offer a broad attack benchmark using mostly bounded header statistics. Its flow table is a better starting vocabulary for our C++ engine than the other candidates' native feature contracts. This is a conditional engineering recommendation, not a measured accuracy ranking or permission to use its CSV unchanged. Exact producer version, raw-to-row mapping, labels, independent sessions and IPv6 behavior must pass the gates below first. If those artifacts cannot be obtained, use suitable CICIoT2023 raw captures with a newly specified shared C++ feature contract; do not pretend that new dataset equals its published 46-feature CSV.

**Least suitable primary choice: N-BaIoT in its published 115-feature form.** It targets botnets on nine particular IoT devices and requires several decaying histories per host/channel/socket. The inspected public release does not establish a paired raw-capture path for reproducing those exact vectors. Compressing a model does not remove that feature-extraction work. It remains useful for a clearly labelled, CSV-only compression exercise, but that would not validate our laptop capture-to-model pipeline.

**No candidate is ready for exact live deployment today.** We have certified **zero native dataset feature vectors by paired-PCAP replay**. One existing primitive, IP protocol 6/17, matches NF-ToN-IoT-v2 `PROTOCOL` and DIAD flow `Protocol` on supported TCP/UDP packets. The other nine existing features have different windows, byte definitions or directional semantics from similarly named dataset fields. Counting names would give a misleading answer.

I recommend a **48-feature candidate ceiling** for future bounded C++ experiments, retaining the current ten and proposing 38 additions. This is an engineering envelope, not an experimentally proven maximum or a requirement to keep all 48. Select fewer if validation shows equal quality at lower total cost. Nothing in that proposal has been implemented.

## Evidence and complete feature inventories

Evidence is separated into (a) original paper/publisher definitions, (b) inspected versioned reference code, and (c) demonstrated parity. Category (b) does not prove the code generated category (a)'s release. Category (c) is absent for all four datasets. Unresolved formulas are recorded explicitly rather than guessed.

The five CSV catalogues enumerate **all 419 non-label columns** in the inspected definitions. They include identity metadata, which must not automatically become predictors. Every row records the method/formula or the precise missing definition, units, feasibility class, current-engine status and evidence references.

| Dataset/track | Non-label columns | D | C | E | U | Complete inventory |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| CICIoT2023 | 46 | 24 | 21 | 1 | 0 | [46 features](dataset-comparison/ciciot2023-features.csv) |
| N-BaIoT | 115 | 0 | 75 | 40 | 0 | [115 features](dataset-comparison/nbaiot-features.csv) |
| NF-ToN-IoT-v2 | 43 | 5 | 27 | 5 | 6 | [43 fields](dataset-comparison/nf-ton-iot-v2-features.csv) |
| DIAD flow | 83 | 7 | 76 | 0 | 0 | [83 fields](dataset-comparison/diad2024-flow-features.csv) |
| DIAD packet | 132 | 12 | 82 | 18 | 20 | [132 fields](dataset-comparison/diad2024-packet-features.csv) |

D = a direct/header-derived **ingredient**; C = a statistic implementable with bounded counters/moments after defining its contract; E = additional pairing/history/dissection or potentially expensive state; U = unavailable from the listed fields/current profile or inaccessible exact method. These classes describe engineering ingredients, **not counts of exact compatible features**. In particular C does not mean the published window/reset/rounding is known. D does not mean a port heuristic proves an application. Metadata appears in these counts. Costs have not been benchmarked for these proposed features.

[Audit counts](dataset-comparison/audit-summary.json), [source versions, URLs and SHA-256 digests](dataset-comparison/sources.json), [user-reported laptop observations](dataset-comparison/laptop-observation.json), and [48 proposed formulas](dataset-comparison/proposed-48-features.csv) make the comparison inspectable. The retained research artifacts were small source/metadata files and one UCI CSV **header only**. No large capture or dataset body was acquired. Third-party source mirrors were used only as explicitly qualified evidence, not as canonical dataset distributions.

## What the laptop observations establish

The user reports 537 packets: TCP472, UDP63, ARP2; independently IPv439, IPv6496, ARP2. Both partitions sum to537. IPv6 is **92.36% of all packets**, or92.71% of IP packets. Ignoring IPv6 would miss most of this particular sample. The sample does not establish long-term traffic proportions or attack coverage.

The 32 named observed fields are frame time_epoch/time_delta/len/cap_len; Ethernet src/dst/type; IPv4 src/dst/len/proto/ttl/flags/hdr_len/frag_offset; IPv6 src/dst/plen/nxt/hlim; TCP srcport/dstport/flags/seq/ack/window_size_value/len/hdr_len; UDP srcport/dstport/length; ARP opcode. The user reports34 inspected fields, but the two absent ICMP/ICMPv6 field names and the TShark version/command were not supplied. Their absence in this capture does not mean Linux cannot capture ICMP.

TShark dissection is not our normalizer's export contract. libpcap supplies bytes, timestamps and lengths; parsing creates fields. `frame.len` differs from captured bytes and from IP length. `frame.time_delta` is a capture/display stream delta, not necessarily a per-flow IAT. IPv6 `nxt` can name an extension header: follow the checked chain to obtain final TCP/UDP. `tcp.len` is payload length, not TCP total or IP size. `window_size_value` is the raw advertised 16-bit value, not the scaled receiver window. Ports identify endpoints, not an authenticated application.

Existing SENTINEL only normalizes Ethernet IPv4/IPv6 TCP/UDP; fragments are rejected, ARP/ICMP intentionally excluded, and at most two VLAN tags/eight IPv6 extension headers are accepted. The live adapter uses snaplen256; TShark's capture settings are unknown. Complete headers can give declared payload **length** without retaining payload **contents**, but truncation, malformed length chains, offloads and unsupported jumbograms need explicit handling. TCP flags/window, TTL/hop limit and MACs are not currently retained as ML fields. No C++ live-parity or resource result is inferred from this user report.

## The current ten features and the compatibility count

Source: `src/offline/engine.cpp` finalizer and [feature schema](../FEATURE_SCHEMA.md). Let N be accepted packets in one canonical bidirectional flow-window, L_i the IP length, A/B the lexically ordered endpoints, and t_i sorted event timestamps in nanoseconds. Windows are epoch-aligned half-open1s intervals, lateness100ms, float32 output, with bounded4096 flow/reorder entries. Direction is not client/server or ingress/egress.

| Existing feature | Exact current calculation | Closest dataset concept; reason it is not automatic parity |
| --- | --- | --- |
| protocol | IP protocol6 or17 | NF PROTOCOL / DIAD Protocol: one primitive equivalence for supported packets. CIC2023 outer means/mode differ. |
| packets | N | NF IN_PKTS+OUT_PKTS / DIAD directional counts: whole-flow membership differs. |
| ip_bytes | sum L_i | NF byte-layer convention unpinned; DIAD reference counts transport payload; CIC recovered code uses frames. |
| min_ip_bytes | min L_i | Different length basis and window. |
| max_ip_bytes | max L_i | Different length basis and window. |
| mean_ip_bytes | sum L_i / N | Different length basis; DIAD reference global statistic even duplicates its first payload. |
| span_ms | (last t - first t)/1e6 | NF milliseconds but different flow boundary; DIAD IPv4 reference microseconds; CIC Duration is TTL. |
| mean_gap_ms | span_ms/(N-1), or0 if N=1 | Only equivalent to a mean adjacent gap over the identical ordered packet set; not a decayed history or capture delta. |
| minor_direction_fraction | min(N_AB,N_BA)/N | Not oriented Down/Up Ratio or covariance. |
| is_bidirectional | 1 if min(N_AB,N_BA)>0, else0 | A derived indicator; not a published native-column equivalent. |

IPv4 L_i is total IP length; ordinary IPv6 L_i is40+payload length, including extension headers. Identifiers, session/window keys, labels and quality metadata accompanying vectors are not these ten model inputs.

**Answer to “how many can we reproduce exactly?”** Current own schema:10/10. Native dataset columns with demonstrated release-row parity:0 for each candidate. Static primitive equivalence:1 each in NF and DIAD flow;0 in the others. Potential future calculability is described for every column in the inventories but cannot honestly be converted into an exact native-feature count without the missing producer contracts and paired replay. Even copying a correct arithmetic formula is insufficient when packet membership differs.

## Comparison of the four datasets

| Candidate | Detection potential and coverage | Extraction contract and cost | Suitability for this project |
| --- | --- | --- | --- |
| CICIoT2023 [S1,S2] | 105 devices;33 attacks in7 families plus benign; extensive flooding/scanning/spoofing/web/botnet scenarios. Scripted testbed performance does not establish laptop generalization. | PCAP plus46-feature CSV; paper uses class-dependent10/100-packet aggregation. Recovered source differs from published schema. Cheap counters coexist with unclear histories/directional pairing. Raw corpus reported about548GB; do not download it wholesale. | Useful raw-capture fallback after label audit; native CSV contract is unsuitable for direct live parity. |
| N-BaIoT [S3,S4] | Nine IoT devices, Mirai and BASHLITE/Gafgyt,10 attack subtypes;7,062,606 observations. Narrower than general intrusion detection. Original method learns benign behavior per device. |115 damped statistics; CSV/RAR release inspected. Five decays per MAC/IP, host, channel, socket and jitter state. No authenticated native115 writer plus paired PCAP release established. | Least suitable primary live-pipeline dataset; useful only with carefully narrowed claims or authenticated raw/extractor artifacts. |
| NF-ToN-IoT-v2 [S5,S6] |16,940,496 flows;6,099,469 benign and10,841,027 malicious;9 attack families. More compact representations and diverse attacks, but original testbed/label joining still matter. |43 NetFlow fields from nProbe; counts/rates mixed with nDPI, retransmission and DNS/FTP fields. Exact producer/configuration unresolved, IPv4-address schema. | Compact baseline candidate in isolation, weaker reproducibility and IPv6 fit than a verified bounded header-only contract. |
| CIC IoT-DIAD2024 [S11,S12] | Publisher lists105 devices and33 attacks/7 families; supports device identification and anomaly detection. Similar institution/testbed coverage to CIC2023; no demonstrated independence between releases. | **Two different tracks**:84-column flow table including Label;134-column packet table including device/attack labels. Flow features largely bounded header statistics; packet track has much heavier application/history fields. | **Best conditional fit: AD flow track only.** Exclude identifiers and verify producer/raw labels/IPv6 before adopting it. Packet track not recommended as the lightweight baseline. |

Feature archive sizes depend on the chosen distribution; authoritative per-file byte manifests were not recovered for every release. NF has a linked Zenodo distribution; CIC portals require registration. This research did not submit personal information or acquire archives. Row counts and advertised raw sizes are not download measurements. Licensing, access terms and per-capture manifests must be checked at acquisition, not inherited from a mirror or a code repository's license.

## CICIoT2023: original method versus recovered source

The original Sensors paper [S1], section4 and feature table, describes47 fields including timestamp; removing timestamp leaves46 predictors. It aggregates feature vectors over10 packets for smaller classes/benign and100 for high-volume DDoS/DoS/Mirai classes, using means. This choice depends on the known class. A live detector cannot choose its preprocessing window from the unknown attack label. Different smoothing can also create a shortcut correlated with the target. This is a structural risk, not a claim that we experimentally measured leakage.

The paper labels attack-scenario captures by scenario. That does not make every background packet in an attack capture a known malicious packet. Future supervised labels require a supported granularity; do not silently turn scenario labels into packet truth. Its shuffled80/20 evaluation is not a substitute for session/device/duplicate-group separation.

Important formula traps:

- `Duration` denotes TTL, not elapsed flow duration. `flow_duration` is separate.
- IP protocol is a number, not an ordered quantity to average; released publisher summaries contain fractional values after aggregation. A value named Protocol is not necessarily our integer6/17.
- Frame sizes, IP sizes and transport payload sizes are different. The recovered code uses frame lengths for size statistics.
- `IAT` scope, first-value policy, original time unit and reset rules are not tied to a verified46-column writer. Large example values must not be “fixed” by guessing nanoseconds/microseconds.
- `Magnitue` is the published spelling. Paper/helper intent is sqrt(mean_in+mean_out); `Radius` sqrt(var_in+var_out); `Variance` is a directional variance ratio (helper returns0 on zero denominator); `Weight` n_in*n_out. Recovered covariance pairs zipped directional arrays and divides by n_in. These are not interchangeable with Kitsune's similarly named statistics. Window, pairing and native emission remain unverified.

The recovered supplement [S9] is pinned by immutable mirror revision and file digests, **not authenticated as the original46-column generating version**. It produces39 predictors (40 fields including timestamp), omits flow_duration/Srate/Drate/urg_count/Magnitue/Radius/Covariance/Weight, and adds IGMP. It uses fixed10-row grouping, packet-length sample variance/std (pandas ddof1), protocol mode rather than mean, summed flag counts and a different `Variance` meaning. Its IPv4/ARP gate and IPv4 address conversion do not establish IPv6 support; it holds per-flow lists over the file without a bounded expiration policy.

Its application helpers test ports HTTP80, HTTPS443, DNS53, Telnet23, SMTP25, SSH22, IRC21 and DHCP67↔68. Port21 is not a reliable IRC definition. Some helper calls precede port assignment. Its LLC conditional tests the type of a Boolean expression, a truthy result, rather than a decoded LLC instance. These are findings about that recovered code, not proven defects in the native released CSV. They are reasons not to equate any online “CICIoT2023 extractor” with the published dataset.

## N-BaIoT: all115 inputs and the decay contract

The actual UCI header [S4] confirms **23 statistics ×5 decay values**, with prefixes MI_dir, H, HH, HH_jit and HpHp. At each lambda5,3,1,.1,.01: MI_dir has weight/mean/variance (3); H has3; HH has weight/mean/std/magnitude/radius/covariance/pcc (7); HH_jit has3; HpHp has7. Total(3+3+7+3+7)*5=115. The inventory spells out every header.

The paper [S3] describes short-to-long nominal histories100ms,500ms,1.5s,10s,1min. These are not our fixed1s flow windows. Public AfterImage/Kitsune [S8] uses d=2^(-lambda*positive_delta_seconds), giving half-lives .2,.333…,1,10,100 seconds for those lambda values. A nominal description must not be turned into a hard cutoff or assumed to match that reference version.

In the pinned reference, decay w,S1,S2 by d, then add1,v,v²; mean=S1/w, variance=abs(S2/w-mean²), std=sqrt(variance). Weight is a decayed, often fractional count. Size input is frame bytes; jitter input is a nonnegative interarrival difference in seconds for the channel. Bidirectional magnitude=sqrt(mu_a²+mu_b²); radius=sqrt(var_a²+var_b²). Covariance uses a decayed accumulator of residual products with the opposite stream's cached residual, with reference weight normalization; pcc=cov/(std_a*std_b), zero on zero denominator. Update order and pairing are part of that formula, not optional implementation details.

Crucially, pinned public `netStat.py` currently produces **100**, not115, because the H-stat15 inputs are commented out. Original native initial states/resets and the115 generating revision were not authenticated. Therefore public Kitsune code is useful explanatory evidence, **not a verified drop-in N-BaIoT generator**. Reproducing the115 input names with guessed histories would not meet our requirements. Native device-specific labeling and benign training chronology also do not establish unseen-laptop generalization.

## NF-ToN-IoT-v2: compact does not mean simple

The original paper [S5] table lists43 fields, plus Label and Attack. v2 is the dataset version; export is NetFlowv9, not “NetFlow version2.” Do not substitute original ToN-IoT's Zeek schema or newer NF v3 fields.

The inventory distinguishes IP protocol from nDPI `L7_PROTO`; OR-ed TCP bit masks from counts; directional whole-flow bytes/packets/durations from one-second windows; and IP-size bins from length statistics. DNS transaction ID/query type/answer TTL and FTP reply code require application parsing beyond the supplied header fields. A port number is not their substitute. Retransmitted bytes/packets require a particular sequence/overlap/reordering policy, not just seeing seq/ack.

Time duration fields are milliseconds. Per-second bytes and average throughput in bits/second need both the correct denominator and the factor8; a field name cannot establish rounding/zero handling or bucket semantics. Packet bins are advertised up to128,256,512,1024,1514 bytes. Exact shared-boundary handling must be checked against the producing nProbe; the catalogue gives a conventional nonoverlapping interpretation only where qualified. TCP maximum window requires verification of raw versus scaled behavior. IPv4 source/destination fields do not prove IPv6 encoding/support.

The paper describes labeling with the five flow identifiers matched against original ground truth. Exact timestamp disambiguation for tuple reuse and active/idle export boundaries is not fully specified. nProbe version, CLI, active/idle timers, orientation, byte accounting, zero and missing policies and nDPI version were not recovered. Current vendor docs [S10] are not evidence of the historical command line. These gaps block a certified native-vector count even for otherwise cheap arithmetic.

## DIAD2024: choose the track before choosing features

Publisher tables [S11] distinguish `AD_Flow-based-features` from `DI_AD_Packet-based-features`. The flow table contains84 columns including Label:83 non-label, or **77 candidates after removing Flow ID, Src IP, Src Port, Dst IP, Dst Port and Timestamp**. Protocol is retained in that count. This is an eligibility ceiling, not a recommendation to use77. The packet table contains134 columns including `(device_mac) Label1 for DI` and `Label2 for AD`:132 non-label. Never feed either label to attack prediction.

The original paper [S12] is *Device Identification and Anomaly Detection in IoT Environments*, published online25 December2024, journal issue May2025. Metadata/abstract were accessible; the full IEEE paper returned HTTP418 in this workspace. The packet extractor was not recovered. Consequently, cryptic fields such as e/p/et statistics, quantiles and1/5/10/30/60 tokens have **unverified exact calculations**. We do not infer sliding versus tumbling versus damped windows or quantile interpolation from names. The packet catalogue enumerates them and explicitly records the missing definitions. TLS/HTTP/DNS/OUI, entropy and stream-tracker families require additional parsing, payload or state, or encode identifiers. They are not all supplied by the32 laptop fields.

For flow features, we inspected author-project CICFlowMeter [S7] revision `acaf8bea8611fb4b996b4d33964dfd9155d9efdf`. This is a **reference, not a proven DIAD generating revision**. Direction F follows the first packet/orientation, unlike our lexical A/B. Its length statistics use TCP/UDP **payload**; IPv4 timestamps use microseconds. Whole flows terminate by FIN/configured expiry, not our fixed1s windows. Commons Math SummaryStatistics uses sample variance (ddof1); missing/singleton handling varies by family. The catalogue records individual counts, rates, flags, IAT, active/idle/bulk/subflow calculations and zero rules.

Static reference findings that must be resolved before parity claims:

- Global length-stat state adds the initial payload twice; statistics use Z=[p1,p1,p2,…].
- Down/Up Ratio uses integer division before conversion; backward “initial” window is overwritten on backward packets.
- Special directional PSH/URG counters are updated in firstPacket, unlike all-flow flag counters; backward bytes/bulk export calls the forward helper.
- Subflow expression divides last_t before subtraction (`t-last_t/1e6>1`); its active/idle hook passes a time delta where absolute time is expected.
- The IPv6 reader uses milliseconds while IPv4 uses microseconds, reads the TCP header-length getter on its IPv6 UDP path, and does not populate IPv6 flags/window like IPv4.
- The reference stores packet lists. Copying it would not satisfy our bounded-memory rule; counter-based equivalent state needs independent validation.

These findings establish **reference-code compatibility risks**, not proven errors in DIAD CSV rows. The actual release may use another version or cleaning process. No “repair” or unconditional native formula is asserted without that artifact. The flow track remains preferable as a bounded header-statistic design target, conditional on resolving these risks; the rich packet track is not the recommendation.

## Additional useful features and the practical ceiling

[The48-row proposal](dataset-comparison/proposed-48-features.csv) gives exact proposed formulas, source fields, units, state and tests. It retains the current ten, adds IP version; directional counts/bytes; total/directional size dispersion; total/directional gap extrema/dispersion/means; TTL/hop-limit min/max/mean; eight TCP flag counts; SYN-without-ACK; raw TCP-window min/max/mean; transport-payload bytes and zero-payload count. These are newly specified **SENTINEL** features, not a claim of native dataset equivalence.

All use the same label-independent1s canonical TCP/UDP window and sorted accepted packets. Proposed dispersion uses population variance M2/N (and gap population variance M2/G), not reference Java/pandas sample variance. Empty directional statistics and insufficient-gap statistics return0 with applicability/counts defined by the schema; TCP-only fields return0 on UDP, while protocol distinguishes applicability. A/B remain lexical endpoints. Timing uses milliseconds after nanosecond subtraction; equal timestamps yield zero gaps. TTL and IPv6 hop limit share a hop-count measurement with IP version retained; neither is an initial-hop-distance estimator. Raw TCP window is unscaled. IPv6 transport payload length must subtract the actual validated extension chain, not a fixed40 bytes from plen.

No raw IPs, MACs, ports, connection IDs, labels, capture IDs or absolute timestamps enter this proposed matrix. IP version, flags and timing can still become capture shortcuts, so future grouped validation must test their contribution. The plan excludes DPI, TLS fingerprints, exact quantiles/entropy, retransmission estimates, cross-host covariance and long decayed histories until benefit justifies additional state. It also avoids multiple algebraic rate variants of the same counters; they can be revisited if demonstrated useful.

There is no measured hardware-specific “maximum” yet. A provisional implementation budget is **≤512 additional bytes per active flow-window**, about2MiB at4096 slots, excluding map/reorder/export/kernel buffers and allocator costs. This is a design target, not a RAM measurement. Later benchmark the full process, not just sums of member sizes. The useful maximum is the smallest set that preserves independently measured detection quality under the laptop's resource budget.

## Implementation and validation plan — future work only

1. Obtain the original DIAD flow writer/configuration and a small authorized paired raw-capture/row example with capture/session identifiers, labeling rules, license and hashes. Ask for packet-track paper/supplement only if that track remains relevant. If unavailable, explicitly reject native-CSV parity and use a documented new C++-derived contract on adequately labelled raw data. Do not silently substitute a mirror or guessed formulas.
2. Freeze a versioned contract: accepted protocols/IP versions, byte layers, observation domain, endpoint orientation, window/lateness/late policy, units, integer-overflow limits, reset/missing behavior and float conversion. Preserve the current ten-feature schema as-is. Any later normalizer extension requires a new version and offline/live parity evidence.
3. Implement approved additions once in bounded C++; adapters for offline and live share the same finalizer. Carry TTL/flags/window/payload-length ingredients through the normalizer without exporting payload contents. Keep existing exclusions, loss diagnostics and boundary-window quality rules. No new feature implementation is authorized by this research task.
4. Independent hand-computed fixtures: IPv4 and IPv6 equivalents; TCP options/IPv6 extensions/UDP; VLANs; equal/out-of-order timestamps; singleton/one-direction flows; half-open boundaries; late arrival; all flag combinations; missing side; zero window/payload; malformed/truncated/fragments; length/accumulator/resource limits. Explicitly test ddof, microsecond↔millisecond conversion and raw↔scaled window distinction.
5. Paired reference validation: record each row's packet membership, orientation and boundary, compare integer fields exactly and float32 outputs under a declared conversion/tolerance. Validate every selected column, not a random name sample. For source anomalies, reproduce the pinned result in a reference test then document whether the release confirms it; never quietly “correct” a training/runtime difference.
6. Authorize local passive laptop replay/live checks with matching snaplen, clock resolution and offload documentation. Include IPv6-heavy traffic, idle and busy periods. Compare decoding-only/current10/proposed subsets on identical input; fixed warm-up/repetitions report packet counts, CPU time, wall time, peak RSS, drops, late/rejected counts and incomplete windows. Seek no kernel attachment or privileged system configuration changes.
7. Before any future ML work: audit packet/session labels and temporal tuple joins; quarantine uncertain mixed windows; group by capture/session/device and duplicate hashes; reset or wash out state at split boundaries. Use an untouched independently grouped test, training-only transforms and validation-only selection. Include per-group/per-class metrics, support, PR-AUC, precision/recall/macro-F1/confusion/FPR. No random row split or reused historical consumed test.
8. Choose one uncompressed baseline before compression. Compare baseline and compressed model on the **same frozen input matrix** and laptop. Measure model bytes, runtime RAM, CPU and latency separately from extraction overhead. Predeclare permitted quality loss. Evaluate feature selection separately so changes in input cost are not misreported as model compression gains.

## What is established and what remains open

Established: publisher feature counts; all419 non-label names; the current ten formulas; user-reported IPv6-heavy traffic; original CIC class-dependent aggregation; UCI115 header and public100-schema mismatch; NF application/state dependencies; DIAD two-track distinction and reference-code risks. Catalogue arithmetic, unique names, all19 retained artifact hashes, source references,48 proposed formulas, laptop totals and local document links passed local checks; see [validation record](dataset-comparison/validation.json). Local CTest reruns were attempted but could not start: `ctest` is not installed in this workspace session (exit127). Earlier test results are preserved and are not presented as a new run. GitHub CI is checked separately for the published commit. Existing source, tests, datasets, branches and experiments are preserved.

Open: exact native writers/configurations for the release files, packet-track paper/method details, paired raw label/row provenance, per-capture independent grouping, IPv6 release parity and measured laptop overhead for any proposed addition. Therefore no exact native feature count, best-detection accuracy, optimal48-feature subset, compression saving or successful deployment is claimed. The next task is a **small producer/parity evidence check**, followed by an approved versioned feature plan—not model training.

## Sources

- **S1** Neto et al., *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment*, Sensors23(13),5941,2023. [Paper](https://www.mdpi.com/1424-8220/23/13/5941), [DOI](https://doi.org/10.3390/s23135941). Original methods/feature table reviewed.
- **S2** [CICIoT2023 publisher](https://www.unb.ca/cic/datasets/iotdataset-2023.html). Tables and access page reviewed; archive not acquired.
- **S3** Meidan et al., *N-BaIoT—Network-based Detection of IoT Botnet Attacks Using Deep Autoencoders*,2018. [Original paper](https://arxiv.org/abs/1805.03409). Original device-specific method reviewed.
- **S4** [UCI N-BaIoT](https://archive.ics.uci.edu/dataset/442/detection+of+iot+botnet+attacks+n+baiot). Metadata plus one original Danmini benign CSV header inspected, no data rows retained.
- **S5** Sarhan et al., *Towards a Standard Feature Set for Network Intrusion Detection System Datasets*. [Original paper](https://arxiv.org/abs/2101.11315), [DOI](https://doi.org/10.1007/s11036-021-01843-0).43-field/v2 section and label method reviewed.
- **S6** [UQ NIDS dataset publisher](https://staff.itee.uq.edu.au/marius/NIDS_datasets/). Original NF-ToN-IoT-v2 counts/schema/distribution pointers.
- **S7** [CICFlowMeter author repository, pinned revision](https://github.com/CanadianInstituteForCybersecurity/CICFlowMeter/tree/acaf8bea8611fb4b996b4d33964dfd9155d9efdf). BasicFlow/PacketReader/FlowGenerator/FlowFeature/BasicPacketInfo inspected. DIAD generating revision unverified.
- **S8** [Kitsune author repository, pinned revision](https://github.com/ymirsky/Kitsune-py/tree/7c8ea51e89268d9a20399dca4bf32d663e638eb4). AfterImage/netStat/FeatureExtractor inspected. Native N-BaIoT115 generating revision unverified.
- **S9** Recovered CIC supplement, immutable secondary mirror; exact URLs/revision and file hashes in [source manifest](dataset-comparison/sources.json). It differs from the native46 schema and is not accepted as canonical generating evidence.
- **S10** [nProbe vendor options](https://ntop.org/guides/nprobe/cli_options.html). Current documentation only; not historical producer settings.
- **S11** [CIC IoT-DIAD2024 publisher](https://www.unb.ca/cic/datasets/iot-diad-2024.html). Both feature tables reviewed.
- **S12** Rabbani et al., *Device Identification and Anomaly Detection in IoT Environments*, IEEE Internet of Things Journal12(10),13625–13643,2025; online2024. [DOI](https://doi.org/10.1109/JIOT.2024.3522863), [IEEE](https://ieeexplore.ieee.org/document/10816028/). Metadata/abstract verified; full text inaccessible (HTTP418), so a complete original packet-method audit remains blocked.
