# AIT-LDSv2 bounded feasibility pilot

30 November 2026 (Asia/Kolkata). Continue GitHub `ff8a614e098bbae0458c8d03812d0b50c3aea13e` on `experimental/live-detection-research`. One complete victim-side packet recording,matching source logs/labels/rules and a bounded offline TLS ground-truth check. No feature engine,model fitting,feature-count freeze,live traffic or kernel changes.

## Decision and next step

**NO-GO for using the current pilot as a trustworthy primary training corpus. Stop acquisition and take the [isolated laptop collection plan](ISOLATED_LAPTOP_COLLECTION.md) as the next practical step.** The packet/event matching method itself passes an important feasibility gate:with the supplied TLS keys,7672 of7695 attack-labelled log events have unique request witnesses. This is a useful technical result;it is not a ready labelled packet/flow dataset.

Two material problems prevent promotion. First,the accepted labels almost separate by HTTP versus HTTPS because the supplied TLS keys make attack requests much easier to label than ordinary HTTPS. Second,55980 stored frames have an IPv4 length larger than their recorded frame,so full packet-length/byte/timing behavior cannot simply be trusted on affected flows. We did not relax matching or header rules to gain data. Broader normal traffic and independently verified both-class groups are not established by this single inspected testbed.

This does not prove AIT-LDSv2 is unusable. A separate source-specific effort could potentially recover unbiased normal HTTPS labels and explain the capture representation. That work is deferred;it would exceed this focused pilot. Do not download another large capture or start a new dataset search automatically. The lab plan does not claim internet-wide detection or solve attacks whose meaning is hidden from passive headers.

## Bounded acquisition and provenance

Used only [canonical Zenodo record5789064](https://zenodo.org/records/5789064),version`v2_0`,DOI[10.5281/zenodo.5789064](https://doi.org/10.5281/zenodo.5789064),AIT Austrian Institute of Technology. License metadata: **CC BY-NC-SA4.0**. Cite Landauer et al.,*Maintainable Log Datasets for Evaluation of Intrusion Detection Systems*,[10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582),[author manuscript](https://arxiv.org/abs/2203.08580). Normal behavior is simulated;attacks use a controlled enterprise testbed. These are not observed ordinary internet users or eight real physical sites.

Reused our [previous ZIP-member inventory](../../revised/final-data-attempt/ait-pcap-members.json),cached central directory,server addresses,simulation manifest and attacker schedule. No second broad survey or full archive download occurred. The archive is7132670599B;the published whole-archive MD5 is`78e9b7d169b438f03816019b52ab3ff7`. **That full-archive checksum was not verified**,because only selected members were fetched. Each complete member was independently checked against cached central-directory size and CRC32,and its observed SHA256 was pinned. CRC is integrity evidence,not a publisher signature.

| Artifact | Complete bytes | Evidence |
| --- | ---: | --- |
| `gather/intranet_server/logs/suricata/log.pcap.1642684613` |343232723|One complete victim PCAP;compressed member291883232B |
| Corresponding Apache access `.log.2` |1565078|8530 original one-based log lines |
| Published access-log labels `.log.2` |1637968|7695 unique in-range line references |
| Supplied attacker `premaster.txt` |139281|TLS session-key log;values not printed or committed |
| Remaining small members |See manifest|Original label rules,processing config,attacker state log,auth log/labels and key-log configuration |

Raw PCAP SHA256: **`12c798074e27969ea40719700ecc8cb07ecda76e4f0751d746e02e2398067790`**. Fourteen complete members total **292134556B of compressed member payload**,plus small ZIP headers. The downloader requires exact HTTP206 Content-Range matches;it refuses a full HTTP200 archive response. Budgets:310MiB new member-transfer allowance per invocation,480s acquisition deadline checked before requests,20s socket timeout,16MiB chunks,384MiB maximum expanded PCAP and8MiB per text member. Compressed partials are resumable;complete size/CRC/observed SHA pins are checked before using the published cache. No repeated successful PCAP download.

[Complete acquisition receipts](ait-pilot/acquisition.json),[pinned member index](ait-pilot/member-index.json),[source/rights notes](ait-pilot/sources.json). Original packets,logs,labels,TLS keys and tools' binary packages remain outside Git. Logs and labels are source evidence,not model inputs.

## Packet integrity and quality

A streaming classic-PCAP reader and independent libpcap1.10.5 read agree on **688941 packets**,original/captured lengths,linktype,timestamps and retained bytes in order. Ordered-stream SHA256 is **`fd3b6f64f109b9e93a3140f26a9314706c1db999badc92b5d10025bed2d0fd92`**. Digest contract is signed LE64 timestamp_ns,LE32 caplen/wirelen/linktype,then packet bytes. No packets were reordered or repaired.

Ethernet linktype1,classic PCAP2.4,microsecond timestamps. Recorded time range:2022-01-20 13:16:53.292889 through2022-01-25 06:56:56.502153 UTC. Original metadata restricts the simulation to[2022-01-21,2022-01-25)UTC. **562034 packets are inside;126907 (18.42%) are outside**,and cannot be called ordinary normal traffic merely because no attack label exists. No timestamp reversals and no PCAP `caplen<wirelen` observations. Upstream/collector loss is **unknown**,not zero.

| Whole-recording QC category | Packets |
| --- | ---: |
| IPv4 passing the auditor's declared-length checks |406366|
| IPv6 |2256|
| ARP |224339|
| IPv4 declared length exceeds recorded frame |55980|
| Complete TCP headers among admitted IP packets |396808|
| Complete UDP headers among admitted IP packets |9900|
| ICMP/ICMPv6 headers |1870|

**55980/688941=8.13% of stored frames have inconsistent IPv4/frame lengths.** Examples have1486B recorded and captured frames but IPv4 total lengths1564,2628,2848 orlarger. All observed failures of this class are IP-total-greater-than-frame,not a shortened PCAP record. Forensic bounded reads find55937 involving TCP80/443 and43 involving SSH22. None involves telemetry5044. This materially affects the intended service traffic;it cannot be dismissed as collector-only noise.

Virtual segmentation/offload or capture/export processing is a possible explanation,**not a proven cause**. Do not replace lengths with`min(...)`,invent missing bytes,split synthetic segments or call them known on-wire packets. Strict feature admission rejects them. TCP/UDP checksums,full original segmentation and losslessness are not certified. A producer-validated representation fix or conservative quarantine of affected flows/windows/context contributions would be required before extraction. Valid unrelated protocols must remain intentional exclusions rather than global false loss alarms.

The TLS witness audit identified180 TCP streams containing these inconsistencies. Two matched attack request witnesses are in such streams;they remain flagged. “No observed length taint” is **not** a training-eligibility certificate:unknown loss,partial sessions,unmatched requests and context still require validation. [Packet/event QC](ait-pilot/packet-event-qc.json),[independent reader](ait-pilot/independent-reader.json),[length diagnosis](ait-pilot/length-diagnosis.json).

## Labels and actual matching results

Publisher labels reference **text-log lines**,not packet ordinals. The access log has8530 lines;7695 have attack annotations and835 are unannotated normal log events under the publisher contract. All7695 line numbers are unique and in range. Fourteen request lines cannot be parsed under the declared HTTP-request contract;they remain excluded. Unlabelled **packets** never default to normal.

Attack annotations are hierarchical/overlapping:dirb4462,wpscan3186,service_scan12,webshell_upload3,webshell_cmd32,escalate4;`attacker_http`7687 and`foothold`7691 are broader tags. Counts must not be summed as independent attack cases. The schedule and rules corroborate reconnaissance,webshell and command activity. These are attack-related event/intent annotations,not proof every response packet is harmful or that every exploit succeeded.

Included `rules/apache.yaml` uses URL/time/attacker identity sequences and Nmap user-agent heuristics. The combined Apache log has source IP,request,UTC **second** and status,but no client port. Its `%t` describes request start. The attacker `premaster.txt` and original key-log configuration were supplied by AIT;TShark4.4.19 successfully used them to expose recorded HTTPS requests for **ground-truth inspection only**. No key recovery,network interception or guessing was attempted.

The initial header-only/single-segment HTTP check produced207 unique normal andone unique attack witness. Rather than assuming missing labels were normal or the dataset was inaccessible,we investigated the source files and found the supplied TLS keys. This resolved most attack-event correspondence.

Final witness contract:declared victim10.143.2.4,TCP80/443,same client IP,method,exact request-target hash and UTC request-start second;unique in **both** directions of the packet-request/log join. Preserve original zero-based packet ordinal and one-based log line. TShark supplies TCP stream identity and reassembled/decrypted request evidence;multiple messages/field values,repeated same-second requests and mismatches remain uncertain. No arbitrary wider time tolerance or phase-only matching.

| Access-log event class | Unique request witness | Ambiguous | Unmatched parsed event | Unparsed request |
| --- | ---: | ---: | ---: | ---: |
| Normal |208|0|613|14|
| Attack-related |7672|12|11|0|

Attack-event match rate: **7672/7695=99.70%**. Normal-event unique witness rate: **208/835=24.91%**. TShark found8801 request rows overall;after simulation/target/multivalue checks the QC reader retains8522 observations for joining. After observed stream-length taint,208 normal and7670 attack witnesses remain without that particular flag. They are **requests,not extracted flows,windows or independently recorded examples**. Unique witnesses span145 normal TCP streams and118 attack TCP streams,all within **one inspected testbed**. No mixed labels among matched witnesses in the same TCP stream were observed;this does not certify that every other request/packet in those streams has a known label.

The matching result corroborates correspondence to the publisher's rule-based annotation. Since those original rules themselves used attacker PCAP evidence,it is not independent proof of every attack outcome. Request completion may map to a reassembly frame;it does not automatically label every packet in the conversation. We generated no fully labelled packet/flow dataset.

## The decisive label-availability shortcut

| Unique matched request | TCP80 | TCP443 |
| --- | ---: | ---: |
| Normal |207|1|
| Attack-related |1|7671|

The supplied key log enables attack HTTPS ground truth,while normal HTTPS remains largely unmatched. Some observed benign plaintext requests are easy to verify,but that does not supply comparable benign encrypted sessions. **Port/encryption nearly separates the selected labels.** Even if ports were omitted,packet sizes,handshake behavior and other statistics could reveal the same selection shortcut. Do not train,report accuracy,rebalance those rows,drop the port field or call more attack requests a cure. No classifier or hypothetical rule was evaluated as detection evidence.

The candidate request counts are about97.36% attack after the observed length-taint filter. At the stream unit,there are145 matched normal and118 matched attack streams;that different ratio shows why request rows are not flow class counts or independent samples. Repeated requests within118 attack connections and one scenario must not be split randomly. Full1s/window class distribution,duplicate feature patterns and final eligibility are **not measured**,because no feature dataset exists.

## Normal coverage and independently recorded groups

AIT describes simulated mail,web,file sharing,VPN,DNS,authentication and background activity over4–6days. Our single intranet-probe packet file does not establish ground truth for all those roles. The inspected Apache rotation supplies only a subset of its HTTP/HTTPS actions. The2256 IPv6 packets have no verified attack-label mapping in this IPv4 request pilot. Normal TLS,ARP/ICMP,other services and out-of-simulation traffic remain unlabelled at packet/action level unless further evidence justifies them. A normal role/address or absence of an attack-log timestamp alone is insufficient for a universal normal packet label.

Canonical metadata describes **eight separate simulated testbeds**:russellmitchell,fox,harrison,santos,shaw,wardbeck,wheeler,wilson. They vary dates,parameters,scan volumes and attack-step execution;shaw lacks visible DNS-log exfiltration andwheeler lacks password cracking. [Group inventory](ait-pilot/group-inventory.json). Only russellmitchell packet/log support was inspected. Other archives were not downloaded. Multiple probes/rotations/attacker captures in one testbed are correlated observations,not independent groups;AIT-NDS netflows andAIT-ADS alerts are derivatives,not extra recordings.

If this source is revisited later,group by entire testbed,including all probes/derivatives and copied material. First verify both-class and per-behavior support in each proposed partition;fit preprocessing on training only;keep future test testbeds unopened for predictive analysis. Shared generator/software/attack-chain templates still limit generalization. Eight simulations do not prove eight independent real networks. There is currently **no verified three-partition training/validation/test dataset**,and the inspected pilot is development evidence,not an untouched final test.

## Feature extraction feasibility without a fixed catalogue

| Category | What is observable | Feasibility/cost and limitation |
| --- | --- | --- |
| Protocol,address/port/flags/SEQ metadata |Ethernet,IPv4/IPv6,TCP/UDP headers on valid observations |Bounded header dispatch,O(1) per packet;IDs are internal join keys,not identity predictors. Protocol exclusions need their own counters. |
| Directional counts,byte totals,packet-size statistics |Original IP/header lengths and observed packet order |Small scalar state per admitted flow;55980 inconsistent frames prevent unqualified length/byte parity. Orientation/role/units/window contract not yet fixed. |
| Timing,span,IAT,short rates |Microsecond PCAP event times;no reversals observed |O(1) updates plus bounded bins;timestamps outside simulation excluded;missing traffic still unknown. |
| Attempts,distinct peers/services,response history |TCP flags/SEQ,tuples and timestamped arrivals |Bounded hash/expiry state;retransmission,tuple reuse,loss and causal windows must be defined. Silence is not confirmed failed authentication. |
| ARP/ICMP/control behavior |Headers are present |Cheap counters are possible;these packets have no certified action labels here. Do not force them into transport flows or label all background normal. |
| Encrypted traffic features |Outer lengths,timing,protocol and connection behavior |Observable where packet representation is valid;no passive plaintext/authentication outcome guarantee. TLS keys are offline annotation aids only. |
| HTTP content,server outcomes,local privilege changes |Some visible only after decryption or in endpoint logs |Ground truth/provenance only. Not permitted as live model inputs simply because this experiment can read them. |

These are qualitative cost estimates,not measured new-engine CPU/RAM. There is no chosen feature count and no requirement to reuse17/18 or28 features. TLS dissection/reassembly is not proposed for the lightweight runtime. Do not feed these observations to the incompatible frozen UNSW model. Any future extractor must calculate identical causal features offline/live and explicitly account for rejection,loss,context taint and missingness.

## Preparation gates if AIT is ever resumed

No preparation implementation or more acquisition is authorized by this recommendation. Before changing this NO-GO decision:

1. Establish **normal HTTPS** ground truth at the same probe and time,with client-port/connection evidence or uniquely validated connection intervals. Include normal and attack HTTP **and** HTTPS;show the port/encryption-by-class table again. Never infer benign packets from missing annotations or attacker-IP exclusions.
2. Obtain a producer-supported explanation of the inconsistent frame lengths,or quantify conservative affected-flow/window/context quarantine without destroying normal/class/behavior coverage. Do not silently normalize source packets.
3. Map request witnesses to complete connection incarnations and analysis windows;quarantine unknown/mixed requests,missing boundaries,malformed frames and ambiguous coarse timestamps. Endpoint evidence is used only for labels;feature calculations use original retained encrypted traffic.
4. Verify compact comparable observations and true both-class support across at least three separately recorded testbed groups. Do not fetch whole multi-GB archives to bypass the small-member gate. Declare the limited synthetic testbed threat model and split before predictive work.
5. Audit final class/behavior/group support,selection effects and duplicate captures/features;freeze the actual practical feature contract only after data quality passes. Report insufficient support instead of making random row splits.

Those are concrete unresolved gates,not claims that one more automatic download will fix them. The recommended action now is the isolated lab plan,which creates equivalent ground-truth logging for both classes and avoids another dataset-acquisition loop.

## Verification and local reproduction

**49 QC tests pass:**19 new AIT checks plus30 preserved Kitsune checks. Tests cover one-based labels,duplicate/out-of-range annotations,strict time/source/method/target matching,one-to-one ambiguity,original ordinals,retransmission dedup,determinism,malformed PCAP,bounded HTTP-range refusal,TShark multi-value quarantine,stream-length taint and the port/class diagnostic. Independent libpcap digest matches the full recording. Published acquisition helper validates all14 cached members without redownloading them. Preserved CTests pass14/14 with libpcap enabled,14/14 disabled and1/1 native inference. No C++/model changes or new sanitizer claim;these are Python QC changes,and the independent library/TShark binaries were not rebuilt with sanitizers. [Verification receipt](ait-pilot/verification.json).

Cloud lacked TShark. Debian4.4.19 packages were size/SHA checked against HTTPS official Debian metadata and unpacked only into the workspace,no privileged install,maintainer scripts,capture permission or system configuration changes. Release signature was not checked because gpgv was unavailable. Full offline dissection returned0,zero stderr,and took12.31s wall time under120s CPU,140s wall,1GiB address-space and64MiB output caps. **This is a forensic tool duration,not a live feature-engine resource benchmark.** [Tool provenance](ait-pilot/tool-provenance.json),[actual invocation](ait-pilot/tshark-run.json).

On Linux64 with Python3,libpcap and TShark installed,run from this branch. Roughly1GiB free is sufficient for this bounded source/cache/output reproduction;the cloud's optional unpacked tools used additional space. Raw keys/logs stay in the external temp directory. Different TShark versions may change reassembly details;compare versions and investigate,do not loosen joins to force the same count.

```bash
set -euo pipefail
python3 -m unittest tools.verification.test_ait_event_audit tools.verification.test_kitsune_audit -v
SENTINEL_AIT_PILOT=$(mktemp -d /tmp/sentinel-ait.XXXXXX)
timeout 510s python3 -m tools.verification.ait_member_acquire --directory "$SENTINEL_AIT_PILOT"
SENTINEL_AIT_PCAP="$SENTINEL_AIT_PILOT/gather__intranet_server__logs__suricata__log.pcap.1642684613"
SENTINEL_AIT_KEY="$SENTINEL_AIT_PILOT/gather__attacker_0__logs__ait.aecid.attacker.wpdiscuz__premaster.txt"
timeout 150s prlimit --as=1073741824 --cpu=120:125 --fsize=67108864 tshark -n -r "$SENTINEL_AIT_PCAP" -o "tls.keylog_file:$SENTINEL_AIT_KEY" -Y 'http.request or ip.len > frame.len - 14' -T fields -E header=y -E quote=d -E occurrence=a -E 'aggregator=|' -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.stream -e tcp.seq_raw -e http.request.method -e http.request.uri -e ip.len -e frame.len -e frame.cap_len > "$SENTINEL_AIT_PILOT/http.tsv"
timeout 180s python3 -m tools.verification.ait_event_audit --pcap "$SENTINEL_AIT_PCAP" --log "$SENTINEL_AIT_PILOT/gather__intranet_server__logs__apache2__intranet.smith.russellmitchell.com-access.log.2" --labels "$SENTINEL_AIT_PILOT/labels__intranet_server__logs__apache2__intranet.smith.russellmitchell.com-access.log.2" --tshark-http "$SENTINEL_AIT_PILOT/http.tsv" --output "$SENTINEL_AIT_PILOT/qc.json"
timeout 130s python3 tools/verification/ait_libpcap_check.py --pcap "$SENTINEL_AIT_PCAP" --output "$SENTINEL_AIT_PILOT/independent.json"
```

The promoted downloader was exercised against matching cached source files and mocked range responses;the original cloud acquisition used the same bounded range/CRC logic before observation hashes were available. Missing or different cached files are not overwritten as if they were verified. Resume uses the declared compressed member offset and rechecks complete integrity. A failing command/partial output is not a completed recording or valid dataset.

All older tracked code,models,benchmarks,experimental reports,branches,raw caches and Git bundle are preserved. Only new QC tools/receipts and explicit current documentation updates are published on the experimental branch. No labelled ML rows,model fitting,feature-engine implementation or lab setup occurred.
