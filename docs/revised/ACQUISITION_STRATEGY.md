# New acquisition strategy: independent behavior before row count

28 November 2026 (Asia/Kolkata). Starting GitHub commit: `ca020a5eaf88b68a5136e292dbd167b67e57b8b7`, branch `revised/phase-2-dataset-selection`.

## Decision

Stop expanding IoT-23 as the default acquisition strategy. Preserve its344,852 labelled construction rows, all quarantines, consumed tests and reports unchanged. Use it as historical plumbing/behavior evidence, not a new untouched evaluation set.

**First public target: corrected CICIDS2017, CNS2022 revision**, for an auditable IPv4 normal/attack pilot beyond IoT botnets. **Second target: AIT-LDSv2 raw enterprise testbeds**, where separate configured environments offer better prospective group diversity. ISCXIDS2012 is an older fallback with explicitly normal recording days and other attack behaviors. CIDDS's advertised public flow tables do not satisfy our raw-packet requirement. No candidate has passed a new paired PCAP/label acceptance test in this task.

Proceed toward a **credible IPv4-only baseline first**, once independent groups and reliable packet labels exist. Do not wait indefinitely for native IPv6 attack data. Preserve IPv6 decoding/tests and the159 labelled benign IPv6 windows for separate compatibility evidence; do not mix benign-only IPv6 into an IPv4 attack score or claim IPv6 detection capability.

No additional features, models, dataset bodies, lab network or benchmark measurements were implemented/generated in this task. The companion [behavioral proposal](BEHAVIORAL_FEATURE_PROPOSAL.md) describes a small future context extension and estimated resource budgets. The [isolated lab plan](ISOLATED_LAB_PLAN.md) is the bounded fallback if public pair access remains blocked. Neither is an executed experiment.

## What changed in the investigation

Earlier reports already established IoT-23, DIAD, HIKARI, UNSW and IPv6 translated-table limitations. We did not repeat those surveys, redownload their captures or revisit missing labels to increase acceptance. New work inspected the corrected CIC labelling notebook and preparation instructions, AIT raw/NetFlow releases and original labelling notebook, ISCX2012 publisher/catalog access, CIDDS publisher scope, and two original collision witnesses from existing audit data.

## Public-source priorities and gates

| Priority/source | New value for this project | Original packets and labels | Current access/size evidence | Acceptance limits and decision |
| --- | --- | --- | --- | --- |
| **1. CNS2022 corrected CICIDS2017** [S1–S4] | Daily background/normal workload plus FTP/SSH brute force, HTTP DoS/DDoS, web attacks and infiltration; less reliance on one IoT botnet. | Corrected CSV labels and public labelling logic depend on a corrected CICFlowMeter witness generated from prepared original PCAPs. UTC tuple/start/interval lineage must be established for our own windows. | Metadata/docs/code accessible. Corrected dataset index returned **HTTP503** on two bounded checks. Official raw download returned a registration form. Earlier publisher inventory lists7.8–13GB/day, not a verified compact pair. No full capture acquired. | Preferred **public pilot**, not approved training data. Five days in one lab are not five independent environments; many attack families occur on only one day. Must resolve transformed-PCAP lineage, label semantics, tuple reuse and independent class support. |
| **2. AIT-LDSv2.0 + AIT-NDS provenance** [S5–S7] | Eight configured small-enterprise testbeds with4–6 days of simulated normal activity and variable attack chains. HTTP discovery/webshell, remote command execution and DNS exfiltration can broaden behavior. | LDS includes actual PCAPs, host/application logs, deployment configs and line-referenced attack labels. NDS is a Tstat-derived TCP/UDP table, not the raw source. Direct flow/packet labels require cross-checking roles, time and server evidence. | Official Zenodo metadata accessible. Smallest LDS archive `russellmitchell.zip`: **7,132,670,599 bytes**, about14GB unpacked per publisher. Raw license **CC-BY-NC-SA-4.0**; NDS derivative separately **CC-BY-4.0**. No archive acquired. | Stronger **group-diversity candidate** if a bounded corresponding member set can be obtained. Do not assume derivative license covers raw files, host log labels equal PCAP labels, or every attack step is network-visible. Shared generator still limits real-world independence. |
| **3. ISCXIDS2012** [S8–S9] | Three explicitly normal days (11,12,16 June2010), plus HTTP DoS, IRC-botnet DDoS, SSH brute force and infiltration. Different recording period from2017/IoT-23. | Publisher advertises labelled full-payload PCAPs/profiles. Exact paired annotation schema, clock conventions and tuple/time matching remain to be checked; XML label availability must be verified in the actual release, not assumed from secondary descriptions. | Official download returned a registration form. Publisher daily sizes sum84.42GB; IMPACT catalog says78.6GB. Sizes are advertised and inconsistent, not measured transfer costs. | Older **fallback**, potentially useful for controlled IPv4 comparisons, not current-threat coverage. Multi-day same-testbed traffic still needs grouped support and source-shortcut audit. No compact validated pair or release license verified here. |
| **Reject as present raw source: CIDDS001/002** [S10] | Weeks of simulated business behavior, known attacker/victim/time, DoS/brute force/scans; useful methodology for lab workload design. | Publisher describes labelled NetFlow datasets, anonymized public IPs; non-anonymized data available on-site by request. No corresponding public raw PCAP/label pair verified. | Publisher advertises384MB/204MB flow ZIPs. No archive acquired. | Do not reconstruct packets or our28 features from flow tables. Use generation concepts only; no need for OpenStack or other infrastructure in SENTINEL. |

The priority is a new normal/attack pair with usable labels, not every listed attack or all native dataset features. AIT's local password cracking/privilege escalation may have no distinguishable network evidence. Application attacks with successful TCP handshakes may remain indistinguishable to header statistics. Broader data must test those limits rather than imply guaranteed detectability.

### Exact CIC revision findings

Inspected, but **did not execute**, the following sources:

- `GintsEngelen/CNS2022_Code` revision **`f0ce502818e59e6cd062720ab2286c5ff6f2bdec`**, `Labelling/CICIDS2017_labelling_fixed_CICFlowMeter.ipynb`, SHA-256 **`dd015b0a87b6beedcceef0ae06c42999d31a895c4723e724522aa80686841910`**. Use the `fixed_CICFlowMeter` labeller for this correction family; `original_version` scripts are comparison experiments.
- The referenced corrected `GintsEngelen/CICFlowMeter` head at inspection was **`4dd5319ad36457010d7a406505790b17a5828108`**. This identifies inspected code; it does **not** prove that every downloadable CSV was generated by that revision. Pin producer/release correspondence before use.
- README preparation requires `pcapfix` then `reordercap`, and default flow/activity timeout arguments120000000/5000000 (microsecond-based120s/5s settings). The tool's UTC microsecond output differs from old local-time/precision assumptions. Our own features remain one-second windows,100ms lateness and the existing units/float32 conversion.
- The label notebook matches **flow start** time against inclusive attack intervals and applies directed IP/port filters plus payload/packet-statistic predicates. It does not label every packet by checking whether its timestamp falls in a scenario schedule. After rules, `NeedManualLabel` becomes `BENIGN`; this residual default is a dataset assumption, not an independently verified normal packet witness.
- Web/DoS labels sometimes depend on packet counts or lengths. High later classifier performance could partly recover the annotation rule. Those attributes are label construction evidence, not independent proof of exploit success. Keep attempted-category, attacker identity, schedule and rule IDs out of model inputs. The documentation also records attacks implemented incorrectly or failing to deny service; do not call all labelled DoS flows successful compromise.
- Corrected docs include prose/epoch/time inconsistencies. Executable code and packet/log witnesses must settle each selected interval; “corrected” is not a warranty of perfect labels.

The research authors explicitly caution against treating “Attempted” as a separate ML class and recommend a preprocessing-dependent decision. Our proposed primary **observable-behavior** pilot should quarantine all Attempted/uncertain categories initially, preserving original category and counts. Any alternative mapping (including the authors' benign recommendation) needs a frozen, justified sensitivity protocol before training. Do not silently call unsuccessful connections benign or malicious based on a desired score. This proposal does not change existing IoT labels.

### How a corrected label could reach our C++ features

1. Pin original PCAP bytes, correction/reordering provenance, source release, code revision and annotation bytes. Keep originals immutable. Reject incomplete sources under current policy. Any repair that discards/changes packets is not a trusted clean prefix; require known affected coverage or reject the input.
2. Use the source-compatible flow extractor **only as an annotation witness**, not as a replacement feature generator. Retain original packet identities, ordered tuple, TCP session boundaries, exact start/end timestamps, packet counters and any rule-specific evidence. A one-second SENTINEL window can span several original connections; one original connection can span several windows.
3. Prepared/sorted annotation records must map back to original packets through timestamp/tuple/bytes and source ordinal lineage. Do not silently sort SENTINEL's raw input to hide late traffic. Out-of-order/repair quality remains explicit; current100ms lateness cannot be replaced by an offline unlimited reorder merely to increase rows.
4. Match each admitted packet to a unique compatible source connection using session, protocol, canonical tuple and interval. Account for reverse direction, timeout splitting, reuse and timestamp precision. Millisecond or flow-start identity alone is insufficient. Keep source unmatched/default-only/Attempted/ambiguous/repair-affected observations out of supervised data unless separately verified.
5. Aggregate with the **unchanged C++28 engine**. Keep only windows whose constituent packets have compatible trusted labels and complete coverage. Never join a native long-flow feature row directly to one of our one-second rows by nearest timestamp.
6. Manually inspect a small class-stratified set and boundary/join failures before scaling. Compare packet counts and time anchors, not just a high match percentage. Keep packet/label provenance sidecars outside model inputs.

No adapter or source-compatible extractor was added or run. This is the acceptance design for a future small pilot.

### AIT-specific cautions found in the original code

The inspected AIT-NDS README directs users to raw LDS PCAPs per observation point, merges rotations per probe and extracts Tstat complete/incomplete TCP and UDP flows. AIT's host-log labels reference log line numbers; their “unlisted is normal” convention applies to that labelled log domain, not automatically to all packets.

The inspected NDS notebook uses simulation times, host roles, ports and attack times; some UDP labels fall back to **`data exfiltration`** when no earlier rule matches, while some incomplete TCP flows default to benign. These are context-specific heuristics requiring corroboration, not a rule SENTINEL should adopt. A port alone does not prove application identity or benignness. AIT's multiple PCAP observation points can duplicate the same exchange; choose one deployment-equivalent probe instead of concatenating all copies. Map application/attacker logs to tuples and exact times before labelling packets; local-only attack steps stay outside network labels.

Both AIT record licenses were checked through official metadata and differ. College research may fit the noncommercial raw license, but derived redistribution must respect its actual terms; no raw data or derivative table is redistributed in this task. [Pinned source/metadata evidence](acquisition-strategy/source-evidence.json).

## Why identical vectors have both labels

The preceding [collection audit](DATASET_EXPANSION.md) found28 exact28-value vectors with both labels, involving300,982 rows. This was not caused by rounding to fewer columns or mixing CSV order: all28 serialized values were compared as float32 values. It is not proof that the packets themselves are duplicates.

This task traced **one benign and one malicious witness from the same Muhstik recording**, avoiding an explanation based solely on different datasets. Both first windows contain exactly one60-byte IPv4 TCP SYN without ACK in canonical direction B. Counts/lengths/flags match, while all one-packet gap/spread/bidirectional statistics are zero.

| Verified source evidence | Original benign connection | Original malicious scan connection |
| --- | --- | --- |
| Source line / UID |1364 / CyZNlH1EM5HSEW9Be8|56132 / CJfafVe9pmNUBC8Uk|
| Source label/detail |Benign / -|Malicious / PartOfAHorizontalPortScan|
| Original connection state/history |REJ / Sr|S0 / S|
| Original packets / replies |1 origin,1 response|3 origin,0 response|
| Original duration |0.282941s|2.996842s|
| Placement in our one-second windows |SYN at...820.762544; response at...821.045485, next window|SYNs at...765.229333,...766.226423,...768.225175, three windows|
| Missed bytes / join |0 / unique matched|0 / unique matched|

Original raw label-row SHA-256 values were rechecked, and all connection packet events were traced in the read-only audit database. [Complete timestamps, row IDs, hashes and source witness](acquisition-strategy/collision-examples.json). We did not infer a new label or implement a behavioral extractor.

This demonstrates a concrete mechanism: **connection/host-context labels are attached to shorter windows that omit the distinguishing context**. The benign example is also a failed/refused transport connection; therefore a high “failure” count alone cannot prove malice. Retransmissions in the malicious example cross separate windows and must not be counted as three new connections without a defined attempt policy.

Additional known mechanisms are deliberate removal of peer identity from model inputs, coarse source annotation rules, actual application behavior hidden by encryption, and common SYN/ACK/size patterns. These are hypotheses for other collisions, not findings that every conflicting source label is correct or incorrect. We traced two witnesses, not all300,982 conflicting rows. Keep original labels and quality evidence; do not resolve conflicts by majority relabelling, arbitrary deduplication or adding identifying IPs/ports.

The existing28 features are not proven sufficient or insufficient for every task. They demonstrably cannot distinguish these identical local observations by themselves. [A bounded context proposal](BEHAVIORAL_FEATURE_PROPOSAL.md) targets that limitation without deep packet inspection or stream reconstruction. It remains unimplemented and unmeasured.

## IPv4 baseline: yes, with a narrow claim and fresh evidence

An IPv4 baseline is scientifically credible **without IPv6 attacks** if the evaluation population and claim are explicitly IPv4 TCP/UDP at the chosen observation point. It does not become credible merely by deleting IPv6 rows from the present collection.

- Freeze an IPv4-only cohort before fitting anything. Exclude IPv6 from the primary data/metrics and separately count out-of-scope records. `ip_version` is constant4 in this cohort; omit it from a future selected model or document its constancy. Do not use benign-only IPv6 as an easy class shortcut.
- Require normal and malicious support in independent grouped training, validation and untouched test cohorts, with capture/device/scenario/derivative relationships appropriate to the claim. Do not reuse consumed IoT tests. A single CIC attack day cannot establish unseen-day performance for that family; report support failures explicitly.
- Keep both labels in each source/group where possible; avoid “source A is normal, source B is malicious.” Retain normal failed connections, high-fan-out legitimate traffic and busy servers as counterexamples. Separate source generalization from temporal holdout within one testbed.
- Freeze feature order/units/window, source-quality rules, transformations, any behavioral warm-up and model-selection/test-use protocol. Keep packet/capture identifiers, native annotation rules and attempted metadata out of model inputs. Purge temporal overlap/context histories across split boundaries; do not import future outcomes into present-time features.
- Report precision, recall, macro-F1, PR-AUC, false-positive rate, confusion matrices and per-group support when later training is authorized. Count unknown/incomplete/unsupported observations separately. No such scores are produced here.
- First compare a valid uncompressed model and its compressed version on exactly the same frozen input plan, test population and laptop. Measure model bytes, inference CPU/RAM/latency and feature-extraction costs separately. Do not change feature sets during a compression comparison and attribute the result solely to compression.

IPv6 software compatibility remains maintained; **IPv6 detection validation becomes a later evidence gate** rather than a reason to fabricate a dual-stack training set. Current dataset readiness remains blocked and unchanged.

## Bounded next acquisition, with a stop rule

1. Make one corrected CIC2017 metadata/access pass against the exact CNS2022 release; reuse this task's code/provenance findings. Obtain a legally usable corresponding complete PCAP/annotation sample, preferably one normal period and one new behavior such as SSH/FTP brute force or HTTP resource abuse. A rotating capture member or publisher-authorized complete chronological slice is preferable to a full day.
2. Target at most256MiB per pilot pair and at most two class-bearing pilots before deciding the join gate. This is a proposed small-pilot budget, **not** evidence that such a publisher slice exists. Do not download arbitrary HTTP byte prefixes and call them PCAP samples. Author-provided time slices need all observed traffic, both directions, full source lineage and boundary/context margins; filtering out peers or responses changes the proposed behavioral statistics.
3. If no paired bounded member is available, use AIT metadata/member lists or request a legitimate corresponding subset. Do not fetch7–26GB archives into the present workspace simply to inspect one label. Scope to one observation point/testbed at first; then obtain multiple independently configured testbeds with both classes if the gate passes.
4. Stop on503, registration, uncertain license, missing repair lineage or unverified joins. Do not repeat broad IoT-23 searches or use unverified mirrors. Current live checks: corrected index503; CIC raw/ISCX access registration forms. These are observed access outcomes, not proof that the data is permanently unavailable. No form was submitted and no messages were sent.
5. If those specific access/size/pairing issues persist, proceed to the **proposed [small isolated lab](ISOLATED_LAB_PLAN.md)** after explicit authorization to configure/run it. Preserve the public research evidence and limit resulting claims to that lab. Do not postpone model compression indefinitely while searching for a universal benchmark.

## Evidence, preservation and validation

New artifacts are documentation and small metadata/witness summaries only. Dataset counts, labels, raw captures, source caches, source code, feature catalogue, split policies and historical results were not changed. [Source evidence](acquisition-strategy/source-evidence.json) pins inspected code and official metadata; [live bounded access checks](acquisition-strategy/access-checks.json) distinguish current responses from cached research pages. No data body was acquired, no corrected source notebook executed and no performance measurement fabricated.

Existing CTest regression results for this documentation-only revision are recorded in [validation](acquisition-strategy/validation.json). No new tests were invented for prose; the existing14-case suites verify that the unchanged project still works. Published commit and live CI results are reported in the task completion message.

## Primary references

- **S1** Liu, Engelen, Lynar, Essam, Joosen, *Error Prevalence in NIDS datasets*, IEEE CNS2022: [project](https://intrusion-detection.distrinet-research.be/CNS2022/index.html), [corrected2017 documentation](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html), [tools](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html), [attempted-label policy/download](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html).
- **S2** [Pinned original corrected labelling code](https://github.com/GintsEngelen/CNS2022_Code/tree/f0ce502818e59e6cd062720ab2286c5ff6f2bdec). Inspecting it is not validating a downloaded CSV.
- **S3** [Corrected CICFlowMeter reference revision](https://github.com/GintsEngelen/CICFlowMeter/tree/4dd5319ad36457010d7a406505790b17a5828108), [earlier WTMC2021 correction history and redirect to2022](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html).
- **S4** [Original CICIDS2017 publisher](https://www.unb.ca/cic/datasets/ids-2017.html); earlier inventory evidence retained, no new bulk download.
- **S5** Landauer et al., *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems*, DOI10.1109/TDSC.2022.3201582; [AIT-LDSv2.0 official record](https://zenodo.org/records/5789064), [metadata/license](https://zenodo.org/api/records/5789064).
- **S6** [AIT-NDS original flow/reproduction release](https://zenodo.org/records/6610489), [original README](https://zenodo.org/records/6610489/files/README.md?download=1), [original labeller](https://zenodo.org/records/6610489/files/2_label_logs.ipynb?download=1). These are witnesses/methods, not SENTINEL feature implementations.
- **S7** Landauer et al., *Have it Your Way: Generating Customized Log Datasets With a Model-Driven Simulation Testbed*, DOI10.1109/TR.2020.3031317; linked by the official AIT record. Shared generator limitations remain.
- **S8** Shiravi et al., *Toward developing a systematic approach to generate benchmark datasets for intrusion detection*, Computers & Security31(3),2012, DOI10.1016/j.cose.2011.12.012; [ISCX2012 publisher](https://www.unb.ca/cic/datasets/ids.html).
- **S9** [IMPACT catalog DS-0916](https://www.impactcybertrust.org/dataset_view?idDataset=916); external record is not an alternative download authorization and has an unresolved advertised-size discrepancy.
- **S10** [CIDDS official publisher, public flow release and terms](https://www.hs-coburg.de/forschen/cidds-coburg-intrusion-detection-data-sets/), Ring et al.,2017. No raw-compatible source admitted.
