# ML-first dataset recommendation

**Checkpoint update:** The text below preserves the earlier research proposal. Acquisition, actual counts and a new pooled group protocol are now measured in [UNSW_DATA_AUDIT.md](UNSW_DATA_AUDIT.md); that report and its protocol.json supersede unexecuted acquisition/split proposals here. Subsequent authorized baseline training is recorded in [BASELINE_RESULTS.md](BASELINE_RESULTS.md); the final test remains reserved.

28 November 2026 (Asia/Kolkata). Branch: `research/ml-first-compression`. **Research only: no dataset table was downloaded/audited locally, no model was trained and no C++ code changed.** Counts below are source/reference statistics, not new SENTINEL measurements.

## Decision in simple English

**Start with the official prepared UNSW-NB15 training/testing tables.** They are a practical first benchmark for compressing a binary intrusion classifier: a manageable257,673 rows across the two files, substantial normal traffic, nine attack families and a moderate native feature set. This recommendation is independent of our C++28 features. Native packet, flow, content and contextual fields may all be considered once the actual table passes its quality audit.

Use **N-BaIoT as the first optional neural/device-oriented replication**, or a documented fallback if a verifiable UNSW prepared release cannot be obtained. Its115 numeric temporal features are now admissible; the earlier “unsuitable” conclusion concerned live C++ reproduction, which is not a present selection gate. Its narrower botnet domain, class imbalance and temporally related snapshots prevent it being the best sole general-network benchmark.

Use **NF-UNSW-NB15-v2** for a later normal-dominated imbalance/feature-representation experiment, not as an independent external test of an original-UNSW model. Consider CICIoT2023 only after the first pipeline works: it offers broader IoT attack scenarios but is much larger, heavily attack dominated and vulnerable to capture/episode leakage. Corrected CICIDS2017 remains scientifically interesting, but release-specific labels/access and annotation corrections add avoidable work for the first compression experiment.

No dataset here establishes real-world IDS quality by itself. The initial claim should be **measured quality/resource tradeoffs on a documented prepared benchmark**, with stronger group/source generalization evaluated separately when metadata supports it. Raw-PCAP availability, IPv6 attack availability, the frozen C++ feature set and the proposed laptop lab are no longer prerequisites for this ML research phase. They become later deployment-validation concerns.

## Candidate comparison

A normal row means the publisher's normal/benign annotation; a malicious row means a mapped known attack annotation. Controlled testbed labels have useful provenance but can still encode scenario errors, unsuccessful attacks or imperfect heuristics. None is a perfect independent truth source.

| Prepared dataset/version | Normal / malicious support | Features available | Label/diversity strengths | Main quality, cost and leakage limits | Role |
| --- | --- | --- | --- | --- | --- |
| **UNSW-NB15 official prepared subsets** [S1–S2] |Train175,341:56,000 normal /119,341 attack. Test82,332:37,000 normal /45,332 attack. Combined93,000 /164,673. These are reference counts to verify in actual files. |Common prepared schema has45 columns: expected42 candidate inputs plus id, attack_cat and label. Numeric traffic/flow/context fields and nominal proto/service/state. Full original collection's advertised49 features/labels is a different schema. |Publisher describes IXIA/real normal activity and generated attacks, original GT/events, nine families. Both binary classes have tens of thousands of examples in each official partition. |Single2015 cyber-range environment; artificial scenario/TTL/state shortcuts, uneven attack support and older workload. Official split is **not proven session/device independent**; subset priors differ from full data and between train/test. No exact headers, duplicates or current download bytes verified here. |**Best first benchmark**, conditional on file/label/leakage audit. |
| **NF-UNSW-NB15-v2** [S3] |2,390,275 total;2,295,222 normal /95,053 attack (96.02%/3.98%). |43 reported extended NetFlow fields, including metadata whose modelling role must be audited. Counts, lengths/rates, timing, flags, protocol/application-related information. Do not assume all43 are final predictors. |Original researchers' prepared standard-feature derivative, same nine attack families, strong normal support. |Labels inherited/transferred from the same UNSW source; not independent from canonical UNSW or v1/v3. Severe attack minority. Need remove identifiers and audit source/temporal grouping. Publisher link resolves to a file-delivery page; actual CSV not fetched here. |Later imbalance/representation experiment, not the initial small corpus or external holdout. |
| **Corrected CICIDS2017, WTMC2021/CNS2022** [S4] |WTMC2021 published post-filter table:1,657,069 benign and442,952 non-benign **including Attempted**,2,100,021 total. This is **not** a CNS2022 count; usable binary balance depends on release and Attempted policy. |Producer-dependent roughly80 flow statistics plus metadata/labels, with changes in corrected versions. Exact selected release header must be obtained. |Known normal/attack recording days and documented brute force, DoS/DDoS, web attacks, bot/infiltration; correction authors publish labelling logic and defects. |Corrected flow/state/time rules differ from original CSVs. Some rules depend on lengths/counts that become predictors; circular benchmark shortcuts possible. Days share infrastructure, attack families concentrated by day. Exact corrected index was503 in preceding task. |Useful later robustness benchmark; avoid original/corrected mixture or calling every Attempted row successful attack. |
| **CICIoT2023 prepared CSV** [S5] |Paper Table3 totals46,686,579:1,098,195 benign /45,588,384 attack, only **2.35% normal**. Counts must be reconciled with actual release/subsample. |46 native numeric inputs according to the publisher feature table: packet/rate/flag/protocol/statistical summaries. Native temporal/aggregation semantics are not our C++ schema. |105-device testbed,33 attack scenarios in7 categories; substantially broader scenarios than a two-botnet corpus. |DDoS/DoS dominates volume; scarce web/brute-force examples relative to floods. Adjacent aggregated observations/capture fragments are dependent; shuffled CSV file boundaries may not be independent sessions. Large memory/training cost and unknown original episode IDs in a chosen table. |Good later IoT replication **with episode-aware sampling**, not easiest first compression benchmark. |
| **N-BaIoT, original UCI release** [S6–S7] |UCI7,062,606 total. Paper TableIII benign counts across9 devices sum555,932; inferred attack residual6,506,674 (about7.87% normal). Per-file counts require local confirmation. |115 numeric per-packet context statistics:23 measures across five damped history scales; host/channel/socket context, means/variance/jitter/correlation. |Real commercial IoT devices deliberately infected with Mirai/BASHLITE; benign activity collected cleanly after installation. Explicit per-device files give useful grouping metadata. |Only two botnet families; not all devices have Mirai. Overlapping/decayed histories and adjacent rows make random splits optimistic. Original study is per-device benign-trained anomaly detection, **not** proof of supervised cross-device binary performance. Full dense float32 inputs alone are about3.03GiB before dataframe/copies, so chunk/limit carefully. |**Secondary neural-compression/device holdout dataset**; now viable despite frozen C++ incompatibility. |
| **NF-UQ-NIDS-v2 merged** [S3] |75,987,976 total;25,165,295 normal /50,822,681 attack (33.12%/66.88%). |Standard NetFlow-v2 representation plus original-dataset identity metadata. |Multiple parent environments and broad attack labels, potentially useful for source-holdout studies. |Too large for the first laptop experiment. Source-label/prevalence shortcuts; parent and merged tables share data. Dropping the explicit dataset ID alone does not remove source identity from traffic fields. |Later source-holdout research only; do not randomly mix parents or use Dataset as a predictor. |

**Version warning:** source collection names are not immutable versions. UQ now lists v1/v2/v3 and other representations with different counts/features; do not silently take “latest,” combine tables or assume identical labels. Some displayed newer-version totals are internally inconsistent, another reason to pin actual file statistics. This report's v2 comparisons use the explicitly named v2 tables. Prepared-file availability is not claimed from a successful HTML landing-page response.

[Machine-readable reference counts and evidence levels](DATASET_REFERENCE_COUNTS.json). No source's published accuracy is imported as our measured detection capability.

## Why UNSW-NB15 is the best starting point

1. **Manageable workload:**257,673 rows are easier to audit and benchmark repeatedly on a CPU laptop than7–76 million correlated snapshots. This is a row-count comparison, not a measured RAM/time claim.
2. **Useful binary support:**93,000 published normal examples across the prepared files support false-positive analysis better than an almost attack-only source. The balance is artificial and not representative of an internet deployment, but neither class is vanishingly small.
3. **Attack diversity:**fuzzers, analysis, backdoor, DoS, exploits, generic, reconnaissance, shellcode and worms. Labels retain family metadata for per-family malicious recall even though the model target is binary.
4. **Compression breadth:**mixed numeric/categorical tabular inputs suit linear models, trees, ensembles and small neural classifiers. We can compare pruning, distillation and quantization where each actually applies.
5. **No packet-extraction bottleneck now:**native features can be used directly. Later C++ integration must satisfy a separate reproducibility gate; it must not distort today's dataset choice.

Limitations are material: this is an older generated benchmark, not current laptop traffic. Generic/exploits dominate attack examples; reference Worm support is only130 train/44 test. Binary aggregate scores can hide complete failure on rare families. An unmodified official split is a compatibility benchmark, not evidence of independence. If an audited ready table cannot support a stronger split, state that limit rather than invent source identities.

### Expected attack support to verify

These counts are reported by the independent UNSW study [S2], consistent arithmetically with publisher partition totals. They are **not file measurements** and do not override actual source bytes.

| Attack metadata | Official train reference | Official test reference |
| --- | ---: | ---: |
| Fuzzers |18,184|6,062|
| Analysis |2,000|677|
| Backdoor |1,746|583|
| DoS |12,264|4,089|
| Exploits |33,393|11,132|
| Generic |40,000|18,871|
| Reconnaissance |10,491|3,496|
| Shellcode |1,133|378|
| Worms |130|44|
| **All attack** |**119,341**|**45,332**|

Train attack prevalence is about68.06%, test about55.06%; the full2,540,044-row original collection is reported as87.35% normal. Mixing these populations produces a different experiment. Avoid claiming a benchmark's precision is a deployment precision under a new prevalence.

## Feature/label handling is an ML question now

The prepared schema must come from the acquired header, not from a remembered feature count. For canonical UNSW the expected categorical inputs are `proto`, `service`, `state`; numeric candidates cover duration, directional packets/bytes/load/loss, packet timing/jitter, TTL/window/TCP timing, content summaries and connection-context counters. Keep the native candidate set for initial baselines; do not intersect it with C++28 or reinterpret similarly named units.

Mandatory exclusions from **model inputs**: `label`, `attack_cat`, record IDs/index columns, source-file/dataset/partition IDs and equivalent label-derived annotation metadata. IPs/absolute timestamps/direct endpoint identifiers in a richer release should be retained only for grouping/audit by default. Service/port-related behavior can be useful; audit source-specific shortcuts rather than declaring every such field forbidden because C++ does not expose it. TCP sequence-base/TTL/context fields deserve training-side shortcut/sensitivity analysis. Any exclusion/selection beyond clear metadata must be justified on development data, not test outcomes.

Use the explicit binary target when present:0 normal,1 malicious. Verify consistency with category metadata using a documented case/whitespace mapping; unknown/missing/inconsistent labels remain excluded or block the import, never default to malicious/normal. For N-BaIoT, preserve device/file/attack-family identity as label provenance, not input. For CICIoT, map exactly the known benign label to0 and validated attack labels to1; unknown names do not silently become attacks.

Nominal encoders, imputers, clipping, scaling, sampling, feature selection and dimensionality reduction must be fitted on training data only. Preserve unknown-category handling. Sparse one-hot expansion changes input width/model size; count preprocessing dictionaries and transforms in pipeline artifacts/RAM/timing. Do not compare a sparse linear baseline with an accidentally densified version and call the difference model compression.

## Label reliability and leakage risks to audit

- **Target leakage:**attack category encodes the binary answer; filename/source/row order can also reveal it. Exclude these explicitly.
- **Duplicate/near-duplicate leakage:**hash complete model-input vectors and source rows, report multiplicities and contradictory labels. Exact feature equality is not always duplicated packets or mislabelling. Group same-source repeats for internal validation; do not majority-relabel collisions or erase difficult test observations.
- **Temporal/capture leakage:**nearby flows and rolling-window samples share history. A shuffled row split can evaluate memorization of one episode. Prefer original sessions/devices/time blocks where available, with context/overlap purging. A CSV shard/file may just be a random split, not a session.
- **Identity/scenario shortcuts:**TTL, service, TCP state, traffic rate, device behavior and lab software can reveal the generator or source. Removing IPs is insufficient. Inspect per-family/group and legitimate high-load/failed-connection behavior; do not infer generalization from aggregate scores alone.
- **Annotation circularity:**rule-derived labels may use the same statistics supplied as inputs. That makes a compression benchmark possible but limits independent security interpretation. Corrected does not mean perfect; prepared does not mean leakage-free.
- **Preprocessing/selection leakage:**no SMOTE/normalization/PCA/feature ranking/dedup decision based on full-data or test performance. If balancing is justified, do it on training only and preserve validation/test prevalence.
- **Source-derivative overlap:**UNSW and NF-UNSW share source traffic; NF-UQ contains its parents. They are not mutually independent external holdouts. Comparing separately retrained compression experiments is legitimate; claiming independent transfer is not.
- **Test reuse:**published studies do not make a test unused by everyone; our requirement is untouched by our selection process. Existing SENTINEL IoT tests remain consumed and must not be repackaged as this project's fresh holdout.

The initial prepared-table evaluation protocol is in [EVALUATION_PLAN.md](EVALUATION_PLAN.md). It distinguishes official-split comparability from independently grouped generalization instead of requiring unavailable packet/session metadata to be fabricated.

## Access, licensing and next task

The UNSW publisher explicitly grants academic-research use in perpetuity, requests citations and says commercial use needs author agreement. The official source link is SharePoint; **the actual prepared files, sizes, headers and checksums were not acquired/verified in this research task**. A future audit should prefer that source; if a reputable documented redistribution is necessary, pin its provenance and observed digests and state whether publisher byte equivalence is known. Do not treat a Kaggle popularity score or a mirror's self-declared license as evidence of correctness/rights.

UCI provides a canonical N-BaIoT release/DOI and **CC-BY-4.0** with an advertised1.7GB download, making it a concrete alternative if UNSW release acquisition cannot be resolved. Do not automatically fetch/load the entire archive on a laptop. UQ researchers provide prepared NetFlow versions and citations; resolve the actual file's terms/version before use. CIC prepared CSVs have official download/citation routes; exact release/terms remain file-specific. No registration or contact message was submitted/sent.

**Next authorized scope should be acquisition and a no-training data audit of the official UNSW prepared pair**, followed by a frozen experiment protocol. Verify counts/schema/binary mapping, duplicates, metadata availability and source rights; record raw-file hashes, exclusion reasons and memory footprint. No packet capture or lab setup is needed. If the quality/source gate fails, use the documented prepared fallback rather than restart raw-PCAP hunting. Training remains a separate later task.

## Sources

- **S1** [UNSW official dataset, generation, prepared totals, feature descriptions and academic-use terms](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Moustafa & Slay, *UNSW-NB15*, MilCIS2015, and their2016 statistical study, linked by publisher.
- **S2** [Enhanced Intrusion Detection Systems Performance with UNSW-NB15 Data Analysis, Algorithms17(2),64,2024](https://www.mdpi.com/1999-4893/17/2/64), section4 published per-class subset counts. Secondary reference only; its feature/experiment descriptions mix full/subset contexts, so the actual file header must decide our schema. No model result from this paper is a SENTINEL result.
- **S3** [UQ researcher dataset/version tables](https://staff.itee.uq.edu.au/marius/NIDS_datasets/); Sarhan, Layeghy & Portmann, [*Towards a Standard Feature Set for NIDS Datasets*](https://arxiv.org/html/2101.11315v2), published DOI10.1007/s11036-021-01843-0. Current v2 table counts distinguished from v3/other derivatives.
- **S4** [WTMC2021 corrected dataset table/version history](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html), [CNS2022 correction/Attempted policy](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html). Earlier access/code investigations remain preserved on the frozen C++ branch.
- **S5** Neto et al., [*CICIoT2023*, Sensors23(13),5941](https://www.mdpi.com/1424-8220/23/13/5941), Table3 and methods; [publisher native46-feature table](https://www.unb.ca/cic/datasets/iotdataset-2023.html).
- **S6** [Canonical UCI N-BaIoT release](https://archive.ics.uci.edu/dataset/442/detection+of+iot+botnet+attacks+n+baiot), DOI10.24432/C5RC8J, CC-BY-4.0.
- **S7** Meidan et al., [*N-BaIoT: Network-based Detection of IoT Botnet Attacks Using Deep Autoencoders*](https://arxiv.org/html/1805.03409),2018, original feature/context design and TableIII. Its anomaly-detection results do not validate our proposed supervised classifier or compression.
