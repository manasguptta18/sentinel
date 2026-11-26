# Phase 3 real-data feasibility: negative generalization result

This experiment uses real captured traffic from documented laboratory IoT devices. It is an early feasibility result, not production-network validation. All models and the feature schema were fixed before evaluation. No test-set tuning, feature additions or Phase 4 work followed these results.

## Authoritative license and provenance

The [publisher project](https://www.stratosphereips.org/datasets-iot23) explicitly links the individual scenario downloads. The [university-hosted dataset root](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/) and its README explicitly license IoT-23 under [CC-BY-2.0](https://creativecommons.org/licenses/by/2.0/). The [canonical Zenodo release](https://zenodo.org/records/4743746) declares CC-BY-4.0. These establish an authorized direct distribution and attribution requirements. They do not establish byte equivalence to the full archive or an individualized permission email. Older scenario authorization notices and the license-version difference remain recorded. We preserve attribution under both published licenses and redistribute no raw data.

Attribution: Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga, *IoT-23: A labeled dataset with malicious and benign IoT network traffic*, Version 1.0.0, Stratosphere Laboratory (2020), DOI 10.5281/zenodo.4743746. Acquisition URLs, observed downloaded/expanded SHA-256 hashes and byte counts are pinned in [the extended lock](../datasets/iot23-feasibility.lock.json). [Provenance evidence](reports/iot23-provenance.json) records the publisher license quotation and device evidence. Hashes pin observed source bytes, not publisher-signed integrity attestations.

The screened collection accounts for 525,839,692 artifact bytes including reused inputs. Downloads succeeded once and remain cached. Two sources are intrinsically truncated despite complete pinned HTTP byte counts: scenario 42 ends with `tried to read 91 captured bytes, only got 45`, and the Echo scenario 5 ends with `tried to read 381 captured bytes, only got 140`. Both entire captures were rejected. Neither was repaired or converted into a trusted prefix. Scenario 42 also has a README generic-name41 discrepancy. [Screening report](reports/iot23-v2-screening.json).

## Matching investigation and eligibility

The initial pilot accepted 17,378 of 61,883 candidate windows and quarantined 71.92%. The confirmed defect was treating every missing Zeek duration as an indefinitely active interval. Zeek documents ts as first-packet time and orig_pkts/resp_pkts as packet counts. When those explicit counts sum to exactly one, the interval is the single timestamp. The matcher now uses that point interval, with zero tolerance. It rejects multiple observations claiming the same singleton source, conflicting candidates and nonzero missed_bytes. Missing duration without singleton evidence remains ambiguous. Original labels, lines, UIDs and row hashes stay intact. The observed publisher det_label header alias in scenario 34 is accepted without changing source evidence.

On the identical cached initial pilot, this correction yields 27,183 accepted windows (14,806 benign, 12,377 malicious), leaving 34,700 quarantined (56.07%). It recovers 9,805 previously excluded windows. Most remaining Torii exclusions are original nonzero missed_bytes and remain excluded. Hakai still supplies 12,333 of these 12,377 malicious pilot windows, so simply adding those rows would retain severe source dominance. Hakai is excluded from all evaluation partitions because its device identity is unverified.

The Mirai capture contains 57,489 fragmented packet rejections. Existing coverage degradation excludes affected/subsequent windows. Data quality rules were not relaxed. Packet joins now skip already incomplete windows and explicitly count coverage_incomplete. This avoids expensive joins that cannot produce eligible training rows. Deduplicated correction intervals and source-line indexes address a real bounded-processing failure: the initial larger-session attempt hit its 300-second SQLite deadline. Optimized processing completed within the configured bound. Independent cached-pilot comparison produced byte-identical labelled CSV before and after this optimization.

## Final usable collection and protocol

| Capture | Documented device | Partition | Benign windows | Malicious windows | Candidate windows |
| --- | --- | --- | --- | --- | --- |
| CTU-Honeypot-Capture-4-1 | philips-hue | test | 4886 | 0 | 5028 |
| CTU-Honeypot-Capture-7-1_Somfy-01 | somfy-gateway | validation | 1167 | 0 | 1169 |
| CTU-IoT-Malware-Capture-20-1 | rpi-01 | validation | 3632 | 23 | 20946 |
| CTU-IoT-Malware-Capture-21-1 | rpi-05 | test | 4108 | 21 | 21394 |
| CTU-IoT-Malware-Capture-34-1 | rpi-02 | train | 1756 | 8595 | 19608 |

The final collection accepts 24,188 of 68,145 candidates and quarantines 43,957 (64.51%). The evidence audit rechecked 224 accepted windows, including every eligible validation/test malicious window. All five PCAP digests are distinct. Exact source-start timing anchors are retained. [Complete quality report](reports/iot23-v2-quality.json).

The [frozen protocol](../datasets/protocols/iot23-v2.json) binds dataset SHA-256 d81610e80d17676aaf79497c5e5c4cf646bc1400f53a89a2fde5e0b67faaaa6d, the quality digest, device/session/capture/digest components, assignments, support threshold, sampling, seed, feature whitelist, decision thresholds and selection rule. RPi01, RPi05 and RPi02 identities come from original origin-device declarations, not inferred IP independence. Somfy subcaptures are one device/capture group. The unavailable Echo test source was replaced by Hue before model fitting. The known RPi sources were separated only after explicit device documentation was verified.

Training has 1,756 benign and 8,595 malicious windows from RPi02/Mirai. Validation has 4,799 benign and 23 malicious windows from RPi01/Torii and Somfy. Test has 8,994 benign and 21 malicious windows from RPi05/Torii and Hue. No session, documented device or duplicate-capture component crosses partitions. This is five devices, not five independently collected environments. RPi01 and RPi05 share laboratory infrastructure, Torii family and adjacent capture dates, which limits independence of behavior.

Training retains a 200,000-row memory bound. For larger inputs, deterministic lowest-SHA256(row_id|42) selection applies equal group/class quotas, with no validation/test sampling. This run uses all 10,351 training rows because it is below the cap. Selection IDs and stratum counts are recorded. Prediction uses batches of 4096 with a hard 200,000-row per-partition memory limit; larger evaluation partitions fail explicitly. SQLite has a 16 MiB cache and file-backed working data. Content-addressed session checkpoints survive later capture failure and are verified before reuse.

Dummy uses the training prior. Logistic Regression uses training-only StandardScaler, balanced classes and max_iter1000. Decision Tree uses depth8, min_samples_leaf2 and balanced classes. Random Forest uses 100 trees, depth12, min_samples_leaf2, balanced classes and one worker. Seed42 and default estimator thresholds are fixed. No model emitted a fit/convergence warning. Eco uses protocol, packets, ip_bytes and minor_direction_fraction; Precision uses all ten schema features. Addresses, ports, IDs, source times and label metadata never enter predictors.

Selection maximizes validation macro-F1 with each independent group given equal total weight. Exact ties prefer Eco, then Dummy, Logistic Regression, Decision Tree, Random Forest. Selection is persisted exclusively and fsynced before test feature rows are loaded. The eight fixed comparators are then evaluated once, with no test-driven selection. A regression checks that ordering and prevents reuse of the output directory. [Selection evidence](reports/iot23-v2-selection.json).

## Measured baseline results

Precision Logistic Regression was selected on validation equal-group macro-F1 0.607502, tied with the Precision tree/forest and preferred by the declared rule. Its pooled validation macro-F1 was 0.734442. Test comparator results below were not used for selection. PR-AUC means positive-class average precision, not trapezoidal interpolation.

| Tier / model | Validation equal-group macro-F1 | Test macro-F1 | Malicious recall | Malicious precision | PR-AUC/AP | Benign FPR | Test confusion [[TN,FP],[FN,TP]] |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Eco/Dummy | 0.003137 | 0.002324 | 100.00% | 0.2329% | 0.002329 | 100.0000% | [[0, 8994], [0, 21]] |
| Eco/LogisticRegression | 0.455815 | 0.420179 | 100.00% | 0.7775% | 0.007497 | 29.7976% | [[6314, 2680], [0, 21]] |
| Eco/DecisionTree | 0.462221 | 0.420179 | 100.00% | 0.7775% | 0.007422 | 29.7976% | [[6314, 2680], [0, 21]] |
| Eco/RandomForest | 0.504178 | 0.420220 | 100.00% | 0.7778% | 0.007431 | 29.7865% | [[6315, 2679], [0, 21]] |
| Precision/Dummy | 0.003137 | 0.002324 | 100.00% | 0.2329% | 0.002329 | 100.0000% | [[0, 8994], [0, 21]] |
| Precision/LogisticRegression | 0.607502 | 0.420591 | 100.00% | 0.7804% | 0.007503 | 29.6865% | [[6324, 2670], [0, 21]] |
| Precision/DecisionTree | 0.607502 | 0.420591 | 100.00% | 0.7804% | 0.007450 | 29.6865% | [[6324, 2670], [0, 21]] |
| Precision/RandomForest | 0.607502 | 0.420261 | 100.00% | 0.7781% | 0.007575 | 29.7754% | [[6316, 2678], [0, 21]] |

The selected model's pooled test confusion matrix is [[6324,2670],[0,21]], macro-F1 0.420591 and FPR 29.6865%. Test malicious prevalence is 0.2329%, so the Dummy AP baseline is 0.002329. Selected AP 0.007503 improves ranking over that baseline but still has very poor actionable precision. The majority-positive training prior makes Dummy predict Malicious everywhere. This reflects distribution shift rather than a useful operating point. Selected equal-group test macro-F1 is 0.429781.

### Selected-model group evidence

| Partition / group | Benign / malicious support | Macro-F1 | Malicious recall | Malicious precision | PR-AUC/AP | FPR | Confusion [[TN,FP],[FN,TP]] |
| --- | --- | --- | --- | --- | --- | --- | --- |
| validation / CTU-Honeypot-Capture-7-1_Somfy-01 | 1167 / 0 | 0.489054 | N/A | 0.000000 | N/A | 0.042845 | [[1117, 50], [0, 0]] |
| validation / CTU-IoT-Malware-Capture-20-1 | 3632 / 23 | 0.989293 | 1.000000 | 0.958333 | 1.000000 | 0.000275 | [[3631, 1], [0, 23]] |
| test / CTU-Honeypot-Capture-4-1 | 4886 / 0 | 0.312122 | N/A | 0.000000 | N/A | 0.546255 | [[2217, 2669], [0, 0]] |
| test / CTU-IoT-Malware-Capture-21-1 | 4108 / 21 | 0.988311 | 1.000000 | 0.954545 | 0.956710 | 0.000243 | [[4107, 1], [0, 21]] |

Per-group macro-F1 uses the fixed binary class set, assigning absent-class F1 zero. Pure-benign groups therefore have a maximum of 0.5 under this convention. Recall and AP are null where class support makes them undefined. Full per-group and equal-group metrics for every comparator are in [results](reports/iot23-v2-results.json).

## Weak generalization and shortcuts

All 8,595 training malicious windows are TCP. Only 102/1,756 (5.81%) training benign windows are TCP. In contrast 2,686/4,886 (54.97%) Hue benign windows are TCP. The selected model flags 2,669 Hue windows, an FPR of 54.63%. Both RPi Torii groups have mostly UDP benign traffic and single-packet TCP malicious observations. Twenty of 21 test malicious Eco vectors are the same (TCP, one packet,60 IP bytes,zero minor direction) as 5,758 training malicious windows. Those Torii metrics consequently reflect a narrow repeated traffic pattern, not broad attack detection.

Precision's extra length/timing statistics improve test macro-F1 by about 0.0004 over Eco Logistic Regression. They do not resolve the unseen benign-TCP behavior. Eco has only 76 distinct test feature vectors; Precision has 2,470. There is one conflicting-label vector group under either tier, with a minimum of one unavoidable test error for any deterministic classifier on those exact vectors. This small collision lower bound does not prove that better learning on the same features is impossible. [Descriptive shortcut audit](reports/iot23-v2-shortcuts.json).

Only 21 eligible malicious test windows remain, all from one Torii device capture; 23 occur in validation. They can be temporally correlated, so row-level binomial intervals would exaggerate independent evidence. Qualified training malicious windows comprise8,449 C&C windows and146 PartOfAHorizontalPortScan windows. The23 validation and21 test malicious windows are C&C-Torii. No qualified DDoS performance is measured. [Qualified source-label coverage](reports/iot23-v2-label-coverage.json). Most source-gapped Torii traffic and later fragmented Mirai activity are outside the experiment. Class distributions and performance therefore apply only to the qualified header-feature observation profile, with unknown upstream loss. Checksums, fragment reassembly, payload labels and production traffic coverage remain unsupported.

## Recommendation

The current feature schema has not demonstrated sufficient generalization or false-positive control for SENTINEL deployment. Keep Phase 4 closed. This is a negative feasibility checkpoint with actual held-out evidence, not successful intrusion detection.

First obtain independently documented benign TCP behavior and more usable malicious devices/families in new capture groups. Preserve this test as consumed and freeze a new untouched test for any subsequent model or feature comparison. Compare protocol-only and protocol-ablated controls on new development data to quantify the demonstrated shortcut. Only then consider a versioned C++ feature extension, such as TCP flag/state evidence or cross-flow scan behavior, where the error analysis justifies it and live reproducibility is proven. Do not infer that extra models, features or rows alone will solve the sampling and label-coverage limits.

The original pilot reports and source worktrees remain preserved. No raw data was committed, successful capture downloads were not repeated, and no models were tuned after the final test.
