# CICIDS2017 CSV-first prototype: final report

6 December 2026. Branch `research/cicids-csv-first`, from `4c33f24535eaa516f1c857c58b55507831c5b9b2`.
**Software prototype implemented; detection-quality targets failed. No validated live detector is claimed.** CSV preparation, bounded model comparisons/optimization, native C++ scoring and passive shadow integration are working under the tests below. No further training, model/threshold changes or test-driven selection followed the final evaluation.
## Protocol and data

The new protocol was published before fitting at `7b05df070aa7287c4218b6f086db6140852f4283`. It explicitly permits CSV-only annotation training. It does not reverse the prior packet-backed NO-GO findings. All fitted models, thresholds, native parameters and numeric policy were frozen/published at `f5ec2854c936c0ffdcee42374f9a01b3bcbc3222` before test performance access. The test ledger is now consumed.

Original-style 85-column labelled members came from the pinned, unofficial bencorn mirror revision811c007f08d693a8a8b4226c197c138391806ce6. Existing Tuesday,Wednesday andThursday-morning CSVs were reused; only missing Thursday-afternoon/Friday CSV members were acquired through bounded resumable ranges. No new PCAP acquisition/matching campaign or53GB download occurred. Member CRC,size and observed SHA256 were checked; these establish mirror byte integrity, not publisher-authenticated ground truth. UNB research/citation terms and prior provenance reports remain applicable. See DATA_AUDIT.json for each member and exclusion counter.

| Partition | Recording days | Normal | Malicious | Eligible rows |
|---|---|---:|---:|---:|
|train|Tuesday+Wednesday|355,666|190,547|546,213|
|validation|Thursday|189,933|2,196|192,129|
|test|Friday|176,958|242,193|419,151|

Fitting used 200,000 rows, exactly 100,000/class, with deterministic recording-day/family-aware sampling and no replacement. Full class/family distributions and the sample-index hash are frozen. Monday is unused. Training contains FTP/SSH brute force and Wednesday DoS/Heartbleed; validation contains web attacks/infiltration; final testing contains Bot,DDoS,PortScan. These deliberately disjoint families make this a difficult cross-day generalization task. Same lab/devices/generator remain shared; this is not unseen-environment validation.

| Partition | Duplicate extra vectors | Conflicting-label vector groups |
|---|---:|---:|
|train|100,620|362|
|validation|71,555|70|
|test|191,794|285|

Cross-partition equal-pattern counts: train-validation=4,214, train-test=4,166, validation-test=3,344. These are exact nine-value patterns, not proof of copied packet captures. Valid duplicates/conflicts were retained without majority relabelling. Identical inputs with conflicting labels cannot be perfectly separated by any deterministic classifier using just these inputs. The final report also evaluates patterns absent from all development data.
## Features and implementation

All nine values are produced by the existing C++ `cic::finalize` through sentinel-cic-features, not independent Python feature formulas. Given integer-microsecond durationD, countsF/B,total payloadS and maximumM: D/1e6,F+B,S,M,S/(F+B),(D/1e6)/(F+B-1),min(F,B)/(F+B),S/(D/1e6),(F+B)/(D/1e6). No artificial duration floor is used. Invalid/unrepresentable statistics,zero/over120s duration,one-direction/non-TCP rows and unknown labels are excluded. Legacy flag columns,buggy global means/average sizes and rounded published IAT/rates are excluded. Addresses,ports,day,labels,family and capture identifiers never enter model inputs.

The native model uses the frozen training-only log1p/StandardScaler/LR coefficients. No Python,ONNX or ML runtime is needed for inference. The optional capture adapter reuses the existing checked decoder/bounded cic::Engine and a shared classic-PCAP replay parser. The old sentinel-cic CLI behavior and original28-feature/UNSW/dashboard implementations remain separate.
## Model selection, compression and actual results

The predefined experiment compared Dummy,three bounded Decision Trees,32-tree bounded RF,LR,two pruned trees,two RF prefixes and a top-four tree refit. Seed1729,one thread,training-only transforms. Validation permutation/median perturbations used10000 fixed validation rows; independently perturbing correlated derived features can create unrealistic vectors, so these are sensitivity checks, not causal importance. Training impurity importance used for the top-four refit is also retained in FROZEN.json.

No candidate reached90% malicious recall with <=5% FPR on validation. The frozen resource policy retained LR@0.7. The four-feature tree had stronger validation recall6.56%/FPR4.32%, but exceeded the policy’s allowed FPR increase relative to the LR baseline. Thus selected means the preregistered compact experimental scorer, **not the best detection model**. This fallback is a limitation; it was not rewritten after seeing performance. No model is recommended for security decisions.

| Model | Threshold | Validation recall % | Validation FPR % | Test recall % | Test FPR % | Test F1 % | Python model bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
|dummy|0.7|0.000|0.000|0.000|0.000|0.000|638|
|tree_d6|0.05|11.248|37.775|98.981|30.919|89.344|8,496|
|tree_d10|0.9|0.046|0.595|32.688|1.005|48.999|29,776|
|tree_d14|0.05|7.240|23.718|65.970|18.017|73.654|73,936|
|forest32|0.5|0.046|0.273|40.389|6.184|55.744|1,880,096|
|logistic|0.7|0.091|1.114|9.544|10.334|16.302|1,912|
|tree_prune_0.0001|0.05|6.330|24.266|32.750|10.508|46.644|13,296|
|tree_prune_0.0003|0.05|7.195|26.381|65.511|12.582|74.997|9,296|
|forest_prefix8|0.3|1.913|2.293|65.850|11.234|75.664|456,416|
|forest_prefix16|0.3|1.821|1.646|65.430|9.677|75.860|962,496|
|tree_top4|0.1|6.557|4.323|33.508|14.826|46.429|71,686|

No frozen model meets both targets on final testing either. Test comparisons are descriptive; none was promoted or re-thresholded using this table. The test was evaluated in one command, once per frozen model, with predictions reused for the all-row and novel-pattern summaries. The [complete model comparison](MODEL_COMPARISON.md) shows training, validation and final-test metrics for every candidate, per-family recall, feature ablation and resource costs. Full confusion matrices and macro-F1 remain in FINAL_RESULTS.json and FROZEN.json. Training-sample scores were computed descriptively from frozen artifacts after final evaluation; they were not used for model selection.

| Exported LR metric | Validation | Final test |
|---|---:|---:|
|accuracy|97.757%|43.370%|
|precision|0.094%|55.832%|
|recall|0.091%|9.544%|
|f1|0.093%|16.302%|
|macro_f1|49.479%|36.756%|
|fpr|1.114%|10.334%|
|pr_auc|0.649%|61.296%|

Selected test confusion matrix,rows=true normal/malicious,columns=predicted normal/malicious:

```text
[[158671, 18287], [219077, 23116]]
```

| Final family | Support | Predicted malicious rate |
|---|---:|---:|
|BENIGN|176,958|10.334%|
|Bot|1,956|0.000%|
|DDoS|81,497|28.118%|
|PortScan|158,740|0.127%|

The BENIGN row is FPR; the other rows are malicious-family recall. The 266,663 final rows with exact patterns absent from development yield LR recall18.148%,FPR13.114%,F127.395%. No final-test score was used for further selection.

Weak results are consistent with the deliberately unseen attack families,large day/prevalence changes,conflicting labels for identical feature patterns and limited per-flow information. These observations do not prove a single causal explanation. Neither compression nor adding source identities would establish live detection quality.

## Native parity and resource measurements

Selected and baseline LR are the same learned model: **no model-parameter compression was accepted**. Pruning/prefix/feature-selection experiments are retained, including failures. The Python artifact is1,912 bytes; exported source header1,104 bytes. Different serialization overhead is not a learned-model compression ratio. Native export removes Python runtime dependencies and keeps the same coefficients.

Parity covered196225 actual train/validation inputs and24 synthetic numerical probes. Maximum probability error9.44e-16; all real classifications matched. Four initial threshold-probe classifications differed at floating-point rounding scale. The fixed native abstention band1e-12 around threshold0.7 now returns unknown; all24 probes agree under that explicit policy. PARITY_INITIAL.json preserves failures and PARITY.json records the corrected policy result. Raw scikit-learn test metrics remain nominal-threshold metrics; native-boundary policy was frozen before test access. Final-test boundary-unknown count:0. No reserved rows were used to debug the export.

Benchmark: same2048 validation rows,512 batch repetitions=1048576 scores,5000 single-row calls,one thread,three fresh processes per implementation/model; medians below. Model/data loading and CSV parsing are outside timed inference; process peak RAM includes runtime and workload. Linux VmHWM avoids inherited getrusage high-water floors; initial records are preserved as superseded methodology. These are cloud measurements,not Omarchy laptop/live-capture measurements.

| Same LR pipeline | Python | Native C++ |
|---|---:|---:|
|Median peak RSS,MiB|118.527|1.980|
|Batch CPU seconds|0.206|0.125|
|Batch wall seconds|0.208|0.125|
|Batch latency,ns/row|198.809|118.839|
|Throughput,feature rows/s|5,029,957.353|8,414,730.893|
|Single-row API latency,ns|194,421.583|87.945|
|Busy-loop CPU,% of one core|99.782|99.990|

Native executable:28,520 bytes,dynamically linked; shared-library disk storage is not included. Median process peak RSS reduction:98.33%; batch throughput ratio:1.67x. Single-row timings repeatedly use the same first validation row; they measure warm API overhead,not network detection latency. Throughput is feature rows/s,not packets/s. These measurements exclude libpcap/flow-table capture overhead. Both busy-loop implementations naturally consume roughly one core under saturation,which is not an idle/live CPU percentage. All candidates’ Python resource measurements and native baseline/selected runs are retained in BENCHMARKS.json. Baseline/selected native coefficients are identical; timing variation between those executables is not a compression benefit.
## Passive integration and limits

`sentinel-cic-shadow --offline FILE` and `--authorized-interface NAME` feed the same checked engine and model. Live mode is Linux/Ethernet only,non-promiscuous,incoming+outgoing,262144 snaplen,1MiB capture buffer,bounded seconds/packets/flow slots. It never injects,blocks or attaches eBPF. Capture loss/errors invalidate coverage and subsequent observations remain unknown; incomplete,unsupported,timeouts and capacity exclusions have explicit counters. Provisional scores require a successful capture summary. Upstream loss remains unknown. Recorded3856-packet replay produced125 scored segments; synthetic link-time libpcap fixtures test the complete live adapter without opening a socket/interface. Actual laptop/NIC capture remains a local operator check.

**Common arithmetic does not mean common observations.** CSV flows include warm starts,appendices,tuple-reuse/timeout mixtures and capture-surplus bytes. The engine admits checked IPv4 TCP initial-SYN/handshake first-FIN segments with clean transport payloads. A2-packet scan in CSV can be scored in dataset evaluation while the runtime correctly reports it unknown for missing handshake. UDP/IPv6,SYN-only scans,unsupported links and unfinished sessions have no validated model coverage. Scores arrive at first FIN,not during ongoing traffic. Offload/capture point and source-generator shifts remain. Do not report dataset accuracy as live accuracy,calibrated intrusion probability or whole-network coverage.

No VMs,attacks,real cloud capture,new feature catalogue or modifications to UNSW inference/dashboard were performed. The existing college prototype remains available. This branch is useful as bounded capture-to-native-model plumbing and an honest failed generalization experiment. Before security deployment,a new declared study must validate useful detection and live-domain labels independently; the consumed Friday cohort cannot tune that study.

## Verification and local reproduction

Release and ASan/UBSan,libpcap ON/OFF each pass17/17 CTest groups. The CSV group has14 tests with libpcap; its four fixture tests skip in OFF builds. Recorded replay is optional if the external sample cache is absent. All125 original segment identities and1125 feature values still replay exactly. Dashboard regression:21/21. No sanitizer diagnostic was observed. Logs and [CHECKS.json](CHECKS.json) retain scopes.

Use the single native build/smoke/authorized-interface block in [csv_first/README.md](../../../csv_first/README.md). No Python ML dependency is needed at inference. Research preparation,fit,parity,benchmark and exclusive final-evaluation scripts are provided with pinned requirements. They operate on external caches; source data and pickle models are not committed. The trusted native learned coefficients are committed. The original frozen final test must not be rerun or reused for tuning.

Sources: [original CICIDS2017/terms](https://www.unb.ca/cic/datasets/ids-2017.html),Sharafaldin,Lashkari,Ghorbani2018; [pinned mirror](https://huggingface.co/datasets/bencorn/CICIDS2017/tree/811c007f08d693a8a8b4226c197c138391806ce6); [FlowGuard inspiration](https://github.com/puneetdixit200/flowguard),previously audited atcb6523d1f104f0272b7995e7bc25ff13b4f7b29c. FlowGuard’s11 features,pretrained weights and random-row experiment were not adopted. Prior packet-verification/failure reports remain unchanged.
