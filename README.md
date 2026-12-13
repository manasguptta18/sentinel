# SENTINEL — passive real-time monitoring prototype

**Live ML feasibility checkpoint:** The cached IoT-23 packet/log pairs produced a session-separated seven-feature Random Forest baseline, but its impressive validation/test scores rely on one repeated 60-byte SYN pattern. Malicious UDP, ICMP and IPv6 support is absent. [The packet-derived audit and measured result](docs/realtime-ml/REPORT.md) therefore conclude **NO-GO for deploying this model**. Live monitoring continues to use the working, clearly identified rule sensor; Manual Check still uses the preserved completed-flow ML model.

SENTINEL is a **passive, experimental network intrusion monitoring prototype** for a Linux laptop. Its native C++ sensor selects the active Ethernet interface, captures IPv4 and IPv6 TCP/UDP/ICMP packets, and emits one-second source/destination/protocol summaries. Transparent rate and connection-attempt rules identify suspicious windows. The loopback dashboard has two pages: **Live Detection** for packet activity, Start/Stop, charts, alerts and resource statistics; **Manual Check** for the preserved nine-feature native ML classifier and its development evidence. SENTINEL never blocks packets.

**Live monitoring uses rules, not the frozen ML model; rule confidence is unavailable. Independent live detection accuracy is unverified.** The frozen CICIDS2017 model expects completed IPv4 TCP flows and cannot be safely applied to one-second TCP/UDP/ICMP windows. Its development results remain preserved but do not measure this monitor. See the [system guide](docs/FINAL_SYSTEM.md) and [frozen research report](docs/research/cicids-csv-first/v2/FINAL_REPORT_V2.md).

## Omarchy / Arch setup (once)

```bash
sudo pacman -S --needed base-devel cmake pkgconf libpcap libcap python
cmake -S . -B build-local -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-local -j2
sudo install -D -o root -g root -m 0755 build-local/sentinel-realtime /usr/local/libexec/sentinel/sentinel-realtime
sudo setcap cap_net_raw=ep /usr/local/libexec/sentinel/sentinel-realtime
getcap /usr/local/libexec/sentinel/sentinel-realtime
```

The root-owned sensor has only `CAP_NET_RAW`; the Python dashboard runs as your regular user and never receives capture privilege. If you rebuild the sensor, repeat `install` and `setcap`. The sensor chooses the active nonloopback broadcast Ethernet interface from the default route when possible. Monitor only an interface you are authorized to capture. If automatic selection is wrong, launch the server explicitly with `python3 -m dashboard.cic_v2_server --binary build-local/sentinel-cic-v2-predict --interface YOUR_INTERFACE`.

## Launch (one command)

```bash
./sentinel
```

Open **http://127.0.0.1:8766**, then press **Start monitoring**. The sidebar switches between Live Detection and Manual Check without stopping capture. Use **Test Sound** to check your browser output and adjust volume or mute. Press **Stop** before closing; Ctrl+C also stops the owned sensor. Capture automatically ends after five minutes or 100,000 packets. There is no attack generation, injection, or blocking behavior. The [laptop benchmark procedure](docs/FINAL_SYSTEM.md#laptop-tests-still-required) records actual results; no laptop capture result is claimed from cloud tests.

---

# SENTINEL — known-family v2 development prototype

The [versioned final roadmap](docs/research/cicids-csv-first/FINAL_ROADMAP_V2.md) and [measured v2 report](docs/research/cicids-csv-first/v2/FINAL_REPORT_V2.md) describe a new, narrow CICIDS2017 study on `research/cicids-csv-first`. A 500-tree nine-feature forest met the frozen **development** target on three supported attack families. A 105-node native tree reduced serialized model bytes by 99.94% with 1.16/1.53-point aggregate recall losses on validation/development holdout. It runs through a bounded passive shadow path and a [separate dashboard](dashboard/README.md). **There is no fresh independent test or measured live detection accuracy.** The consumed Friday cohort was not reused. The earlier cross-family failure, UNSW model and original dashboard remain preserved below.

# SENTINEL: CICIDS2017 CSV-first research branch

The [complete final report](docs/research/cicids-csv-first/REPORT.md) and [all-model comparison](docs/research/cicids-csv-first/MODEL_COMPARISON.md) cover the separate CSV-first prototype. The nine-feature C++ scorer and passive shadow capture path work in recorded and synthetic tests, but **detection quality failed**: the frozen compact LR scored 9.54% malicious recall and 10.33% false-positive rate on the consumed Friday test partition. No candidate met both 90% recall and 5% FPR targets. This is not a validated live detector. [Local build and smoke commands](csv_first/README.md) are available; the preserved UNSW model/dashboard remain below.

## Decisive CICIDS2017 context audit

[Wednesday tuple reuse is resolved](docs/research/cicids-live/decisive/REPORT.md): the legacy CSV segment absorbs a later connection after an ACK-started appendix. Source-admission-v2 fixes the short-range history check. A contiguous610,305-packet audit admits266 normal and0 malicious validation segments; ambiguous/mismatched observations remain excluded. **NO-GO for training through the original CSV-matching route.** No new model or live detector is claimed. The existing UNSW model and dashboard remain preserved.

## Latest CIC cohort preparation checkpoint

The [three-phase preparation audit](docs/research/cicids-live/cohort/REPORT.md) admits 326 packet-backed observations across three recording days: 276 normal and 50 malicious. The frozen training-readiness gate fails: Wednesday has no verified malicious observations and 162 unresolved packet/CSV mismatches. No new model was trained or tested. Training and native-model optimization remain blocked; the UNSW model and dashboard are preserved.

## CICIDS2017 TCP segment compatibility

`sentinel-cic` provides a bounded offline replay implementation of the verified nine-feature TCP segment profile. The recorded pilot matched all 125 segment identities and 1,125 feature values. The cohort assessment and replay procedure are documented with the measured results. [Engine documentation](docs/research/cicids-live/ENGINE.md)

# SENTINEL — real packet/CSV compatibility evidence

Latest [Hugging Face CICIDS2017 pilot](docs/research/cicids-live/HF_PACKET_VERIFICATION.md): **125 matched TCP legacy flow segments**,115 BENIGN/10 FTP-Patator-labelled,with1,125/1,125 exact comparisons for a proposed clean nine-feature representation. The unchanged C++ decoder agrees on3,856 source packets. Dataset ranges total90.00MiB;no whole recording or53GB download.

**Conditional GO for the separate compatibility implementation;not a trained or production live detector.** Bulk training-cohort admission,labels,other protocols and independent evaluation groups remain unverified. The completed UNSW model,optimized inference,dashboard and all earlier results are preserved. See [bounded reproduction](docs/research/cicids-live/hf-pilot/README.md). No training or production-engine changes occurred.

---

## Previous checkpoints (preserved)

# SENTINEL — live ML compatibility research

Current branch: **research/cicids-live-compatibility**. Latest [bounded packet/CSV attempt](docs/research/cicids-live/PACKET_VERIFICATION.md): obtained182 complete mirrored CSV rows with only64KiB, but no corresponding original PCAP. **NO-GO for training/live compatibility: zero packet pairs verified.** CSV arithmetic reconciles rates/IAT but reveals82 global-mean and114 average-size discrepancies; eight rows have infinite rates. These are table checks, not packet replay results.

Previous source-audit checkpoint: We are investigating a simple live classifier using available CICIDS2017 prepared data. The [FlowGuard/CICIDS2017 compatibility report](docs/research/cicids-live/REPORT.md) identifies direction, byte-layer, legacy TCP-flag, flow-lifetime and rate/preprocessing mismatches. **The CSVs cannot yet be connected correctly to the existing engine.** A small paired packet/CSV compatibility checkpoint is required before implementation or training.

This branch changes research documents only. The completed UNSW model, optimized C++ inference and [offline dashboard](dashboard/README.md) remain preserved and usable. Six cheap direction-independent measurements are proposed for verification, not fixed as a final schema. No live detector, new features or model training was implemented. All earlier reports/results remain below and on their original branches.

---

## Preserved dashboard and project history

# SENTINEL — offline classification dashboard

The experimental live-detection extension is concluded. Current branch: **dashboard/offline-demo**, a college demonstration of the frozen 179-node UNSW-NB15 Decision Tree and optimized C++ inference pipeline.

The responsive dashboard accepts all 27 required features, provides two validation examples, calls the actual C++ predictor and displays classification, malicious probability and measured inference time. Historical accuracy, pruning and native resource evidence are clearly separated from current timings. **This is an offline network intrusion classification prototype; it does not capture traffic or protect a live network.**

```bash
python3 -m dashboard.build
python3 -m unittest dashboard.test_dashboard -v
python3 -m dashboard.server
# Open http://127.0.0.1:8765
```

Requires Python 3 and a C++20 compiler; no Python ML library or Node runtime. Read the [dashboard instructions](dashboard/README.md) and [acceptance report](docs/dashboard/REPORT.md). Original engines, model, benchmark kit and previous research remain unchanged. The final test is permanently consumed and was not reused.

---

## Preserved project and research history

The following earlier scope describes historical work, not the current dashboard task.

# SENTINEL

SENTINEL’s current priority is a **functional passive live network intrusion detection system** on Linux. Previous model-compression research and the frozen compact binary classifier are preserved. The current checkpoint is a compatibility audit, with no new extraction or model changes.

Read the [27-input live compatibility audit and practical plan](docs/ml-research/LIVE_COMPATIBILITY_AUDIT.md): the existing one-second28-feature packet engine is **not a validated input source for the frozen UNSW tree**. Eight inputs have reusable building blocks, nine need header/timing/state work, four need application semantics and six need cross-flow history. Encrypted HTTP and unresolved original extraction semantics prevent a trustworthy direct connection. Fast table inference is not live detection.

Current branch: **research/ml-first-compression**. **Model selection is complete:** 179-node pruned Decision Tree at probability>=0.6. The preregistered final 50,693-row evaluation achieved 91.81% malicious recall and 4.73% FPR, passing both frozen research targets. **The final test is now permanently consumed.** No models/thresholds, splits or learned preprocessing changed after inspection. The subsequent authorized pipeline task adds a separate standalone C++ inference program while preserving the original capture engine.

Current pipeline result: the same frozen tree now runs independently in C++ using27 required inputs/32 encoded features. Both probabilities and predictions match on all206,980 train/validation rows; the consumed final test was not accessed. See [native inference results and laptop commands](docs/ml-research/NATIVE_INFERENCE_RESULTS.md) and [standalone input contract](inference/README.md).

## Research recommendation

The UNSW publisher download returned403. We acquired **corroborated alternative copies of the prepared UNSW-NB15 pair**:257,673 measured rows,93,000 normal and164,673 malicious, with nine attack families. Both tables match separate distributions after BOM/newline normalization; this is not publisher-authenticated byte verification. Dataset selection is not restricted to the existing28 C++ features or paired raw-PCAP availability.

N-BaIoT is a useful secondary neural/device benchmark. NF-UNSW-NB15-v2, corrected CICIDS2017 and CICIoT2023 have different representation, balance, size and leakage tradeoffs. None guarantees independent real-world detection quality. Published/reference counts are not locally measured data-quality results.

- [Final held-out results, all failures, frozen model and laptop benchmark commands](docs/ml-research/FINAL_RESULTS.md)
- [Pre-test freeze and trusted artifact kit](docs/ml-research/FINAL_FREEZE.md)
- [Earlier bounded neural comparison, Fuzzers diagnosis and recommendation](docs/ml-research/NEURAL_RESULTS.md)
- [Small-model tuning, trade-offs and local commands](docs/ml-research/TUNING_RESULTS.md)
- [Original baseline quality/resources, selection and local commands](docs/ml-research/BASELINE_RESULTS.md)
- [Measured acquisition, quality audit, actual rows and local commands](docs/ml-research/UNSW_DATA_AUDIT.md)
- [All42 input features in simple English](docs/ml-research/UNSW_FEATURE_GUIDE.md)
- [Prepared-dataset comparison, recommendation and sources](docs/ml-research/DATASET_RECOMMENDATION.md)
- [Baseline models, compression methods and proposed resource/quality targets](docs/ml-research/BASELINES_AND_COMPRESSION.md)
- [No-training data audit and evaluation protocol](docs/ml-research/EVALUATION_PLAN.md)
- [Project specification](docs/PROJECT_SPEC.md) and [roadmap](docs/IMPLEMENTATION_PLAN.md)

Candidate baselines are Dummy, Logistic Regression, Decision Tree and a bounded Random Forest, with histogram boosting and a small MLP as justified alternatives. Proposed compression includes pruning, smaller ensembles, distillation and supported INT8 quantization. Actual storage, preprocessing, CPU, RAM and quality must be measured; smaller serialized files alone do not prove a cheaper detector.

## C++ engine frozen and previous work preserved

The 28-feature engine, tests/build/workflow and all historical branches/data/results remain preserved. The frozen GitHub checkpoint is [`a53714c`](https://github.com/manasguptta18/sentinel/tree/a53714c1f7e9339a73f3999f6ae57fab267b6414) on revised/phase-2-dataset-selection. [Exact source/build/test blob inventory](docs/ml-research/CPP_FREEZE.json) records the freeze. The existing capture implementation, feature catalogue and build remain unchanged. A separately authorized inference-only program now lives under `inference/` with its own CMake project; it does not integrate with capture.

The [previous README and local C++ commands](https://github.com/manasguptta18/sentinel/blob/a53714c1f7e9339a73f3999f6ae57fab267b6414/README.md), older raw-data investigations, actual laptop measurements and experimental results remain available. The proposed isolated lab and raw-PCAP acquisition path are paused. Historical consumed tests stay consumed.

## Earlier data and baseline checkpoints

A new label-blind input-group split contains156,357 training,50,623 validation and50,693 final-test rows. Exact raw and encoded input overlap is zero across partitions. The files have no session/device/time metadata, so contextual dependence and lab shortcuts remain possible.414 input patterns carry both binary labels; their original labels and all rows are preserved together. This is a limited prepared-table benchmark, not the official split or independent-network evidence.

The separate Python pipeline validates pinned sources and fits preprocessing only on training, producing196 sparse columns. Nine new tests and56 existing CTest cases across four configurations passed; the 25 frozen source/build/test/workflow blobs are unchanged. That data-audit checkpoint is preserved. The subsequent baseline comparison trained Dummy, Logistic Regression, Decision Tree and a bounded 64-tree Random Forest with one fixed configuration each. The forest is selected by the predeclared validation rule:93.81% accuracy,93.31% macro-F1,95.66% malicious recall and 9.38% false-positive rate. It is a limited research reference, not a deployment-ready IDS.

The forest model is 9,365,321 bytes and uses 148.09 MiB peak inference-process RAM on the cloud machine; batch-one preprocessing+model median latency was 6.20 ms. The naturally compact tree is 222,217 bytes and has lower false alarms, but recall drops 1.76 percentage points. Both remain important comparisons. These are measured Python/cloud results, not laptop/live-C++ measurements or compression savings. Twenty tests pass, the 25 frozen files are unchanged, and final-test predictions remain zero. See the baseline report for full metrics, per-family misses, timing caveats and one local command block. Next: review the false-alarm/Fuzzers limitations before authorizing a new validation or compression task. C++ compatibility remains a later gate.

## Earlier compact-model finding before final evaluation

A 179-node pruned tree occupies 15,657 model bytes (22,649 including the shared preprocessor), versus9,365,321 model bytes for the unchanged RF. The predeclared recall>=90%/FPR<=5% rule selects threshold 0.6:91.90% malicious recall,4.51% FPR,93.22% accuracy. Its fresh cloud pipeline median latency is3.92ms and inference-process peak RAM130.61MiB, compared with7.26ms/148.14MiB for the original RF in the same round. Common Python/preprocessing costs limit practical savings.

The same tree at 0.5 achieves95.45% recall versus RF 95.66%, but 9.98% FPR versus 9.38%; it is a useful high-recall alternative, not a pass of the earlier equivalence policy. No tested point achieved 95% recall with<=5% FPR. LR's best point has 91.36% recall/10.46% FPR and does not meet the new gate. Detailed family/source/group harms and all 112 results are published. 29 tests pass and all 25 frozen C++/build/test/workflow hashes match. See the latest report before choosing an operating budget or considering RF compression.

## Earlier bounded neural result: keep the pruned tree

Both MLPs use 196→32→1 layers and 6337 active parameters, same seed/training weights and a 30-epoch maximum. Direct selected epoch 16 after 21 epochs; distilled selected epoch 28 after 30. KD uses equal hard-label/teacher-probability targets on training rows only. Direct/KD accuracy92.57%/92.85%,recall92.99%/93.20%,FPR 8.15%/7.77% at 0.5. At 0.6, recalls 89.26%/89.86% miss the 90% target despite lower FPR. No tested neural threshold passed both recall>=90% andFPR<=5%.

Tree@0.6 remains the final research recommendation: 15,657 model bytes versus 108,587 for either MLP, 91.90% recall/4.51% FPR. Fresh pipeline p50 is3.41ms for Tree,3.34/3.35ms for MLPs; peak RSS about130.9MiB for all, so no meaningful compact-pipeline speed/RAM advantage is established. Distillation improves aggregate results modestly but Fuzzers recall at 0.5 is63.69% versus direct63.75%; it did not solve that weakness. These are cloud validation results, not production/laptop or final-test evidence. 38 tests pass; preserved models/history/frozen C++ and data hashes verified.

## Final frozen-model checkpoint

Held-out selected-tree metrics:accuracy93.07%,precision97.13%,recall91.81%,F194.40%,macro-F192.66%,FPR4.73%. Confusion matrix[[17595,874],[2639,29585]]. Test support:18,469 Normal,32,224 malicious. Selection was published before test access in e21b54b; no retuning or replacement followed. Test is permanently consumed.

The pass is limited: Fuzzers recall54.06%, source-stratum FPR3.18%/7.10%, missing independent session/device identities and related native histories still constrain generalization. No production/whole-IDS/C++/IPv6 certification is implied. Selected15,657-byte model plus6992-byte preprocessor is frozen. Fresh cloud pipeline batch1 median4.08ms and130.85MiB peak process RAM reflect Python/preprocessing overhead; they are not laptop measurements.

A 1.67 MB trusted kit now ships in repro/sentinel-final-benchmark-kit.tar.xz with all nine pretrained models, preprocessor and 2048-row validation-only workload. No dataset download/retraining/test access is needed for laptop resource reproduction. See the final report's simple commands and SHA256 verification. 47 tests pass; 25 C++/build/test/workflow blobs and earlier source/artifacts remain unchanged. The next task is laptop resource validation, not further selection on this test.
