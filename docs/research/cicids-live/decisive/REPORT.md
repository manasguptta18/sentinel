# Decisive CICIDS2017 context and readiness audit

6 December 2026. Branch: research/cicids-live-compatibility. Starting remote: 65e95571c466cacb19d102ee7ee80290cd1f5fb5.

**Decision: NO-GO for training or live deployment through the original CSV-matching route. Stop that acquisition strategy.** The disputed Wednesday row is resolved, a source-admission error is fixed and tested, and a substantially larger contiguous window has been audited. It still supplies no admissible malicious validation observations. No fitting, pruning, threshold selection, model export or final-test prediction occurred. This is not a completed live ML detector.

## Phase 1: resolved blocker and correction

[ROOT_CAUSE.md](ROOT_CAUSE.md) and [witness.json](witness.json) establish that row177188 represents an ACK-started TCP appendix absorbing a later reused connection. Its observed duration85,402,848us, packet counts6/4, payload totals354/11,595, maximum11,584 and initial window274 match the annotation exactly. The old9-packet SYN-started witness is a subset of the preceding legacy segment. A tuple and minute match did not identify the same segment. There is no demonstrated C++ arithmetic defect in this case, and no need to fabricate a byte/duration correction.

`source-admission-v2` reconstructs legacy state from the contiguous recording before selecting candidates. Byte ranges require120s of preceding state; the former1s history guard was inadequate. An actual capture-start offset can initialize exporter state directly. ACK/RST-started legacy segments, including those containing later SYNs, cannot masquerade as SYN-started rows. Native handshake, quality, unique-annotation and feature checks are retained. The nine-feature C++ catalogue, its arithmetic, models and threshold are unchanged. Frozen support/quality gates remain unchanged.

Historical326-row evidence remains at the previous commit and in the original cache outputs. It is not recertified by this new rule. Replaying the three earlier short range windows under v2 admits zero observations: Tuesday has one eligible but ambiguous candidate; Wednesday and Thursday have no candidates with enough history. The new output filenames contain context-v2 and do not overwrite the earlier cohort or audit. The original125/1125 replay remains numerical-parity evidence, not proof that every old byte range has sufficient producer-state history.

## Phase 2: bounded expansion and outcome

The pinned bencorn revision811c007f08d693a8a8b4226c197c138391806ce6 was reused. There were76 successful strict-range requests, including nine64KiB seek probes and67 contiguous8MiB data ranges: **562,626,560 response-body bytes,536.5625MiB**. Gzip resume-cache payloads occupy81,603,542 bytes,77.82MiB, excluding ledgers/derived metadata. The window covers **13:47:50.258947–13:52:17.257391 UTC**,266.998444 seconds. The new transfer ceiling was2GiB with a256MiB disk reserve; the attempt stopped well below both limits. No full daily recording or53GB corpus was downloaded. Earlier PCAPs, CSV members and all caches were preserved. A cache replay with HTTP explicitly disabled verifies resumability without new downloads.

| New expanded-window outcome | Count |
|---|---:|
| Packet records |610,305|
| Research-decoded IPv4 TCP/UDP records |609,549|
| Records outside the research profile |756|
| Candidate initial-SYN first-FIN segments after context/edge checks |449|
| Admitted normal segments |266|
| Admitted malicious segments |0|
| Ambiguous directed tuple/minute joins |180|
| Unresolved numeric/membership mismatches |3|

All180 rejected joins have multiple candidates, rather than no candidates. Of60 eligible segments with the documented attacker/victim endpoint roles,57 have ambiguous joins and3 mismatch. Endpoint roles alone were not promoted to labels. The other389 candidates yield266 BENIGN and123 ambiguous joins. No features, counts or closest numeric fit were used to pick a convenient annotation from an ambiguous set.

The266 admitted native vectors cover7,159 packet observations, have266 distinct exact vectors, no repeated packet observations, no reused annotation rows, no duplicate extra vectors and no conflicting vector groups. A single-class sample cannot establish cross-class separability or generalization.62 rows directly match source-derived core measurements;204 have independently reconciled non-IP frame-byte accounting differences (padding/surplus) and retain clean C++ transport payload values. The remaining3 disagreements stay quarantined, not forced to match.

Source diagnostics reconcile609,549 decoded records as529,427 in57,300 first-FIN closures,4,172 in110 active-timeout exclusions and75,950 in16,595 open-flow exclusions. There are zero observed capture-truncated records. The756 other records comprise748 unsupported EtherType observations and8 IPv4 UDP fragments. Their protocol was checked; they are excluded/unknown, never normal predictions. Potential overlapping TCP fragments are conservatively excluded by the adapter. Upstream loss is **unknown**, not measured zero. Native extraction runs on candidate source records with original bytes; the core's global coverage-loss policy is unchanged. This does not certify full mixed-traffic live capture, fragment handling or packet-drop recovery as a working detector.

The current expanded cohort is Wednesday-only, as explicitly scoped by AUDIT.json. Do not add266 to the old326 and call it a certified592-row training set. Tuesday/Wednesday/Thursday remain the proposed independent recording-day partitions; different mirrors remain the same recording. The minimum500/class training and100/class validation/test gates remain fixed. Wednesday malicious support is still0. Earlier insufficient training/test support also remains unresolved. More Tuesday/Thursday acquisition cannot fix this observed validation alignment problem, so it was not repeated. No reserved-test model performance was accessed, and no consumed UNSW test was reused.

## Corrected annotations: assessed separately

The cached, pinned [CNS2022 labeller](https://github.com/GintsEngelen/CNS2022_Code/blob/f0ce502818e59e6cd062720ab2286c5ff6f2bdec/Labelling/CICIDS2017_labelling_fixed_CICFlowMeter.ipynb) is available with observed SHA256 dd015b0a87b6beedcceef0ae06c42999d31a895c4723e724522aa80686841910. Its [preparation instructions](https://github.com/GintsEngelen/CNS2022_Code/tree/f0ce502818e59e6cd062720ab2286c5ff6f2bdec) require pcapfix/reordercap and the modified CICFlowMeter, not the original CSV producer or our first-FIN tracker. Prior research pins the reference extractor at4dd5319ad36457010d7a406505790b17a5828108. This task reused those sources rather than repeating their acquisition.

A single bounded check of the [corrected download page](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html) returned HTTP503 again; see corrected-access.json. No corresponding corrected table was obtained. Corrected source logic is not itself a verified corrected packet/label pair.

A consistently regenerated representation is technically possible, but must be a **separate protocol**, proposed name `regenerated-cic-cns2022-v1`, not a silently repaired original cohort. It must pin repairs, order, observation point, complete connection boundaries and label inheritance to native segment intervals. It must decide attempted/artefact categories before fitting and leave uncertain cases unknown. For example, the corrected web rule uses forward packet count>20 (or a specific source port), Hulk rules distinguish zero/small forward payload, and residual NeedManualLabel is converted to BENIGN. Applying these rules unchanged to different first-FIN memberships changes their meaning and can make input statistics direct label shortcuts. Do not port the residual-to-BENIGN fallback or treat every attacker-origin connection as an intrusion. Shared source devices and attack-specific days also remain shortcuts; day splitting is not unseen-device validation.

There is no certified new corrected cohort or final feature expansion in this task. Regeneration would remove dependence on legacy CSV feature values, but still requires a verified mapping and carefully defined labels. The observed original-row alignment failure is not evidence that all CICIDS2017 packets or every corrected release are unusable.

## Simplest viable next route

For the immediate lightweight live prototype, use the already prepared [two-VM isolated laptop plan](../../../experimental/live-ids/TWO_VM_LAB.md) with **own, event-backed collection**, rather than another original-CSV range campaign. This reuses the checked C++ decoder/extractor and existing client/server request logs, avoids cross-exporter memberships, and fits the previously documented laptop budget of two512MiB/one-vCPU headless guests. That budget is a setup allocation, not a new measured laptop result.

The next task should execute the harmless connectivity/isolation/capture checks locally, then define a separately versioned collection protocol before security traffic. Keep client/server event IDs, UTC intervals, TCP tuples and scenario identities as annotation evidence, outside ML inputs. Align complete captured connections with independently logged actions. Collect legitimate busy sessions and failed logins as negatives; distinguish malicious attempts from proven compromise. Use fresh recording episodes with both classes on each partition, same services/roles across classes, at least two malicious behaviours in training and the unchanged class-support/quality gates. Do not label an entire time window or IP malicious when it also contains benign activity.

The existing engine supports a restricted completed IPv4 TCP profile. SYN-only scans/floods, UDP/IPv6 or encrypted exploit contents must remain out of scope/unknown unless separately implemented and validated. A lab model, even if it meets the numerical gates, supports a lab-prototype claim rather than Internet-wide detection. If the nine measurements fail validation, report that before considering a bounded behavioural extension; do not make the lab artificially easy or use host identities as model inputs. No VM, attack traffic, local capture, model fit or new feature engine was started here.

## Verification and preservation

- 8/8 new matching/context/cache regression tests.
- 6/6 previous cohort audit tests.
- 16/16 CTest cases in each of Release/libpcap OFF, Release/ON, ASan+UBSan/OFF and ASan+UBSan/ON.
- 125 original segment identities and1,125 native binary64 replay values still match.
- 21/21 dashboard tests, calling the preserved native predictor on permitted fixtures.

Logs and CHECKS.json retain actual results. No new ML metrics, model size, native-model parity or inference-resource benchmarks exist: the training-readiness gate failed. The UNSW model, dashboard, capture/inference source, previous datasets/results and Git bundle remain unchanged. Publication is through manasguptta18 on this research branch only; all other branch heads are checked before/after.

## Reproduction using preserved caches

These commands need the existing raw caches outside Git; they do not acquire data or train. Replace paths when copying caches to another machine. Use the existing C++20 Release build or build it from the repository instructions.

```bash
python3 -m unittest discover -s docs/research/cicids-live/decisive -p 'test_*.py' -v
python3 -m unittest discover -s docs/research/cicids-live/cohort -p 'test_*.py' -v
timeout 180s python3 docs/research/cicids-live/decisive/investigate.py \
  --cache /workspace/work/cic-decisive --table-cache /workspace/work/cic-cohort
timeout 180s python3 docs/research/cicids-live/decisive/build_context.py \
  --cache /workspace/work/cic-decisive --table-cache /workspace/work/cic-cohort \
  --binary build-cic-release/sentinel-cic
python3 docs/research/cicids-live/decisive/audit_context.py --cache /workspace/work/cic-decisive
ctest --test-dir build-cic-release --output-on-failure
python3 tests/cic_pilot.py build-cic-release/sentinel-cic \
  /workspace/work/hf-cic-parity/verified-125-segments.pcap
python3 -m unittest dashboard.test_dashboard -v
```

`acquire_context.py --cache PATH` is a bounded/resumable source acquisition tool, not part of the cache-only block. A fresh cache will download536.56MiB for the exact observed Wednesday context, including seek probes. It stores compressed raw ranges outside Git, verifies strict206/range identity and cached hashes, and refuses the transfer/disk ceilings. No automatic full-day fallback exists.
