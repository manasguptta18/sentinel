# UNSW-NB15 acquisition, audit and preprocessing

**Final checkpoint:** [FINAL_RESULTS.md](FINAL_RESULTS.md) now records the preregistered held-out evaluation. The test is permanently consumed; earlier statements below about untouched/test-unused status describe their historical checkpoint only. Models and previous machine-readable results are preserved.

**Later checkpoint:** [BASELINE_RESULTS.md](BASELINE_RESULTS.md) now records authorized validation-only baseline training. Statements below about no models/training describe this earlier audit/proposal checkpoint. Source/split/preprocessing evidence remains frozen; final-test performance remains unused and no compression has been performed.

28 November 2026 (Asia/Kolkata). Continues GitHub b40620a on research/ml-first-compression. **Decision: ready for a limited prepared-table binary compression benchmark. No classifier has been trained.** We have not established independent recording-session/device generalization, publisher-authenticated file bytes or C++ deployment compatibility.

## What we obtained and how we checked it

The [UNSW publisher page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) describes the original controlled testbed, normal traffic, nine attack families and prepared subsets. It grants academic use in perpetuity with requested citations. Preserve the original academic-use conditions; a mirror's license is not a replacement. Cite Moustafa and Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*, MilCIS2015, DOI10.1109/MilCIS.2015.7348942, and the publisher's requested related references for later results. The prepared tables inherit lab labels; this audit checks their consistency, not the success of each original attack.

The publisher-linked SharePoint download returned **HTTP403 Forbidden**. We used the user-authorized alternative route: two revision-pinned prepared CSVs from ushukkla/nospammers, independently corroborated against a separate GitHub distribution for the larger table and a Figshare distribution for the smaller table. Both pairs match **exactly after removing only UTF-8 BOM and normalizing line endings**, and as parsed tables. Figshare's computed MD5 also matches its downloaded file. Figshare uploader Rajathi C is not an original UNSW author. Agreement among redistributions is strong corroboration, not proof of independent acquisition or an authenticated publisher release.

Full URLs, revisions, byte counts and SHA256 values are in [provenance.json](unsw-audit/provenance.json) and [the executable download manifest](../../ml/unsw_sources.json). No publisher-signed/checksummed per-file release was available for direct comparison. The usable pair totals **47,416,143 bytes**; all downloads including two witnesses and the feature dictionary total **95,093,968 bytes**. Cached successes are reused. No large raw capture or fallback dataset was needed.

| Preserved distributed filename | Rows | Normal (0) | Malicious (1) | Bytes |
| --- | ---: | ---: | ---: | ---: |
| UNSW_NB15_training-set.csv |82,332 |37,000 |45,332 |15,298,467 |
| UNSW_NB15_testing-set.csv |175,341 |56,000 |119,341 |32,117,676 |
| Combined |**257,673** |**93,000** |**164,673** |**47,416,143** |

These distributed filenames are opposite the publisher-stated training/testing **sizes**. We preserve source names and do not infer official roles, rename them silently or claim official-split scores. The earlier recommendation contained published reference counts; these are actual file measurements. The protocol below pools the pair and creates an explicitly different split before any model results.

## Schema and data quality

There are **45 ordered columns: id,42 inputs,attack_cat,label**. Inputs are 39 numeric fields and the 3 nominal categories proto/service/state. See [all42 features explained simply](UNSW_FEATURE_GUIDE.md), including units, dictionary aliases and unresolved extraction details. The original-style 49-field feature dictionary is useful evidence but is not an exact prepared-table implementation specification. We retain supplied features without pretending to reproduce their formulas from packets.

The accepted binary target is exactly0 normal and1 malicious; attack_cat is checked against Normal and nine known families. Unknown, blank, inconsistent or nonfinite observations cause an error; they never become normal by default. No rows were discarded, relabelled or synthesized.

| Check | Measured result |
| --- | ---: |
| Missing/blank cells |0 |
| Nonfinite numeric cells |0 |
| Binary/category mapping disagreements |0 |
| Full-row duplicates, including id, combined |0 |
| Duplicates excluding id but retaining labels/family, smaller/larger file |26,387 /67,601 |
| Combined duplicates excluding id but retaining labels/family |94,928 |
| Distinct42-input patterns |153,684 |
| Repeated input rows beyond the first |103,989 |
| Input patterns with both binary labels |414 |
| Rows in these conflicting patterns |1,758 |
| Input patterns shared by the two source files |1,302 |
| Rows belonging to shared patterns, smaller/larger file |8,541 /10,279 |

Feature equality does not prove duplicate packets or incorrect labels: coarse summaries can describe both legitimate and malicious behaviour. Repeated records affect row-weighted statistics and can overstate effective sample size. We keep observed multiplicity and original conflicting labels; all copies of a pattern stay in one partition. Later reports should include group-weighted/novel-pattern sensitivity alongside row-weighted results and investigate ambiguity without dropping difficult test examples.

`service="-"` is a real unspecified-service category, not missing data. `is_ftp_login` is documented as binary but contains0 (254,428 rows),1 (3,219),**2 (10) and4 (16)**. The 26 unusual values are preserved as numeric and flagged; their meaning remains unresolved. No hidden clipping or correction was applied.

## Frozen training, validation and final-test protocol

This is a **within-prepared-table benchmark**, not an official split or a session holdout. Pool the two pinned files in manifest order. Build each group's SHA256 from the ordered42 raw inputs using JSON strings, numeric float64 hexadecimal values and normalized signed zero. Neither labels nor IDs nor source metadata enter grouping. Compute `int(SHA256("20261128:" + group)[:8],16) % 5`: fold0 is test, fold1 validation, and2–4 training. There was no seed search, label-driven reassignment or sampling cap. Full assignments are outside Git; their SHA256 and frozen contract are in [protocol.json](unsw-audit/protocol.json).

| Partition | Rows | Normal | Malicious | Distinct input groups |
| --- | ---: | ---: | ---: | ---: |
| Training |156,357 |55,952 |100,405 |92,194 |
| Validation |50,623 |18,579 |32,044 |30,729 |
| Final test |50,693 |18,469 |32,224 |30,761 |

| Original family | Training | Validation | Test |
| --- | ---: | ---: | ---: |
| Normal |55,952 |18,579 |18,469 |
| Generic |36,555 |11,299 |11,017 |
| Exploits |26,638 |8,747 |9,140 |
| Fuzzers |14,552 |4,938 |4,756 |
| DoS |9,889 |3,165 |3,299 |
| Reconnaissance |8,753 |2,560 |2,674 |
| Analysis |1,602 |531 |544 |
| Backdoor |1,373 |487 |469 |
| Shellcode |942 |283 |286 |
| Worms |101 |34 |39 |

Raw group overlap and exact transformed-vector overlap are both **zero across every partition pair**. See [encoded-overlap.json](unsw-audit/encoded-overlap.json). Rare-family scores, particularly Worms, will have substantial uncertainty. Binary support is sufficient for a benchmark; this does not make the rare classes independent or representative.

Important remaining leakage risks: these prepared columns contain no session/device IDs, endpoint addresses or event timestamps. Sequential id values are not a trustworthy time axis. Nearby flows and the native 100-connection ct_* history can remain related across partitions; we cannot purge that history accurately without original metadata. TTL, TCP base sequence values, protocol/service/state and traffic rates may expose lab/scenario shortcuts. Random-looking group placement does not remove such dependencies. Keep this scope restriction on future results; a separate capture/source holdout is needed for broader claims.

Future rules: fit classifiers on training only; select hyperparameters, thresholds, features and compression variants on validation. Fit calibration/selection/balancing only on training. Predeclare a bounded baseline search and quality/resource selection rule before running it. Keep test predictions/performance out of decisions until the final frozen reference/selected compression comparison. Test inspection here was limited to integrity, support and the fixed transform, with **zero predictions**; the [test-use ledger](unsw-audit/protocol.json) records this. Historical tests on other datasets remain consumed.

## Actual example rows

These are four actual **training-partition** rows from the smaller source file, not fabricated records or final-test examples. Source row numbers exclude the header. [Complete45-column examples plus provenance](unsw-audit/example-rows.csv) are the only four raw dataset records committed, as specifically requested.

| Source row / id | dur (seconds) | proto | spkts | dpkts | sbytes | dbytes | attack_cat | label |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- | ---: |
|1 /1 |0.000011 |udp |2 |0 |496 |0 |Normal |0 |
|3 /3 |0.000005 |udp |2 |0 |1,068 |0 |Normal |0 |
|244 /244 |0.921987 |ospf |20 |0 |1,280 |0 |Reconnaissance |1 |
|245 /245 |0.921987 |ospf |20 |0 |1,280 |0 |Reconnaissance |1 |

The last two have identical inputs with different IDs, illustrating why id must not create artificial independence.

## Simple preprocessing implementation

[ml/unsw.py](../../ml/unsw.py) provides two commands: acquire cached/hash-checked pinned sources, then prepare a new output directory. It validates all files/witnesses/schema/targets, freezes group assignments and fits **only preprocessing, on training rows only**. There are no classifier imports, predictions or classifier-training calls.

Numeric inputs use median imputation followed by standardization. No missing numeric cells were actually imputed. Nominal inputs use one-hot encoding; unknown categories produce an all-zero block. Every validation/test category was present in training. Metadata, id, attack_cat and label are excluded through an explicit42-field whitelist. Result: **196 columns, float64 CSR sparse matrices**. Keeping float64 is an explicit baseline choice; float32/quantization/feature selection are later comparisons, not unreported alterations.

Outputs outside Git are assignments.csv, three matrices, three label arrays, preprocessor.joblib, audit.json and examples. Preserve source hashes and source-row assignments to recover family metadata for later analysis. Only load the joblib artifact you generated/trust. Two complete independent preprocessing runs produced byte-identical assignments and all three matrices; [reproducibility evidence](unsw-audit/reproducibility.json) and [full measured audit](unsw-audit/audit.json) are committed. Existing output directories are rejected, caches are never silently replaced, and incomplete staging output is cleaned on failure. Each download is capped by pinned size and a 120-second budget; use the outer deadlines below too. The implementation handles these modest tables in memory, not arbitrary multi-gigabyte datasets.

From the repository root on a Linux laptop with Python3.12 and GNU timeout (dependencies are pinned to the tested environment):

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest ml.test_unsw -v
timeout 300s python -m ml.unsw acquire --data data/unsw-nb15
# This output path must not already exist; use a new name for a second run.
timeout 240s python -m ml.unsw prepare --data data/unsw-nb15 --output artifacts/unsw-prepared-v1
python -c 'import json; a=json.load(open("artifacts/unsw-prepared-v1/audit.json")); print(a["class_counts"]); print(a["splits"]); print("Classifiers trained:",a["models_trained"])'
```

The command downloads at most about 95 MB, reuses verified cached files and does not start model training. Full CSVs, matrices and fitted artifacts are Git-ignored. Existing cloud caches are at /workspace/work/unsw-audit; do not download them again just to rerun preprocessing.

## Verification and next practical step

The nine dedicated tests cover schema/label failures, metadata exclusion, train-only statistics, unseen categories, deterministic grouping including conflicting labels, BOM/newline-only normalization, corrupt-cache preservation, output preservation and preprocessor serialization. All passed. The 25 frozen C++/build/test/workflow blobs match their inventory, and all 14 CTest cases passed in each existing Release/sanitizer configuration with libpcap enabled/disabled (**56 passes**). Archived estimator-fit tests were disabled. These are local test results, not a new GitHub CI claim; the frozen workflow does not trigger for this branch. Exact versions/output: [validation.json](unsw-audit/validation.json).

The next practical task, when authorized, is a small predeclared baseline experiment (Dummy, Logistic Regression, Decision Tree and a bounded Random Forest), followed by compression only after a credible reference exists. Use the fixed representation and protocol, report per-family support and ambiguity/shortcut sensitivity, and measure the complete preprocessing/model pipeline. No accuracy, detection-quality, latency or compression saving has been measured in this task. The C++ engine and prior branches/results remain unchanged.
