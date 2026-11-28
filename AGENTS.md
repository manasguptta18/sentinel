# Working on SENTINEL: ML first

Active branch: `research/ml-first-compression`. The user changed the project strategy to ML first and C++ later. The objective is a significantly smaller/cheaper binary network intrusion classifier with minimal quality degradation. Read docs/PROJECT_SPEC.md, docs/ml-research/DATASET_RECOMMENDATION.md, BASELINES_AND_COMPRESSION.md and EVALUATION_PLAN.md.

Current authorization includes one bounded baseline comparison (Dummy, Logistic Regression, Decision Tree, Random Forest), validation-only quality/resource measurement and publication using the frozen split/preprocessor. **Do not evaluate the final test, perform compression, modify C++ or provision a lab.** Read docs/ml-research/baselines/protocol.json before fitting; preserve its predeclared parameters, threshold and selection rule. The corroborated alternative acquisition and measured protocol are in docs/ml-research/UNSW_DATA_AUDIT.md. Publisher download returned403; do not describe mirrors as publisher-authenticated bytes. Read ml/unsw_sources.json and the audit before reusing cached files. No repeated successful downloads are needed.

## Preserve the frozen engine and historical evidence

- The C++ engine is frozen at GitHub commit a53714c1f7e9339a73f3999f6ae57fab267b6414 on revised/phase-2-dataset-selection. docs/ml-research/CPP_FREEZE.json inventories src/, tests/, CMakeLists.txt and the existing workflow. Do not change those frozen files in this research task.
- Preserve older branches, original checkout, raw caches, Git bundle, all source hashes, exclusions and actual experimental results. Do not rewrite history, repair old evidence or repurpose consumed tests.
- Previous C++-first phase plans/AGENTS rules are archived on their branches. Their requirement to use own C++ packet features does **not** constrain prepared ML dataset choice now. Native features need not match C++28; do not claim live deployment compatibility from table results.
- Raw collection and the isolated lab are paused. No packet injection, privileged changes or kernel attachments are authorized here.

## ML evidence and evaluation

- Prefer authoritative prepared releases; pin exact files, schema, labels, source/rights and observed hashes. Distinguish published counts from actual file audits. Unknown labels never default to either class.
- Keep attack categories, record/source/dataset IDs and label-derived annotations outside model inputs. Preserve them as provenance/evaluation metadata. Fit all learned preprocessing, sampling/selection and calibration on training only.
- Audit duplicated/contradictory feature patterns and source/time/device/episode leakage. Feature equality is not automatically duplicate packets or bad labels. Do not majority-relabel or delete difficult test observations to improve scores.
- Distinguish official-split compression benchmarking from independent session/device/source generalization. Use real groups where available; never invent missing identity metadata or call a random row split independent evidence.
- Select teacher/student/compression/thresholds on training/validation and keep the final test out of selection. A test becomes consumed after performance-driven decisions; retain a test-use ledger.
- Measure model/pipeline bytes, process RSS, CPU/latency and quality on identical inputs and declared runtime/thread settings. Proposed targets and literature results are not actual SENTINEL results. Compare one deployed model at a time; no dual-model runtime is needed.

Update progress, feature matrix and decisions when scope changes. Keep research reports, model/data artifacts and raw logs distinct: no full raw datasets/models/builds in Git. Four requested example rows are the explicit small documentation exception. Run python3 -m unittest ml.test_unsw ml.test_baselines -v for the separate preprocessing/metric/protocol tests. The measured baseline checkpoint is docs/ml-research/BASELINE_RESULTS.md. Do not overwrite historical baseline artifacts or change parameters after inspecting results without declaring a separate validation experiment. Existing no-ML CTest regressions can be rerun with archived estimator tests disabled. The frozen workflow does not auto-trigger for this new research branch; do not modify it just to imply remote validation.

Use the authenticated manasguptta18 GitHub plugin connection for authorized publication. Preserve main and all older branches; publish only this separate research branch.
