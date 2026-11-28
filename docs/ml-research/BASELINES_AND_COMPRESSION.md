# Baselines and compression experiments to propose

**Later checkpoint:** [BASELINE_RESULTS.md](BASELINE_RESULTS.md) now records authorized validation-only baseline training. Statements below about no models/training describe this earlier audit/proposal checkpoint. Source/split/preprocessing evidence remains frozen; final-test performance remains unused and no compression has been performed.

28 November 2026. **No model fitting, pruning, distillation, quantization or performance benchmark was run.** These are proposed experiments for the prepared binary dataset recommended in [DATASET_RECOMMENDATION.md](DATASET_RECOMMENDATION.md). C++ remains frozen.

## Objective and comparison

Find a model that is substantially smaller and cheaper to run while preserving the validated uncompressed model's detection quality. Compare quality and resources together; no single percentage accuracy or model-file measurement proves success.

Use one selected model at inference time. A teacher exists only during a distillation experiment, not a deployed cascade. Keep the initial framework small: Python/scikit-learn for tabular baselines; add a neural/export/runtime dependency only if the selected experiment needs it. No packages are installed by this research task.

## Baseline candidates

| Candidate | Role and expected tradeoff | Compression relevance |
| --- | --- | --- |
| Dummy majority/prior baseline |Sanity check for class imbalance; almost no computation. Does not establish detection. |No meaningful compression target. A learned model must improve relevant quality, not only majority accuracy. |
| Logistic Regression |Strong compact reference; train-only scaling/nominal encoding, limited class-weight/regularization choices. Low storage and roughly linear input cost. |Often already too small to offer dramatic gains. Include it so a distilled model is compared with a naturally cheap competitor. Sparse coefficients/representation need real runtime support. |
| Decision Tree |Interpretable nonlinear baseline; bound depth/minimum leaf support. Predict cost follows path depth, storage follows nodes. |Cost-complexity pruning and shallower trees provide a direct, simple experiment. Pruning can remove discrimination, so validate every variant. |
| Random Forest |Reliable nonlinear tabular teacher candidate. More trees/nodes increase memory and per-prediction work. |Reduce tree count/depth/leaves, prune constituent trees, or distil to a compact tree/MLP. Do not train an unnecessarily huge forest just to advertise a large compression ratio. |
| Histogram Gradient Boosting |Useful competitive tabular reference with bounded iterations/leaves; can be a strong and already compact ensemble. |Smaller iteration/leaf budgets or distillation. A trained smaller ensemble is a model-capacity variant, not necessarily a post-training compression of the identical teacher. |
| Optional small MLP |Numeric/categorical-expanded input, one or two modest hidden layers (for example64 then32 units) and binary output. Dense operations suit pruning/quantization experiments. |Structured width pruning, knowledge distillation and INT8 quantization are natural routes. Add only if validation quality/resource tradeoff warrants it; do not assume neural models beat trees on tabular data. |

Start with Dummy, Logistic Regression, Decision Tree and one bounded Random Forest. Add histogram boosting if the initial reference would otherwise be unfairly weak; add MLP when neural compression is actually being evaluated. Example candidate caps are100–200 trees and bounded depths/leaves, or100–200 boosting iterations with small leaves; these are design starting points, not selected hyperparameters/results. Set training memory/time/thread budgets before fitting, with transparent failures. Use a small fixed validation search and a few documented seeds, not a large infrastructure/tuning framework.

Select a credible reference using validation quality and a resource-aware comparison. It need not be the largest model or the one with the highest tiny score difference. Report naturally compact baselines alongside compressed variants. No teacher/student choice is final until actual data passes the audit and fitting is authorized.

## Compression techniques, in practical order

| Technique | Applicable models | Potential benefit | Limit/check |
| --- | --- | --- | --- |
| Tree cost-complexity/depth/leaf reduction |Decision trees, appropriate forest variants|Fewer stored nodes and node visits. Easy to explain and measure. |Choose pruning strength on validation; do not prune using test scores. A forest with fewer separately retrained trees is a different capacity experiment and should be labelled accordingly. |
| Smaller ensemble / tree selection |Forest/boosting|Fewer trees evaluated, smaller stored model. |Measure quality loss, estimator count and total nodes; early/truncated ensembles are not guaranteed optimal. Do not call pruning a reduction in feature-extraction cost if the input plan did not change. |
| Knowledge distillation |Forest/boosting/MLP teacher → compact tree or MLP|Student approximates teacher probabilities with a simpler predictor. |Use teacher outputs on training data only, with any additional unlabeled examples restricted to training provenance. Tune student/temperature/threshold on validation. Retain ground-truth supervision where appropriate. Teacher training cost is extra, not an inference saving. Improvement is not guaranteed. |
| Structured neural pruning |MLP|Remove whole hidden units/weights by rebuilding smaller dense matrices; potentially fewer MACs and lower model storage. |Requires supervised quality checks and possibly fine-tuning on training only. Zeroing weights in a dense matrix alone does not reduce its dimensions or runtime cost. |
| Post-training INT8 quantization |Supported dense neural/linear operator graphs and CPU runtime|FP32 weight bytes can approach a4× reduction before overhead; supported integer kernels may reduce compute. |Not a promise of4× artifact/RSS/speed. Conversion, scales, preprocessing/runtime overhead and operator coverage matter. Dynamic quantization can add activation-scaling overhead and be slower for small batches. Validate actual ONNX/operator/runtime support. |
| Quantization-aware training, later |MLP if post-training quantization misses the quality budget|May recover quality lost through quantization. |Additional training complexity; not the first experiment. It is still training and remains unauthorized now. |
| Feature/encoding selection, separate track |Any model|Can reduce input/model size and preprocessing computation. |This changes the input pipeline, so report it separately from model-only compression. Fit selection/encoding on training only; include all preprocessing artifacts. PCA can add matrix-multiply cost and reduce interpretability. |

**Do not begin with** advanced low-bit custom kernels, arbitrary sparsity infrastructure, encrypted inference, dual models or deployment controllers. Do not claim gzip/ZIP of a serialized model reduces loaded RAM or inference CPU. Float16 on a CPU may be unsupported/converted and slower; it is not automatically a good laptop optimization. No method is selected based on published accuracy from another study.

## Quantization details that affect a fair claim

ONNX Runtime's [official guidance](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html) distinguishes dynamic activation quantization from static calibration. Dynamic quantization computes scale/zero points at runtime, adding work. Static calibration needs representative **training-only** inputs; neither validation nor test data should calibrate the final artifact.

The generic INT8 pipeline is not a guarantee for tree-ensemble operators. Apply it only to a graph/operator set supported by the chosen CPU execution provider and conversion tool. Tree threshold/value compression or tree-specific quantization would be a separate validated method; do not run a dense-network recipe and claim that a forest became INT8.

For quantization comparisons, prefer FP32 and INT8 versions in the **same runtime** with the same input/output/threshold/preprocessing semantics. First validate ordinary export parity before attributing differences to quantization. If teacher and student use different frameworks, report the practical pipeline result plus runtime differences; do not imply all latency change comes from model compression.

## Proposed success envelope—targets, not results

Before training/test evaluation, finalize a validation protocol. An initial candidate envelope for discussion is:

- At least **4× smaller complete model artifact** and at least **25% lower batch-one CPU time per prediction**, with no increase in measured peak process RAM. Also report total preprocessing+model artifact size; a smaller model with a larger encoder is not necessarily a smaller pipeline.
- At most **0.01 absolute macro-F1 loss** and **0.01 absolute malicious-recall loss** (one percentage point each), with false-positive rate increase at most **0.001 absolute** (0.1 percentage point), measured on the same frozen population/threshold policy.
- Per-family recall/support and per-group results must disclose concentrated harm; an aggregate pass must not hide a rare-family collapse. Define any family-support gate before fitting;44 reference Worm test rows cannot support precise broad claims.

These are **proposed engineering targets**, not achieved values or guaranteed feasible constraints. A naturally compact good baseline may leave little compressible headroom. Freeze the final targets and selection policy before viewing final test outcomes; if the final test fails, report failure rather than adjust budgets or select another model on that test.

## What must actually be measured later

For every uncompressed/compressed pair record dataset and model hashes, input-feature/encoder ordering, libraries/export/runtime versions, laptop hardware/kernel, threads and seeds. Keep the workload identical.

- Quality: binary precision/recall for both classes, malicious PR-AUC with explicit positive class, macro-F1, confusion matrix, false-positive rate and per-attack-family/group support/recall. Thresholds chosen on validation only. Accuracy may be supplementary.
- Storage: uncompressed serialized model bytes, preprocessing bytes and combined deployed artifacts. A compressed transfer/archive size is a separate measurement. Report nodes/trees or dense parameter dimensions/operations where meaningful.
- Process resources: peak RSS and steady/load memory in separate clean processes per model. Do not leave teacher and student loaded together when comparing deployment RAM. Python/runtime memory can dominate small models.
- CPU/latency: warm-up, repeated identical inputs, batch-one and a declared batch size, process CPU seconds, wall latency distribution and throughput, fixed threads. Include feature-vector preprocessing; separately identify load/import and CSV parsing costs. Report variability rather than a single best run.
- End-to-end scope: these prepared-table experiments exclude raw packet collection/extraction. No whole-IDS, live-network or C++ savings claim follows until the later deployment/input-parity stage is validated.

Keep the baseline input pipeline fixed for the primary model-compression comparison. If feature selection or a new encoding is studied, present a separate pipeline-optimization result. All fitting, fine-tuning, student learning and calibration remain future work.

## References

[Minimal cost-complexity pruning and validation](https://scikit-learn.org/stable/auto_examples/tree/plot_cost_complexity_pruning.html), scikit-learn documentation; [ONNX Runtime quantization](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html). Hinton, Vinyals & Dean, [*Distilling the Knowledge in a Neural Network*](https://arxiv.org/abs/1503.02531),2015; Han, Mao & Dally, [*Deep Compression*](https://arxiv.org/abs/1510.00149),2015. These motivate techniques, not SENTINEL performance claims.
