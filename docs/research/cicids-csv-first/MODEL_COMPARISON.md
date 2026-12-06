# Complete frozen-model comparison

The 200,000-row training-sample scores below were computed after the one-time final evaluation from the **existing frozen artifacts**. This was descriptive verification only: no refit, threshold change, model promotion or test access occurred. Training scores use the exact fit-sample indices and frozen thresholds. Validation and final-test scores come from FROZEN.json and FINAL_RESULTS.json. The final test remains consumed.

## Training, validation and test

Each metric is a percent. P=malicious precision, R=malicious recall, F1=malicious F1, FPR=normal false-positive rate, AP=average precision/PR-AUC. The per-model confusion matrices and macro-F1 are in the linked machine-readable records.

| Model | Train accuracy | Train P | Train R | Train F1 | Train FPR | Val accuracy | Val P | Val R | Val F1 | Val FPR | Val AP | Test accuracy | Test P | Test R | Test F1 | Test FPR | Test AP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|dummy|50.00|0.00|0.00|0.00|0.00|98.86|0.00|0.00|0.00|0.00|1.14|42.22|0.00|0.00|0.00|0.00|57.78|
|tree_d6|82.63|75.05|97.77|84.91|32.51|61.64|0.34|11.25|0.67|37.77|1.04|86.36|81.42|98.98|89.34|30.92|89.85|
|tree_d10|97.08|98.66|95.46|97.03|1.30|98.27|0.09|0.05|0.06|0.60|1.13|60.68|97.80|32.69|49.00|1.00|89.61|
|tree_d14|93.59|88.81|99.74|93.96|12.56|75.49|0.35|7.24|0.67|23.72|1.27|72.73|83.36|65.97|73.65|18.02|89.57|
|forest32|97.65|98.49|96.78|97.63|1.49|98.59|0.19|0.05|0.07|0.27|1.12|62.94|89.94|40.39|55.74|6.18|86.75|
|logistic|83.48|96.70|69.32|80.75|2.36|97.76|0.09|0.09|0.09|1.11|0.65|43.37|55.83|9.54|16.30|10.33|61.30|
|tree_prune_0.0001|92.97|88.06|99.43|93.40|13.48|74.94|0.30|6.33|0.57|24.27|1.01|56.71|81.01|32.75|46.64|10.51|88.87|
|tree_prune_0.0003|90.91|85.05|99.27|91.61|17.45|72.86|0.31|7.19|0.60|26.38|1.00|74.76|87.69|65.51|75.00|12.58|91.01|
|forest_prefix8|97.28|96.52|98.11|97.31|3.54|96.61|0.96|1.91|1.27|2.29|1.73|75.52|88.92|65.85|75.66|11.23|84.88|
|forest_prefix16|97.42|96.82|98.06|97.43|3.23|97.25|1.26|1.82|1.49|1.65|1.24|75.94|90.25|65.43|75.86|9.68|83.88|
|tree_top4|94.80|91.00|99.44|95.03|9.84|94.66|1.72|6.56|2.73|4.32|4.29|55.32|75.57|33.51|46.43|14.83|67.40|

## Family-level recall

Families do not overlap by day. These tables measure each frozen model at its own frozen threshold; training families are shown as context, not independent evidence. Normal rows are not an attack family, and their error rates appear as FPR above.

### Validation: Thursday

| Model | Web brute force (n=1,507) | Web XSS (n=635) | Web SQL injection (n=21) | Infiltration (n=33) |
|---|---:|---:|---:|---:|
|dummy|0.00|0.00|0.00|0.00|
|tree_d6|14.27|3.46|42.86|3.03|
|tree_d10|0.07|0.00|0.00|0.00|
|tree_d14|9.22|1.26|38.10|12.12|
|forest32|0.00|0.00|0.00|3.03|
|logistic|0.00|0.00|0.00|6.06|
|tree_prune_0.0001|8.43|0.63|38.10|0.00|
|tree_prune_0.0003|9.49|0.94|38.10|3.03|
|forest_prefix8|2.32|0.31|19.05|3.03|
|forest_prefix16|2.12|0.31|23.81|3.03|
|tree_top4|8.16|1.42|52.38|3.03|

### Final test: Friday

| Model | Bot (n=1,956) | DDoS (n=81,497) | PortScan (n=158,740) |
|---|---:|---:|---:|
|dummy|0.00|0.00|0.00|
|tree_d6|26.48|98.78|99.98|
|tree_d10|0.00|1.27|49.22|
|tree_d14|1.33|99.83|49.39|
|forest32|0.00|99.02|10.79|
|logistic|0.00|28.12|0.13|
|tree_prune_0.0001|0.51|1.39|49.25|
|tree_prune_0.0003|0.00|1.31|99.28|
|forest_prefix8|0.00|99.75|49.26|
|forest_prefix16|0.00|99.77|48.61|
|tree_top4|1.69|98.88|0.34|

## Model size, CPU and memory

Python benchmark: identical 2,048 validation vectors repeated 512 times, plus 5,000 single-row calls; three independent one-thread processes. Values are medians. Fit CPU below includes fitting and validation-only threshold evaluation from the frozen record. Python process peak RSS includes the loaded framework and workload, whereas model bytes are joblib artifact sizes.

| Model | Model bytes | Fit and validation CPU s | Inference CPU s | Peak RSS MiB | Batch ns/row | Rows/s |
|---|---:|---:|---:|---:|---:|---:|
|dummy|638|0.596|0.025|110.35|24.07|41,537,666|
|tree_d6|8,496|1.801|0.056|120.95|53.36|18,741,356|
|tree_d10|29,776|2.332|0.075|121.00|71.19|14,046,591|
|tree_d14|73,936|2.740|0.087|121.02|82.60|12,106,058|
|forest32|1,880,096|13.753|3.207|126.75|3062.45|326,536|
|logistic|1,912|1.176|0.206|118.53|198.81|5,029,957|
|tree_prune_0.0001|13,296|2.642|0.079|120.96|75.47|13,250,890|
|tree_prune_0.0003|9,296|2.505|0.067|120.97|64.71|15,454,483|
|forest_prefix8|456,416|0.673|0.936|124.02|893.99|1,118,576|
|forest_prefix16|962,496|0.840|1.681|124.97|1609.29|621,393|
|tree_top4|71,686|1.481|0.086|120.88|81.89|12,211,805|

## Feature selection and ablation

The depth-14 tree impurity importance is training-based and was used to select the top-four refit: duration, packets, maximum payload and mean gap. Its model kept four input columns but still serialized to 71,686 bytes versus 73,936 for the full depth-14 tree; validation recall/FPR changed from 7.24%/23.72% to 6.56%/4.32%. Final-test recall/FPR of the top-four variant were 33.51%/14.83%; no candidate met both gates.

The frozen selected LR was also probed on 10,000 fixed validation rows. Base subset F1 was **0%**: it found no positives at its frozen threshold. Independently permuting correlated features or replacing one with the training median can create physically impossible combinations, so positive F1 changes below are not causal improvement evidence. Neither perturbation retrains a model.

| Feature | Tree impurity importance % | LR permuted F1 % | LR permuted F1 change (base minus perturbed), pp | LR median-replaced F1 % |
|---|---:|---:|---:|---:|
|duration_s|9.85|0.00|0.00|0.00|
|packets|7.15|0.44|-0.44|0.63|
|payload_bytes|1.90|4.14|-4.14|3.18|
|payload_max|59.04|0.00|0.00|0.00|
|payload_mean|4.76|0.24|-0.24|0.00|
|mean_gap_s|9.21|0.00|0.00|0.00|
|minority_packet_fraction|3.04|0.00|0.00|0.00|
|payload_bytes_per_s|4.50|0.00|0.00|0.00|
|packets_per_s|0.54|0.42|-0.42|0.00|

## Evidence and interpretation

The selected LR had training recall 69.32%/FPR 2.36%, validation recall 0.09%/FPR 1.11%, and test recall 9.54%/FPR 10.33%. The full forest had training recall 96.78%/FPR 1.49%, validation recall 0.05%/FPR 0.27%, and test recall 40.39%/FPR 6.18%. This sharp shift is directly measured and argues against treating fit-day performance as cross-day detection quality. Thursday contains web/infiltration attacks absent from training, while Friday contains Bot/DDoS/PortScan absent from training and validation. The prevalence also changes markedly. Exact same nine-value vectors with opposite labels occur in every partition (362/70/285 groups), limiting separability. These observations support distribution shift and insufficient feature discrimination as plausible causes; they do not uniquely prove a mechanism. The reused lab devices and packet-to-CSV versus runtime-flow membership mismatch are additional limitations.

Compression and native integration details are in [REPORT.md](REPORT.md). The frozen LR baseline and selected export have identical 1,104-byte headers; no learned-model compression was achieved. The native runtime reduced median process peak RSS from 118.53 to 1.98 MiB and increased batch throughput from 5.03 to 8.41 million feature rows/s on the cloud host. These exclude packet capture and are not detection-quality gains.

Machine-readable evidence: [TRAIN_RESULTS.json](TRAIN_RESULTS.json), [FROZEN.json](FROZEN.json), [FINAL_RESULTS.json](FINAL_RESULTS.json), [BENCHMARKS.json](BENCHMARKS.json), [DATA_AUDIT.json](DATA_AUDIT.json).
