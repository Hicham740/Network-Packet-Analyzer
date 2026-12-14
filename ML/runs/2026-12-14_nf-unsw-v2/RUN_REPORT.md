# Run report — NF-UNSW-NB15-v2 supervised classifier (2026-12-14)

Status: **completed and measured**, locally on this machine (not Colab). All numbers
below were produced by executing the unmodified notebook code (`05` then `06`) against
the real dataset. Nothing here is a claim about live-network performance.

## Provenance

| Item | Value |
|---|---|
| Dataset | NF-UNSW-NB15-v2, official 43-feature NetFlow export |
| CSV size | 422 MB, 2,390,275 rows |
| CSV sha256 | `05019e3ac8d55b3f074f9f042623bbbb1af2527b8b78558c69353ccb2ccefa3f` |
| Source used | Kaggle mirror of the UQ file (UQ RDM now requires a login) |
| Authenticity check | Row count and all ten class counts match UQ's published table exactly |
| Label columns | `Label` + `Attack` (the official header does **not** use `attack_cat`) |
| Run date | 2026-12-14 |
| Environment | Python 3.14.8, scikit-learn 1.10.0, pandas 3.1.2, 12-core CPU |
| Training wall time | 15 s total (load 3.1 s, preprocess 0.2 s, candidates 5.7 s) |
| Peak RSS | 2.26 GB |

## Pipeline

1. Validate header, resolve `Label`/`Attack`, derive category (Label 0 → Benign, else the
   attack name; blank/unknown → Other).
2. Replace ±inf with NaN; duration NaN → 0 ms; recompute both SECOND_BYTES rates from
   bytes and duration (canonical formula, same as live inference).
3. Drop **exact** duplicate feature+label rows: 2,292,943 removed → **97,332 unique rows**.
   The dataset is heavily repetitive; this is the notebook's designed behaviour.
4. Stratified group split by flow 5-tuple (no conversation straddles splits), seed 42.
5. Fit `SimpleImputer(median) + RobustScaler` on train only.
6. Compare RandomForest / ExtraTrees / HistGradientBoosting on **validation macro-F1**.
7. Evaluate the winner **once** on the untouched test split; export five artifacts.

## Split and class support

| Split | Rows |
|---|---|
| Train | 68,136 |
| Validation | 14,600 |
| Test | 14,596 |
| Distinct 5-tuple groups | 88,676 |

Post-dedupe class distribution (all classes kept, none merged):

| Class | Unique rows | Test support |
|---|---|---|
| Benign | 63,259 | 9,487 |
| Exploits | 20,573 | 3,074 |
| Fuzzers | 6,616 | 1,029 |
| DoS | 3,211 | 476 |
| Generic | 1,901 | 278 |
| Reconnaissance | 688 | 98 |
| Analysis | 443 | 66 |
| Shellcode | 292 | 44 |
| Backdoor | 286 | 35 |
| Worms | 63 | 9 |

## Model selection (validation macro-F1 only)

| Candidate | Validation macro-F1 | Validation weighted-F1 | Fit time |
|---|---|---|---|
| random_forest (200 trees) | 0.4367 | 0.8660 | 2.3 s |
| extra_trees (200 trees) | 0.4305 | 0.8592 | 1.5 s |
| **hist_gradient_boosting** | **0.4912** | 0.8569 | 1.9 s |

Selected: **HistGradientBoostingClassifier**(max_iter=300, learning_rate=0.06,
max_leaf_nodes=63, min_samples_leaf=20), balanced sample weights.

## Held-out test metrics (14,596 flows, touched once)

| Metric | Value |
|---|---|
| Accuracy | 0.8319 |
| Macro-F1 | 0.4835 |
| Weighted-F1 | 0.8591 |
| Benign FPR | 0.1107 (1,050 / 9,487) |
| Inference | ~0.005 ms/flow batch (Colab-class CPU) |

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| Analysis | 0.109 | 0.742 | 0.190 | 66 |
| Backdoor | 0.167 | 0.657 | 0.266 | 35 |
| Benign | 0.999 | 0.889 | 0.941 | 9,487 |
| DoS | 0.349 | 0.578 | 0.435 | 476 |
| Exploits | 0.894 | 0.723 | 0.799 | 3,074 |
| Fuzzers | 0.601 | 0.805 | 0.688 | 1,029 |
| Generic | 0.517 | 0.745 | 0.611 | 278 |
| Reconnaissance | 0.265 | 0.684 | 0.382 | 98 |
| Shellcode | 0.119 | 0.614 | 0.199 | 44 |
| Worms | 0.214 | 0.667 | 0.324 | 9 |

Rare classes: Worms 9 test flows (6 correct), Shellcode 44 (27 correct, 10 predicted as
Reconnaissance), Backdoor 35 (23 correct, 5 as Shellcode). Support is small — treat these
F1 values as indicative, not stable estimates.

Confusion matrix (rows=true, cols=predicted, order as above):

```
[ 49   6   3   6   2   0   0   0   0   0]
[  0  23   0   1   1   0   1   4   5   0]
[296   5 8437  85 126 436  25  47  30   0]
[ 22  17   0 275  87  18  16  22  13   6]
[ 75  34   4 385 2223 83 121  82  58   9]
[  6  22   2  19  26 828  28  19  76   3]
[  0  14   0  18  20  10 207   1   7   1]
[  1  12   1   0   0   1   2  67  11   3]
[  0   5   0   0   0   2   0  10  27   0]
[  0   0   0   0   2   0   0   1   0   6]
```

## A/B vs the deployed model (identical 14,596 rows)

Neither model was retrained or modified for this comparison; the deployed artifacts were
loaded read-only.

| Metric | Deployed (1.6.1-era) | Revised | Delta |
|---|---|---|---|
| Accuracy | 0.8125 | 0.8319 | +0.019 |
| Macro-F1 | 0.3883 | **0.4835** | **+0.095** |
| Weighted-F1 | 0.8389 | 0.8591 | +0.020 |
| Benign FPR | 0.1167 | 0.1107 | −0.006 |
| ms/flow | 0.018 | 0.006 | faster |

Per-class F1 improved for Analysis, Backdoor, Benign, DoS, Fuzzers, Generic, Shellcode and
Worms; Exploits and Reconnaissance were marginally lower (+0.008 / +0.071 net for the other
classes keeps macro-F1 clearly higher). Full per-flow predictions in `ab_predictions.csv`.

## Files

```
artifacts.zip            five deployable files at the ZIP root
test_split.csv           authoritative held-out rows (14,596)
model_metadata.json      split sizes, timing, hyperparameters, test metrics
evaluation_results.json  notebook 06 output (reproduced 05 exactly)
ab_predictions.csv       per-flow old/new predictions + confidences
```

## Deploy (when you decide to)

```bash
cd Backend/detection/ml
mkdir -p ../model_backup_2026-12-14
cp threat_classifier.joblib classifier_preprocessing_pipeline.joblib \
   classifier_feature_config.json label_mapping.json model_metadata.json \
   ../model_backup_2026-12-14/
unzip -o ../../ML/runs/2026-12-14_nf-unsw-v2/artifacts.zip -d .
```

Rollback: copy the five files back from `Backend/model_backup_2026-12-14/`.

## Limitations

- Metrics are on the **deduplicated** held-out split. Duplicate-heavy raw data would weight
  the same flow patterns repeatedly; the deduplicated split measures distinct behaviours.
- Public-dataset offline metrics; they do not guarantee live accuracy, and a predicted
  category is not proof of an attack.
- Worms/Shellcode/Backdoor have tiny test support (9/44/35).
- The run was executed locally with the notebook code, not in Colab; artifacts are
  sklearn 1.10.0 and load cleanly through the backend's strict loader.
