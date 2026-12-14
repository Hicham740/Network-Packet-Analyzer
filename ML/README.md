# ML Anomaly Detection — NF-UNSW-NB15-v2 + Isolation Forest (Google Colab)

This project trains an Isolation Forest on the **NF-UNSW-NB15-v2** dataset in
**Google Colab** (never on the local Kali machine), exports compact artifacts,
and integrates them into the FastAPI backend next to the four rule-based
detectors. This README is the map: why these choices, how the pieces fit,
and the feature-compatibility contract that makes training and live
inference use *the same representation*.

> **Status of results (2026-12-14):** the supervised pipeline has been run on the
> full official NF-UNSW-NB15-v2 (2,390,275 rows; see
> `ML/runs/2026-12-14_nf-unsw-v2/RUN_REPORT.md`). Exact-duplicate removal left
> 97,332 unique flows, split by flow 5-tuple into 68,136 / 14,600 / 14,596
> train/validation/test. HistGradientBoosting won on validation macro-F1 and was
> measured once on the held-out split: **accuracy 0.832, macro-F1 0.484,
> weighted-F1 0.859, benign FPR 0.111**. On the same rows the previously
> deployed model scored macro-F1 0.388, so the revised pipeline improves it by
> ~0.095. Worms/Shellcode/Backdoor test support is only 9/44/35 flows, so their
> per-class scores are indicative. These are offline public-dataset metrics, not
> live-network accuracy, and a predicted category is not proof of an attack.
> Isolation Forest remains unsupervised and separate.

## 1. Why Isolation Forest?

- **Unsupervised:** we have no labelled attacks from the target network;
  Isolation Forest learns the *shape of benign traffic* and flags windows/
  flows that do not fit. No attack labels are needed (or used) for fitting.
- **Lightweight and CPU-friendly:** 100 shallow trees over 21 features
  trains in seconds and predicts per completed flow — no GPU, no deep
  learning, no per-packet inference storms.
- **Honest semantics:** it outputs an anomaly score, not an attack name.
  The backend therefore always reports ML findings as generic
  **suspicious anomalies** (MEDIUM), never as "port scan" etc.

## 2. Why NF-UNSW-NB15-v2?

- Official University of Queensland NetFlow dataset:
  <https://www.cyber.uq.edu.au/project/machine-learning-based-nids-datasets>
  (section 6, *NF-UNSW-NB15-v2*), distributed as CSV via UQ Research Data
  Manager. Use this official source, not third-party re-uploads.
- Scale/labels per the official page: **2,390,275 flows**, 2,295,222 benign
  (96.02%) and 95,053 attack flows (3.98%) across nine categories
  (Fuzzers, Analysis, Backdoor, DoS, Exploits, Generic, Reconnaissance,
  Shellcode, Worms) — enough benign data for benign-only training plus a
  disjoint attack set for honest evaluation.
- **Citation (required by the licence, academic use):** Sarhan, Layeghy &
  Portmann (2022), *Towards a Standard Feature Set for Network Intrusion
  Detection System Datasets*, Mobile Networks and Applications.
  <https://doi.org/10.1007/s11036-021-01843-0>
- **Licence (per official page):** *"The use of the datasets for academic
  research purposes is granted in perpetuity after citing the above papers.
  For commercial purposes it should be agreed by the authors."*

## 3. The feature-compatibility contract (read this before retraining)

The dataset is **per-flow**; the live analyzer sees **packets**. Training on
dataset columns the live system cannot reproduce would produce a model that
cannot run. The audit of all 43 official v2 features
(`NetFlow v2 Features` sheet from UQ) against live Scapy capabilities:

| Dataset feature | In Scapy? | Live calculation | Decision |
|---|---|---|---|
| `IPV4_SRC_ADDR` / `IPV4_DST_ADDR` | Yes (identifier) | flow endpoints | **Exclude** (identifier/leakage) |
| `L4_SRC_PORT` / `L4_DST_PORT` | Yes (identifier) | flow endpoints | **Exclude** (identifier; ordinal ports meaningless) |
| `PROTOCOL` | Yes | IP proto of flow | **Exclude** (categorical; flows are per-protocol) |
| `L7_PROTO` | No (needs DPI) | — | **Exclude** (unavailable) |
| `IN_BYTES` / `OUT_BYTES` | Derivable | Σ IP total lengths per direction | **Keep** |
| `IN_PKTS` / `OUT_PKTS` | Derivable | packet counts per direction | **Keep** |
| `FLOW_DURATION_MILLISECONDS` | Derivable | last−first ts ×1000 | **Keep** |
| `TCP_FLAGS` / `CLIENT_TCP_FLAGS` / `SERVER_TCP_FLAGS` | Derivable | OR of TCP flags (all / initiator / responder) | **Keep** |
| `DURATION_IN` / `DURATION_OUT` | Partial | per-direction first-to-last spans | Exclude (redundant with duration + counts; direction END definitions vary by exporter) |
| `MIN_TTL` / `MAX_TTL` | Direct | min/max IP TTL in flow | **Keep** |
| `LONGEST_FLOW_PKT` / `SHORTEST_FLOW_PKT` | Derivable | max/min packet size | Exclude (duplicates of MIN/MAX_IP_PKT_LEN) |
| `MIN_IP_PKT_LEN` / `MAX_IP_PKT_LEN` | Derivable | min/max IP total length | **Keep** |
| `SRC_TO_DST_SECOND_BYTES` / `DST_TO_SRC_SECOND_BYTES` | Derivable | direction bytes ÷ max(duration_s, 0.001) | **Keep** |
| `*_AVG_THROUGHPUT` (×2) | Derivable | SECOND_BYTES × 8 | Exclude (exact duplicate ×8) |
| `RETRANSMITTED_IN/OUT_BYTES/PKTS` (×4) | Partial | would need sequence-level reassembly matching nProbe | **Exclude** (parity unreliable) |
| `NUM_PKTS_*_BYTES` (×5 size buckets) | Derivable | count packets per IP-length bucket | **Keep** |
| `TCP_WIN_MAX_IN` / `TCP_WIN_MAX_OUT` | Direct | max TCP window per direction | **Keep** |
| `ICMP_TYPE` / `ICMP_IPV4_TYPE` | Direct (ICMP only) | ICMP type/code | Exclude (sparse, protocol-specific, mostly-zero columns) |
| `DNS_QUERY_ID` / `DNS_QUERY_TYPE` / `DNS_TTL_ANSWER` | Partial (DNS only) | payload parsing | Exclude (L7, sparse) |
| `FTP_COMMAND_RET_CODE` | Partial (FTP only) | payload parsing | Exclude (L7, sparse) |

**Selected canonical set (21 features)** — defined once in
`Backend/detection/ml/flow_features.py` (`FLOW_FEATURE_NAMES`,
`FEATURE_DEFINITIONS`), implemented live by
`Backend/detection/ml/flow_aggregator.py` (bidirectional flows; forward =
first-packet direction; completion on FIN/FIN, RST, inactive timeout
15 s default, or active timeout 300 s), and used by the notebooks via the
identical list in `feature_config.json`. Direction convention, units
(milliseconds; IP octets; bytes/second with the 1 ms floor), and feature
**order** are contractual: the backend refuses to load artifacts whose
`feature_config.json` does not match exactly.

Known representation caveats (documented, not hidden): dataset byte counts
come from nProbe IP accounting (we mirror with IP total length); dataset
direction is the recorded src→dst direction (we use first-packet =
initiator); SECOND_BYTES denominators in the dataset are exporter-defined
(we define ours canonically). These are the smallest honest approximations
available for the kept features; everything else was excluded rather than
approximated.

## 4. Notebooks (Google Colab)

Open each in Colab via *File → Open notebook → GitHub/Upload* (upload the
`.ipynb` files from `ML/notebooks/`), select a CPU runtime, and run
top-to-bottom:

1. **`01_dataset_exploration.ipynb`** — download/load the official CSV,
   shape/types, missing/infinite/duplicate checks, label and attack
   category distributions, selected-feature presence assertion.
2. **`02_data_preprocessing.ipynb`** — drop identifiers/labels from inputs,
   clean infinities/duplicates, select the canonical 21 features, disjoint
   splits (benign 70/15/15 train/val/test; attacks only in val/test),
   fit `SimpleImputer(median) + RobustScaler` on **training benign only**,
   save splits + `preprocessing_pipeline.joblib` + `feature_config.json`.
3. **`03_isolation_forest_training.ipynb`** — beneign-only Isolation Forest,
   contamination sweep `[0.01, 0.02, 0.05, 0.10]` selected on **validation**
   (best F1 among FPR ≤ 10%), final fit, export artifacts + `model_metadata.json`
   with download links (Google Drive copy optional).
4. **`04_model_evaluation.ipynb`** — held-out **test** metrics only
   (TP/FP/TN/FN, precision/recall/F1, benign FPR, confusion matrix,
   threshold sweep) with the explicit disclaimer that public-dataset
   numbers do not guarantee live performance and anomaly detection is not
   attack classification.
5. **`05_supervised_training.ipynb`** — supervised multi-class training
   (full dataset, canonical 21 features, stratified **group** splits by
   flow 5-tuple, RFC/ExtraTrees/HistGradientBoosting compared on
   validation macro-F1, one held-out test evaluation, five-artifact ZIP).
   Exports `/content/test_split.csv` alongside the ZIP: that file is the
   authoritative held-out split.
6. **`06_supervised_evaluation.ipynb`** — loads the five artifacts and
   `test_split.csv`, verifies feature order/labels/metadata, and prints
   accuracy, macro/weighted F1, per-class P/R/F1/support (including
   zero-support classes), confusion matrix, confidence buckets, rare-class
   detail, and inference ms/flow.

Rules the notebooks enforce: fixed seed (42); preprocessing fitted on
train only; contamination/threshold/model selection never touches the test
split; attacks never enter fitting; denominator features are recomputed
canonically in training; no rare class is merged or dropped.

## 5. Exported artifacts → project transfer

Download from Colab (notebook 03/04 buttons) and place:

```text
Backend/detection/ml/isolation_forest.joblib        (bare IsolationForest)
Backend/detection/ml/preprocessing_pipeline.joblib  (fitted imputer+scaler)
Backend/detection/ml/feature_config.json            (exact ordered features)
Backend/detection/ml/model_metadata.json            (provenance + metrics)
```

Do **not** commit the dataset CSVs (~2.4M rows) or intermediates to git —
only these four small artifacts. See `ML/artifacts/README.md`.

## 6. Enabling ML detection in the backend

```bash
# optional ML dependencies (once):
Backend/venv/bin/python -m pip install scikit-learn joblib

NPA_ML_ENABLED=1 \
NPA_ML_MODEL_PATH=Backend/detection/ml/isolation_forest.joblib \
NPA_ML_FEATURE_CONFIG_PATH=Backend/detection/ml/feature_config.json \
NPA_ML_PREPROCESSING_PATH=Backend/detection/ml/preprocessing_pipeline.joblib \
Backend/venv/bin/python -m uvicorn app:app --app-dir Backend \
  --host 127.0.0.1 --port 8769
```

Startup validates the artifact set against the canonical schema; any
mismatch, missing file, or unloadable pipeline disables ML with a clear log
line and capture continues unaffected. Config lives in
`Backend/detection/config.py` (`ml_*` fields): enable switch, artifact
paths, prediction policy (`flow_completion`), anomaly threshold, flow
timeouts/caps, and the 60 s alert dedup cooldown from `alert_*` settings.
**No retraining happens during capture** — retrain in Colab and redeploy
artifacts deliberately.

Legacy local window-feature bundles (`model.joblib` from
`detection/ml/train_model.py`) still load and run in window mode; the two
modes are distinguished by the bundle's feature contract.

## 7. Limitations

- Results on NF-UNSW-NB15-v2 (a decade-old testbed mix) do **not** guarantee
  performance on your live network; measure locally before trusting scores.
- Flow ≠ window semantics are reconciled only for the 21 kept features;
  excluded dataset features (retransmissions, L7, ICMP/DNS/FTP fields) are
  simply not modelled.
- Splits are group-isolated by flow 5-tuple (no conversation straddles
  train/validation/test), but distinct 5-tuples can still describe
  near-duplicate behaviour, so test metrics may be slightly optimistic.
- Flows are emitted on completion/timeout, so very long flows are judged at
  active-timeout boundaries, and alerts carry flow endpoints (not features!)
  as IPs — endpoints are evidence, never model inputs.
- The Threat Detection page exposes explicit `ml_anomaly` and
  `ml_classification` labels/filters, so anomaly and classifier alerts are
  distinguishable from rule alerts.
- **The Isolation Forest artifacts are not present in this checkout**
  (`isolation_forest.joblib`, `feature_config.json`,
  `preprocessing_pipeline.joblib`). That detector is disabled by default and
  its live path was not exercised; its loading/validation/inference mechanics
  are covered by tests only. Train/export them from notebooks 02–04 to enable
  it (`NPA_ML_ENABLED=1`).

## 8. Supervised threat classification (added later)

A second ML system predicts a **category** per completed flow — Benign, DoS,
Reconnaissance, Exploits, Fuzzers, Generic, Analysis, Backdoor, Shellcode,
Worms, or Other — derived from the dataset's own `Label` + `attack_cat`
columns (UNSW-NB15 has no separate DDoS class; nothing is invented).
It uses the **same canonical 21 flow features** and the same aggregator as
the Isolation Forest flow mode, so training/inference parity is by
construction (`Backend/detection/ml/classifier_training.py` is the shared
training logic the notebooks mirror).

### 8.1 Colab run order (exact)

1. Open `ML/notebooks/05_supervised_training.ipynb` in Colab.
2. Runtime → Change runtime type → **CPU** (High-RAM recommended for the
   two 200-tree forests on 2.39M rows).
3. Run the pin cell (`scikit-learn==1.10.0`), then **Runtime → Restart
   session**, re-run the pin cell, and verify it prints `1.10.0`.
4. Upload the official **CSV** (or its ZIP) to `/content/`, or mount Drive
   and put it under `/content/drive/MyDrive/`. Expected filename:
   `NF-UNSW-NB15-v2.csv` (the official UQ ZIP member). Any filename is
   accepted if the header is the official one; the notebook validates it.
5. Runtime → Run all. Expected outputs:
   - `/content/artifacts.zip` — exactly five files at its root:
     `threat_classifier.joblib`, `classifier_preprocessing_pipeline.joblib`,
     `classifier_feature_config.json`, `label_mapping.json`,
     `model_metadata.json`
   - `/content/test_split.csv` — the authoritative held-out rows.
   The official CSV names the label columns `Label` and `Attack` (not
   `attack_cat`); discovery accepts either.
6. Download both. Then open `06_supervised_evaluation.ipynb`, upload the
   five artifacts into `/content/supervised/` (i.e. unzip `artifacts.zip`)
   and `test_split.csv` into `/content/`, and Run all.
7. On Kali, keep the deployed model aside and copy the five files into
   `Backend/detection/ml/` (do **not** rename
   `classifier_feature_config.json` — `feature_config.json` is the legacy
   Isolation Forest config). Restart the backend with
   `NPA_ML_CLASSIFIER_ENABLED=1` and check `GET /api/ml/status`.

Memory/runtime notes: the full CSV is ~2.39M rows; loading plus a working
copy needs several GB. RandomForest/ExtraTrees with 200 trees are the slow,
RAM-heavy candidates (tens of minutes each on a free CPU runtime); HGB is
much faster. If Colab restarts, use High-RAM or set `BENIGN_CAP` to a value
that keeps **every attack row** and subsamples only Benign — and say so in
the report, because the metrics then describe a capped run.

### 8.2 Artifact contract

- `classifier_feature_config.json` must contain the canonical 21 feature
  names in exactly the order in `Backend/detection/ml/flow_features.py`,
  or the backend refuses to load the model.
- `label_mapping.json` labels must equal the model's `classes_` as a set.
- `model_metadata.json` records dataset rows, class distribution, split
  sizes, group count, timing, selected model/hyperparameters, and the
  one-time test metrics.
- `test_split.csv` is what notebook 06 and `evaluate_ab.py --test-csv`
  must use; never compare metrics produced on a different split.

- **Enable:**
  ```bash
  NPA_ML_CLASSIFIER_ENABLED=1 \
  NPA_ML_CLASSIFIER_MODEL_PATH=Backend/detection/ml/threat_classifier.joblib \
  NPA_ML_CLASSIFIER_PREPROCESSING_PATH=Backend/detection/ml/classifier_preprocessing_pipeline.joblib \
  NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH=Backend/detection/ml/classifier_feature_config.json \
  NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH=Backend/detection/ml/label_mapping.json \
  Backend/venv/bin/python -m uvicorn app:app --app-dir Backend --host 127.0.0.1 --port 8769
  ```
- **Behaviour:** every completed flow is classified and broadcast
  (`ml_classification` WebSocket event + `GET /api/ml/status` counters/
  recent feed). Only confident-malicious verdicts (confidence ≥
  `ml_classifier_min_confidence`, default 0.60) become stored alerts of type
  `ml_classification`; below the gate the verdict is **uncertain** — counted
  and shown, but no category asserted and no alert stored. Probabilities are
  model vote fractions, not calibrated real-world odds.
- **Frontend:** the Threat Detection page (`/threat-detection`) presents
  stored rule/anomaly alerts and, below them, the live supervised-classifier
  feed on one page. The feed shows engine status, model version,
  classified/benign/malicious counts, average inference time, threat
  distribution, confidence distribution, a classifications-over-time chart,
  the live rows (category/verdict/confidence/endpoints/protocol/timestamp/
  flow id), filters (category, verdict, confidence, time range) and a detail
  inspector with top probabilities. The old `/ml-detection` URL redirects to
  `/threat-detection`.
- **Verified:** the revised five-artifact set is deployed in
  `Backend/detection/ml/` (old artifacts preserved in
  `Backend/model_backup_2026-12-14/`). The strict loader, feature order,
  preprocessing pipeline and label mapping were checked; the backend reports
  `enabled: true`/`has_model: true` from `/api/ml/status`; real loopback flows
  were classified live in the running app and delivered over the
  `ml_classification` WebSocket event. The held-out metrics above were
  independently reproduced from the deployed artifacts and
  `test_split.csv`.
- **Rare classes:** group isolation can leave a class with zero test
  conversations if it has too few distinct 5-tuples (e.g. a 3-group class
  may be split train/train/val). Notebook 06 reports zero support explicitly
  and refuses to quote a recall for it; it never re-splits the test set.

