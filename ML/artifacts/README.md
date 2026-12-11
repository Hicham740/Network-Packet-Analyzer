# ML model artifacts

Place the four files exported by the Colab notebooks here (then point the
backend at them — see `ML/README.md` §6; defaults already match these names
under `Backend/detection/ml/`):

```text
isolation_forest.joblib        bare sklearn IsolationForest (benign-only fit)
preprocessing_pipeline.joblib  fitted imputer+scaler (training data only)
feature_config.json            exact ordered canonical feature list (flow_v1)
model_metadata.json            provenance: dataset, version, contamination,
                               sample count, sklearn version, eval metrics
```

Rules:

- **Do not commit the NF-UNSW-NB15-v2 dataset CSVs** (2.4M rows) or any
  intermediate splits/preprocessing outputs — only these final artifacts.
- Keep `feature_config.json` byte-faithful to the Colab export: the backend
  refuses to load artifacts whose feature list differs (names **or order**)
  from `Backend/detection/ml/flow_features.py`.
- `model_metadata.json` is provenance, not a config input — but read it
  before enabling a model: check the training date, contamination, and
  whether evaluation was actually run (notebook 04) before trusting scores.
- The legacy local-training bundle (`model.joblib`, window features) may
  sit alongside these files; the loader distinguishes formats by content.
