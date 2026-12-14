"""Manual A/B evaluation: previous classifier vs revised classifier.

Compares two trained model artifact sets on the *same* held-out flows:

    PYTHONPATH=Backend Backend/venv/bin/python -m detection.ml.evaluate_ab \
        --old-dir Backend/detection/ml \
        --new-dir /path/to/revised_artifacts \
        --test-csv /path/to/test_split.csv \
        --out-prefix ab_report

``--test-csv`` should be the `test_split.csv` exported by notebook 05: the
authoritative group-isolated held-out split. Do not rebuild a different
split and compare its metrics to notebook 06's -- different rows are not
comparable.

(or run a full dataset CSV with --dataset instead of --test-csv; the
script then rebuilds the revised pipeline's group-isolated test split
with the same seed/algorithm. That path does not dedupe exactly like the
notebook, so prefer --test-csv -- see the leakage caveat in the report.)

Contract points this script enforces:

* Neither model is retrained or modified; artifacts are loaded read-only.
* Both models receive **identical rows** (same test flows, same order).
* Each model gets features per **its own training contract**: the feature
  order from its feature_config, and rate features recomputed only when
  its metadata says training did so (the previous model trained on the
  exporter's SECOND_BYTES columns; the revised model on recomputed ones).
* Selection/training data is never used: supply a held-out test CSV
  (notebook 05's exported `test_split.csv`) for a clean comparison.  With
  --dataset the script reconstructs the revised group split — note the
  *previous* model may have trained on rows that land in that split (its
  random subsample came from the same dataset), which the report flags
  explicitly.
* Metrics: accuracy, macro/weighted F1, per-class P/R/F1 + support,
  confusion matrices, benign FPR, batch inference ms/flow.
* Conclusion rule (fixed in advance, not tuned to the outcome):
  macro-F1 delta ≥ +0.01 → "revised better"; ≤ −0.01 → "revised worse";
  otherwise "inconclusive".
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import time

if __package__ in (None, ""):  # direct script execution support
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from dataclasses import replace  # noqa: E402

from detection.config import DEFAULT_CONFIG  # noqa: E402
from detection.ml.classifier import load_classifier_artifacts  # noqa: E402
from detection.ml.classifier_training import (  # noqa: E402
    BENIGN_LABEL,
    _group_key,
    _recompute_rate_features,
    label_for_row,
)
from detection.ml.flow_features import dataset_row_to_flow_features  # noqa: E402


# ---------------------------------------------------------------------------
# Artifact loading (per-model contract)
# ---------------------------------------------------------------------------


def load_bundle_for_dir(artifact_dir: str, which: str) -> dict:
    """Load one artifact directory through the production loader."""

    cfg = replace(
        DEFAULT_CONFIG,
        ml_classifier_enabled=True,
        ml_classifier_model_path=os.path.join(artifact_dir, "threat_classifier.joblib"),
        ml_classifier_preprocessing_path=os.path.join(
            artifact_dir, "classifier_preprocessing_pipeline.joblib"
        ),
        ml_classifier_feature_config_path=os.path.join(
            artifact_dir, "classifier_feature_config.json"
        ),
        ml_classifier_label_mapping_path=os.path.join(artifact_dir, "label_mapping.json"),
    )
    bundle = load_classifier_artifacts(cfg)
    if bundle is None:
        raise SystemExit(
            f"{which} artifacts in {artifact_dir} are missing or incompatible "
            f"(see backend log lines above). Expected threat_classifier.joblib, "
            f"classifier_preprocessing_pipeline.joblib, classifier_feature_config.json, "
            f"label_mapping.json in that directory."
        )
    return bundle


def model_uses_recomputed_rates(bundle: dict) -> bool:
    """True when this model's training recomputed the rate features."""

    metadata = bundle.get("metadata") or {}
    config = metadata.get("training_configuration") or {}
    return "recomputed" in str(config.get("rate_features", "")).lower()


def build_vectors(rows: list[dict], bundle: dict) -> list[list[float]]:
    """Feature matrix for one model, in ITS feature order/contract."""

    recompute = model_uses_recomputed_rates(bundle)
    names = bundle["feature_names"]
    vectors = []
    for row in rows:
        features = dataset_row_to_flow_features(row)
        if recompute:
            features = _recompute_rate_features(features)
        missing = [n for n in names if n not in features]
        if missing:
            raise SystemExit(
                f"Dataset row is missing canonical features {missing}; "
                f"cannot build inputs for this model."
            )
        vectors.append([float(features[name]) for name in names])
    return vectors


def predict_with_timing(bundle: dict, vectors: list[list[float]]):
    """Batch predict_proba (+ pipeline) with timing. Returns (preds, confs, ms/flow)."""

    model = bundle["model"]
    pipeline = bundle.get("pipeline")
    matrix = vectors
    started = time.perf_counter()
    if pipeline is not None and hasattr(pipeline, "transform"):
        matrix = pipeline.transform(matrix)
    probabilities = model.predict_proba(matrix)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    classes = [str(c) for c in model.classes_]
    preds = [classes[int(p.argmax())] for p in probabilities]
    confs = [float(p.max()) for p in probabilities]
    ms_per_flow = elapsed_ms / len(vectors) if vectors else 0.0
    return preds, confs, ms_per_flow


# ---------------------------------------------------------------------------
# Dataset loading / group-isolated test split
# ---------------------------------------------------------------------------


def load_rows(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _row_label(row: dict) -> str:
    """True label for a test row: derived ``category`` first, else re-derive.

    Notebook 05 exports ``test_split.csv`` with the already-derived
    ``category`` column but *without* the raw ``Label``/``Attack`` columns.
    Falling back to ``label_for_row`` on such a file would silently label
    every row "Benign" (Label missing -> 0), which is exactly the mistake
    this helper prevents.
    """

    category = row.get("category")
    if category is not None and str(category).strip():
        return str(category).strip()
    return label_for_row(row)


def group_test_rows(rows: list[dict], random_state: int = 42) -> tuple[list[dict], list[str]]:
    """Rebuild the revised pipeline's group-isolated TEST split from full data.

    Mirrors classifier_training.make_group_splits (same greedy per-class
    group assignment, same seed): train 70 / val 15 / test 15 by 5-tuple
    group.  Rows are the raw CSV dicts; feature construction happens per
    model afterwards (each model gets its own rate definition).
    """

    labels = [_row_label(r) for r in rows]
    groups = [_group_key(r, i) for i, r in enumerate(rows)]
    by_group: dict[str, tuple[str, list[int]]] = {}
    for idx, (label, group) in enumerate(zip(labels, groups)):
        by_group.setdefault(group, (label, []))[1].append(idx)

    rng = random.Random(random_state)
    targets = {"train": 0.70, "val": 0.15, "test": 0.15}
    test_indices: list[int] = []
    for cls in sorted(set(labels)):
        class_groups = [g for g, (lab, _i) in by_group.items() if lab == cls]
        rng.shuffle(class_groups)
        class_total = sum(len(by_group[g][1]) for g in class_groups)
        assigned = {"train": 0, "val": 0, "test": 0}
        for group in class_groups:
            idxs = by_group[group][1]
            chosen = max(targets, key=lambda n: targets[n] * class_total - assigned[n])
            if chosen == "test":
                test_indices.extend(idxs)
            assigned[chosen] += len(idxs)
    test_indices.sort()
    return [rows[i] for i in test_indices], [labels[i] for i in test_indices]


# ---------------------------------------------------------------------------
# Metrics + report
# ---------------------------------------------------------------------------


def compute_metrics(y_true, y_pred, all_labels):
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_recall_fscore_support,
    )

    precision, recall, f1s, support = precision_recall_fscore_support(
        y_true, y_pred, labels=all_labels, zero_division=0
    )
    per_class = {}
    for i, label in enumerate(all_labels):
        per_class[label] = {
            "precision": round(float(precision[i]), 4),
            "recall": round(float(recall[i]), 4),
            "f1": round(float(f1s[i]), 4),
            "support": int(support[i]),
        }
    benign_total = per_class.get(BENIGN_LABEL, {}).get("support", 0)
    benign_correct = int(round(per_class.get(BENIGN_LABEL, {}).get("recall", 0) * benign_total)) if benign_total else 0
    fpr = (benign_total - benign_correct) / benign_total if benign_total else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "benign_fpr": round(float(fpr), 4),
        "per_class": per_class,
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=all_labels).tolist(),
        "labels": all_labels,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-dir", required=True, help="previous model artifact directory")
    parser.add_argument("--new-dir", required=True, help="revised model artifact directory")
    parser.add_argument("--test-csv", help="held-out labelled test CSV (preferred; neither model trained on it)")
    parser.add_argument("--dataset", help="full dataset CSV (rebuilds the revised group test split; see leakage caveat)")
    parser.add_argument("--out-prefix", required=True, help="output prefix for <prefix>_predictions.csv and <prefix>_report.txt")
    args = parser.parse_args(argv)

    if bool(args.test_csv) == bool(args.dataset):
        parser.error("give exactly one of --test-csv or --dataset")

    old_bundle = load_bundle_for_dir(args.old_dir, "OLD")
    new_bundle = load_bundle_for_dir(args.new_dir, "NEW")

    leakage_caveat = ""
    if args.test_csv:
        rows = load_rows(args.test_csv)
        y_true = [_row_label(r) for r in rows]
        split_note = f"provided held-out test CSV: {args.test_csv}"
    else:
        all_rows = load_rows(args.dataset)
        rows, y_true = group_test_rows(all_rows)
        split_note = (
            f"rebuilt group-isolated test split from full dataset {args.dataset} "
            f"(seed 42, same algorithm as revised training)"
        )
        leakage_caveat = (
            "CAVEAT: the OLD model was selected/trained from a random subsample of this "
            "same dataset, so some of these test rows may have been in its training data. "
            "Old-model metrics may therefore be optimistic; the revised model's split "
            "is clean by construction (group-isolated). Treat the comparison as "
            "indicative, not perfectly sterile, unless you supply --test-csv from a "
            "split neither model ever saw."
        )
    if not rows:
        raise SystemExit("evaluation dataset is empty")

    old_vectors = build_vectors(rows, old_bundle)
    new_vectors = build_vectors(rows, new_bundle)
    old_preds, old_confs, old_ms = predict_with_timing(old_bundle, old_vectors)
    new_preds, new_confs, new_ms = predict_with_timing(new_bundle, new_vectors)

    all_labels = sorted(
        set(y_true) | set(old_bundle["labels"]) | set(new_bundle["labels"])
    )
    old_metrics = compute_metrics(y_true, old_preds, all_labels)
    new_metrics = compute_metrics(y_true, new_preds, all_labels)

    # Per-flow CSV (identical row order for both models).
    csv_path = f"{args.out_prefix}_predictions.csv"
    groups = [_group_key(r, i) for i, r in enumerate(rows)]
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "row_id", "true_label", "group", "old_pred", "old_confidence", "old_correct",
            "new_pred", "new_confidence", "new_correct",
        ])
        for i, (yt, op, npred, oc, nc) in enumerate(
            zip(y_true, old_preds, new_preds, old_confs, new_confs)
        ):
            writer.writerow([i, yt, groups[i], op, round(oc, 6), int(op == yt),
                             npred, round(nc, 6), int(npred == yt)])

    # Head-to-head per class.
    delta_macro = new_metrics["macro_f1"] - old_metrics["macro_f1"]
    if delta_macro >= 0.01:
        conclusion = "REVISED BETTER"
    elif delta_macro <= -0.01:
        conclusion = "REVISED WORSE"
    else:
        conclusion = "INCONCLUSIVE (macro-F1 within ±0.01)"

    lines: list[str] = []
    add = lines.append
    add("=" * 78)
    add("A/B EVALUATION — previous classifier vs revised classifier")
    add("=" * 78)
    add(f"Test flows: {len(rows)} ({split_note})")
    if leakage_caveat:
        add(leakage_caveat)
    add(f"Old model: {old_bundle['metadata'].get('training_configuration', {}).get('selected_model', '?')} "
        f"({old_bundle['model_version']}), rates_recomputed={model_uses_recomputed_rates(old_bundle)}, "
        f"batch inference {old_ms:.3f} ms/flow")
    add(f"New model: {new_bundle['metadata'].get('training_configuration', {}).get('selected_model', '?')} "
        f"({new_bundle['model_version']}), rates_recomputed={model_uses_recomputed_rates(new_bundle)}, "
        f"batch inference {new_ms:.3f} ms/flow")
    add("")
    add(f"{'metric':<18} {'OLD':>10} {'NEW':>10}")
    for key in ("accuracy", "macro_f1", "weighted_f1", "benign_fpr"):
        add(f"{key:<18} {old_metrics[key]:>10.4f} {new_metrics[key]:>10.4f}")
    add(f"{'ms/flow (batch)':<18} {old_ms:>10.3f} {new_ms:>10.3f}")
    add("")
    add(f"{'class':<16} {'supp':>6} | {'OLD P/R/F1':<22} | {'NEW P/R/F1':<22} | dF1")
    for label in all_labels:
        o = old_metrics["per_class"].get(label, {})
        n = per_class_new = new_metrics["per_class"].get(label, {})
        add(f"{label:<16} {o.get('support', 0):>6} | "
            f"{o.get('precision',0):.3f}/{o.get('recall',0):.3f}/{o.get('f1',0):.3f}        | "
            f"{n.get('precision',0):.3f}/{n.get('recall',0):.3f}/{n.get('f1',0):.3f}        | "
            f"{n.get('f1',0)-o.get('f1',0):+.3f}")
    add("")
    add("Confusion matrix OLD (rows=true, cols=predicted, order above):")
    for row in old_metrics["confusion_matrix"]:
        add(f"  {row}")
    add("Confusion matrix NEW:")
    for row in new_metrics["confusion_matrix"]:
        add(f"  {row}")
    add("")
    agree = sum(1 for a, b in zip(old_preds, new_preds) if a == b)
    add(f"Agreement on identical flows: {agree}/{len(rows)} ({agree/len(rows):.1%})")
    improved = [l for l in all_labels
                if new_metrics["per_class"].get(l, {}).get("recall", 0)
                > old_metrics["per_class"].get(l, {}).get("recall", 0)]
    deteriorated = [l for l in all_labels
                    if new_metrics["per_class"].get(l, {}).get("recall", 0)
                    < old_metrics["per_class"].get(l, {}).get("recall", 0)]
    add(f"Recall improved in: {improved or 'none'}")
    add(f"Recall deteriorated in: {deteriorated or 'none'}")
    add("")
    add(f"CONCLUSION: {conclusion} (macro-F1 delta {delta_macro:+.4f}, "
        f"weighted-F1 delta {new_metrics['weighted_f1']-old_metrics['weighted_f1']:+.4f})")
    add(f"Per-flow predictions CSV: {csv_path}")

    report = "\n".join(lines) + "\n"
    report_path = f"{args.out_prefix}_report.txt"
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report)
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
