"""Supervised multi-class classifier training (shared logic).

The same code path the Colab notebooks mirror (they embed equivalent
pandas cells for the notebook experience); this module is the reusable,
testable implementation used by the CLI below and by unit tests with
*synthetic labelled fixtures* (clearly synthetic -- never presented as
the production model).

Methodology encoded here (deliberate choices, not defaults-by-accident):

* **Labels** come from the dataset itself: ``Label == 0`` → ``Benign``;
  otherwise the row's ``attack_cat`` (blank/unknown → ``Other``).  No
  invented categories; DDoS, for example, is not a UNSW-NB15 category and
  gets no invented label.
* **Features** are exactly the canonical flow schema
  (flow_features.FLOW_FEATURE_NAMES) — see that module for the audit.
  Identifiers and label columns never enter the feature matrix.
* **Splits** are stratified train/val/test with a fixed seed.  The
  preprocessing pipeline is fitted on *train only*; model selection uses
  *validation*; the test split is touched once, at the end, for reporting.
* **Candidates** are tree ensembles that handle imbalance via class
  weights and give probabilities: RandomForest, ExtraTrees, and
  HistGradientBoosting.  Selection metric is **macro F1** (every class —
  including rare attacks like Worms — counts equally), with weighted F1,
  per-class scores and benign FPR reported alongside.  Accuracy alone
  would reward always predicting Benign on a 96%-benign dataset.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import time
from datetime import datetime, timezone

from detection.ml.flow_features import FLOW_FEATURE_NAMES, dataset_row_to_flow_features

logger = logging.getLogger(__name__)

# Official NF-UNSW-NB15-v2 attack categories (attack_cat values), plus the
# catch-all for Label==1 rows with a blank/unknown category.
KNOWN_ATTACK_CATEGORIES = [
    "Fuzzers",
    "Analysis",
    "Backdoor",
    "DoS",
    "Exploits",
    "Generic",
    "Reconnaissance",
    "Shellcode",
    "Worms",
]
BENIGN_LABEL = "Benign"
OTHER_LABEL = "Other"

_CATEGORY_BY_LOWER = {c.lower(): c for c in KNOWN_ATTACK_CATEGORIES + [BENIGN_LABEL]}


def label_for_row(row: dict) -> str:
    """Derive the training label for one dataset row (never a feature)."""

    raw_label = row.get("Label", row.get("label", 0))
    try:
        is_attack = int(float(raw_label)) != 0
    except (TypeError, ValueError):
        is_attack = False
    if not is_attack:
        return BENIGN_LABEL
    category = str(row.get("attack_cat") or row.get("attack") or "").strip()
    return _CATEGORY_BY_LOWER.get(category.lower(), OTHER_LABEL)


def _recompute_rate_features(features: dict) -> dict:
    """Recompute per-direction byte rates with the canonical live formula.

    The dataset's own SECOND_BYTES columns come from nProbe's exporter,
    whose zero-duration handling need not match ours (live diagnostic:
    RST flows of ~0 ms produced extreme rate values under the live
    1 ms-floor formula).  Training must therefore *recompute* these two
    features from IN/OUT_BYTES + duration using exactly the backend's
    definition in flow_features.py — otherwise train/inference parity is
    broken precisely on the shortest flows.
    """

    import math

    try:
        duration_ms = float(features.get("FLOW_DURATION_MILLISECONDS", 0.0))
    except (TypeError, ValueError):
        duration_ms = 0.0
    # A missing/infinite duration is treated as a zero-duration flow, exactly
    # as the notebooks do (duration NaN -> 0 before the 1 ms floor) and as
    # live single-packet flows behave.  Without this, NaN would propagate
    # into both rate features and the row would be dropped for a reason the
    # notebook would not reproduce.
    if not math.isfinite(duration_ms) or duration_ms < 0:
        duration_ms = 0.0
    features["FLOW_DURATION_MILLISECONDS"] = duration_ms
    duration_s = max(duration_ms / 1000.0, 0.001)
    features["SRC_TO_DST_SECOND_BYTES"] = float(features.get("IN_BYTES", 0.0)) / duration_s
    features["DST_TO_SRC_SECOND_BYTES"] = float(features.get("OUT_BYTES", 0.0)) / duration_s
    return features


def _group_key(row: dict, fallback_index: int) -> str:
    """Leakage-group key from flow identifiers (never a model feature).

    Repeated flows between the same endpoints are near-duplicates; a random
    row split puts copies in both train and test and inflates metrics.
    Grouping by the 5-tuple keeps every copy of a flow conversation on one
    side of the split.  Rows without identifier columns (synthetic test
    fixtures) each form their own group.
    """

    src = row.get("IPV4_SRC_ADDR") or row.get("ip_src") or row.get("src_ip")
    dst = row.get("IPV4_DST_ADDR") or row.get("ip_dst") or row.get("dst_ip")
    if src and dst:
        return f"{src}|{dst}|{row.get('L4_SRC_PORT','')}|{row.get('L4_DST_PORT','')}|{row.get('PROTOCOL','')}"
    return f"row-{fallback_index}"


def load_labelled_dataset_with_groups(path: str):
    """Load (vectors, labels, groups, stats) exactly as the Colab notebook does.

    Notebook 05 replaces ±inf with NaN, recomputes the rate features, drops
    exact duplicate rows (features + label) and lets the fitted pipeline
    impute remaining NaN values.  This loader mirrors that sequence so the
    CLI/evaluation rows match the notebook rows; otherwise the two paths
    would silently select different splits from the same CSV.

    ``rows_with_nonfinite_values`` counts rows where at least one canonical
    feature is NaN/inf (imputed later, never silently discarded).
    """

    import math

    vectors: list[list[float]] = []
    labels: list[str] = []
    groups: list[str] = []
    seen: set[tuple] = set()
    duplicate_rows = 0
    rows_with_nonfinite = 0
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for index, row in enumerate(reader):
            features = _recompute_rate_features(dataset_row_to_flow_features(row))
            # ±inf -> NaN, exactly like the notebook (pandas replace), so the
            # pipeline's median imputer handles it.  Duration was already
            # normalised to 0 ms before the rate formula.
            vector = [
                float(features[name]) if math.isfinite(float(features[name])) else float("nan")
                for name in FLOW_FEATURE_NAMES
            ]
            label = label_for_row(row)
            if any(not math.isfinite(v) for v in vector):
                rows_with_nonfinite += 1
            # NaN-aware duplicate key: exact duplicate rows carry no extra
            # information and the notebook drops them before splitting.
            dedupe_key = tuple(None if not math.isfinite(v) else v for v in vector) + (label,)
            if dedupe_key in seen:
                duplicate_rows += 1
                continue
            seen.add(dedupe_key)
            vectors.append(vector)
            labels.append(label)
            groups.append(_group_key(row, index))

    distribution: dict[str, int] = {}
    for label in labels:
        distribution[label] = distribution.get(label, 0) + 1
    stats = {
        "rows_used": len(labels),
        "rows_skipped_nonfinite": 0,  # kept + imputed, matching notebook 05
        "rows_with_nonfinite_values": rows_with_nonfinite,
        "duplicate_rows_dropped": duplicate_rows,
        "class_distribution": distribution,
        "n_groups": len(set(groups)),
    }
    return vectors, labels, groups, stats


def load_labelled_dataset(path: str) -> tuple[list[list[float]], list[str], dict]:
    """Load a flow CSV as (vectors, labels, stats) — features only + label.

    Rows whose canonical features cannot be made finite are dropped and
    counted in stats (the notebooks' pandas pipeline imputes instead;
    both must agree that such rows exist and say so).  Rates are
    recomputed with the canonical formula (_recompute_rate_features).
    """

    vectors, labels, _groups, stats = load_labelled_dataset_with_groups(path)
    return vectors, labels, stats


def make_group_splits(vectors, labels, groups, random_state=42):
    """Stratified *group* splits: train 70 / val 15 / test 15, no group leakage.

    Implemented manually (rather than StratifiedGroupShuffleSplit, which
    newer scikit-learn versions removed): within each class, groups are
    shuffled with the fixed seed and greedily assigned to whichever split
    is furthest below its target share of that class's rows.  Every row of
    a 5-tuple group lands in exactly one split, while class ratios are
    preserved as closely as whole groups allow.
    """

    import random as _random

    rng = _random.Random(random_state)
    # group key -> (label, [row indices])
    by_group: dict[str, tuple[str, list[int]]] = {}
    for idx, (label, group) in enumerate(zip(labels, groups)):
        entry = by_group.setdefault(group, (label, []))
        entry[1].append(idx)

    targets = {"train": 0.70, "val": 0.15, "test": 0.15}
    split_indices: dict[str, list[int]] = {"train": [], "val": [], "test": []}
    classes = sorted(set(labels))
    for cls in classes:
        class_groups = [g for g, (lab, _idxs) in by_group.items() if lab == cls]
        rng.shuffle(class_groups)
        class_total = sum(len(by_group[g][1]) for g in class_groups)
        assigned = {"train": 0, "val": 0, "test": 0}
        for group in class_groups:
            rows = by_group[group][1]
            # Split furthest below its proportionate target for this class.
            chosen = max(
                targets,
                key=lambda name: (targets[name] * class_total - assigned[name]),
            )
            split_indices[chosen].extend(rows)
            assigned[chosen] += len(rows)

    def take(indices):
        return [vectors[i] for i in indices], [labels[i] for i in indices]

    X_train, y_train = take(split_indices["train"])
    X_val, y_val = take(split_indices["val"])
    X_test, y_test = take(split_indices["test"])
    return X_train, y_train, X_val, y_val, X_test, y_test


def _candidate_models(random_state: int = 42):
    """Candidate estimators.  Imported lazily (sklearn is optional)."""

    from sklearn.ensemble import (
        ExtraTreesClassifier,
        HistGradientBoostingClassifier,
        RandomForestClassifier,
    )

    return {
        "random_forest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced_subsample",
            random_state=random_state, n_jobs=-1,
        ),
        "extra_trees": ExtraTreesClassifier(
            n_estimators=200, class_weight="balanced",
            random_state=random_state, n_jobs=-1,
        ),
        # HistGradientBoosting takes sample_weight instead of class_weight;
        # train_and_export computes balanced weights and passes them only
        # to this candidate (handled by name below).
        # Defaults (max_iter=100, lr=0.1) underfit this problem in the
        # first Colab run; the tuned values below were the single change
        # made after that audit -- more iterations at a gentler rate with
        # slightly larger leaves.  All candidates are still compared on
        # validation macro-F1, so this is a starting point, not a verdict.
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.06, max_leaf_nodes=63,
            random_state=random_state,
        ),
    }


def _balanced_sample_weights(labels: list[str]) -> list[float]:
    counts: dict[str, int] = {}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    total = len(labels)
    n_classes = len(counts)
    return [total / (n_classes * counts[label]) for label in labels]


def evaluate_classifier(model, X, y, labels: list[str] | None = None) -> dict:
    """Full metric bundle for one evaluation split (measured, not claimed).

    ``labels`` (optional) fixes the class order/coverage -- pass every class
    the model knows so rare classes with zero test support still appear in
    the report instead of being silently omitted.
    """

    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_recall_fscore_support,
    )

    predictions = model.predict(X)
    all_labels = list(labels) if labels is not None else sorted(set(y) | set(predictions))
    macro_f1 = float(f1_score(y, predictions, average="macro", labels=all_labels, zero_division=0))
    weighted_f1 = float(f1_score(y, predictions, average="weighted", labels=all_labels, zero_division=0))
    precision, recall, f1s, support = precision_recall_fscore_support(
        y, predictions, labels=all_labels, zero_division=0
    )
    per_class = {
        label: {
            "precision": round(float(p), 4),
            "recall": round(float(r), 4),
            "f1": round(float(f), 4),
            "support": int(s),
        }
        for label, p, r, f, s in zip(all_labels, precision, recall, f1s, support)
    }
    benign = BENIGN_LABEL in all_labels
    if benign:
        bi = all_labels.index(BENIGN_LABEL)
        # FPR = benign rows predicted as any attack / all benign rows.
        benign_total = int(support[bi])
        benign_correct = int(round(float(recall[bi]) * benign_total)) if benign_total else 0
        fpr = (benign_total - benign_correct) / benign_total if benign_total else 0.0
    else:
        fpr = 0.0
    return {
        "accuracy": round(float(accuracy_score(y, predictions)), 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "per_class": per_class,
        "benign_fpr": round(float(fpr), 4),
        "confusion_matrix_labels": all_labels,
        "confusion_matrix": confusion_matrix(y, predictions, labels=all_labels).tolist(),
        "n_samples": len(y),
    }


def train_and_export(
    dataset_path: str,
    out_dir: str,
    random_state: int = 42,
    benign_cap: int | None = None,
) -> dict:
    """Full pipeline: load → group-split → compare candidates → export.

    Selection uses validation macro F1 only.  The fitted pipeline and the
    chosen model are the validation winner fitted on the training split
    (test untouched until the final report metrics in model_metadata.json).

    ``benign_cap`` optionally subsamples the majority (Benign) class when
    compute is limited — the previous run effectively used ~99k of 2.39M
    rows, starving rare attack classes.  Prefer ``None`` (all rows) in
    Colab; if you must cap for time/memory, cap *Benign only* and keep
    every attack row (rare classes need every example they have).
    """

    import joblib
    import random as _random

    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import RobustScaler

    load_started = time.perf_counter()
    vectors, labels, groups, load_stats = load_labelled_dataset_with_groups(dataset_path)
    load_seconds = time.perf_counter() - load_started
    if len(vectors) < 100:
        raise ValueError(
            f"Need at least 100 usable labelled rows to train, got {len(vectors)} from {dataset_path}"
        )
    classes_present = sorted(set(labels))
    if len(classes_present) < 2:
        raise ValueError(f"Training data has a single class {classes_present}; cannot train a classifier")

    if benign_cap is not None:
        benign_idx = [i for i, y in enumerate(labels) if y == BENIGN_LABEL]
        if len(benign_idx) > benign_cap:
            _random.Random(random_state).shuffle(benign_idx)
            keep = set(benign_idx[:benign_cap]) | {
                i for i, y in enumerate(labels) if y != BENIGN_LABEL
            }
            vectors = [v for i, v in enumerate(vectors) if i in keep]
            labels = [y for i, y in enumerate(labels) if i in keep]
            groups = [g for i, g in enumerate(groups) if i in keep]
            load_stats["benign_cap_applied"] = benign_cap

    # Group-aware stratified splits (no 5-tuple straddles splits).
    X_train, y_train, X_val, y_val, X_test, y_test = make_group_splits(
        vectors, labels, groups, random_state=random_state
    )

    pipeline = Pipeline(
        [("imputer", SimpleImputer(strategy="median")), ("scaler", RobustScaler())]
    ).fit(X_train)
    Xtr = pipeline.transform(X_train)
    Xva = pipeline.transform(X_val)
    Xte = pipeline.transform(X_test)
    weights = _balanced_sample_weights(y_train)

    candidates = _candidate_models(random_state)
    val_results: dict[str, dict] = {}
    fitted: dict[str, object] = {}
    training_started = time.perf_counter()
    for name, model in candidates.items():
        candidate_started = time.perf_counter()
        if name == "hist_gradient_boosting":
            model.fit(Xtr, y_train, sample_weight=weights)
        else:
            model.fit(Xtr, y_train)
        fitted[name] = model
        val_results[name] = evaluate_classifier(model, Xva, y_val, labels=classes_present)
        val_results[name]["fit_seconds"] = round(time.perf_counter() - candidate_started, 3)
        logger.info(
            "candidate %s validation macro-F1=%s (%.1fs)",
            name, val_results[name]["macro_f1"], val_results[name]["fit_seconds"],
        )
    training_seconds = time.perf_counter() - training_started

    chosen_name = max(val_results, key=lambda n: val_results[n]["macro_f1"])
    chosen_model = fitted[chosen_name]
    test_metrics = evaluate_classifier(chosen_model, Xte, y_test, labels=classes_present)

    os.makedirs(out_dir, exist_ok=True)
    joblib.dump(chosen_model, os.path.join(out_dir, "threat_classifier.joblib"))
    joblib.dump(pipeline, os.path.join(out_dir, "classifier_preprocessing_pipeline.joblib"))
    with open(os.path.join(out_dir, "classifier_feature_config.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "feature_set_id": "flow_v1",
                "feature_names": list(FLOW_FEATURE_NAMES),
                "note": "Canonical schema -- must match Backend/detection/ml/flow_features.py exactly.",
            },
            fh, indent=2,
        )
    label_mapping = {"labels": [str(c) for c in chosen_model.classes_], "benign_label": BENIGN_LABEL}
    with open(os.path.join(out_dir, "label_mapping.json"), "w", encoding="utf-8") as fh:
        json.dump(label_mapping, fh, indent=2)

    import sklearn

    def _key_params(estimator) -> dict:
        """Small, JSON-safe hyperparameter snapshot for the report."""

        keys = (
            "n_estimators", "max_iter", "learning_rate", "max_leaf_nodes",
            "max_depth", "min_samples_leaf", "max_features", "class_weight",
        )
        params = getattr(estimator, "get_params", lambda: {})()
        return {
            key: params[key]
            for key in keys
            if key in params and isinstance(params[key], (str, int, float, bool, type(None)))
        }

    metadata = {
        "dataset_name": "NF-UNSW-NB15-v2",
        "dataset_source": "https://www.cyber.uq.edu.au/project/machine-learning-based-nids-datasets",
        "dataset_version": "v2 (43 extended NetFlow features; 2,390,275 flows per official page)",
        "training_date": datetime.now(timezone.utc).isoformat(),
        "trained_unix": time.time(),
        "selected_features": list(FLOW_FEATURE_NAMES),
        "feature_order": list(FLOW_FEATURE_NAMES),
        "label_mapping": label_mapping,
        "class_distribution_loaded": load_stats["class_distribution"],
        "rows_skipped_nonfinite": load_stats["rows_skipped_nonfinite"],
        "rows_with_nonfinite_values": load_stats.get("rows_with_nonfinite_values", 0),
        "duplicate_rows_dropped": load_stats.get("duplicate_rows_dropped", 0),
        "benign_cap_applied": benign_cap,
        "n_groups": load_stats.get("n_groups"),
        "split_sizes": {"train": len(X_train), "validation": len(X_val), "test": len(X_test)},
        "training_sample_count": len(X_train),
        "timing_seconds": {
            "dataset_load": round(load_seconds, 2),
            "candidate_training": round(training_seconds, 2),
        },
        "training_configuration": {
            "selected_model": chosen_name,
            "selected_model_params": _key_params(chosen_model),
            "candidates_evaluated": list(val_results),
            "selection_metric": "validation macro F1",
            "random_state": random_state,
            "class_weighting": "balanced (hist_gradient_boosting via sample_weight)",
            "preprocessing": "SimpleImputer(median) + RobustScaler, fitted on train only",
            "split_method": "stratified group split by 5-tuple (manual greedy assignment; no flow conversation straddles splits)",
            "rate_features": "SRC/DST_TO_SRC_SECOND_BYTES recomputed with canonical formula (see _recompute_rate_features), not taken from exporter columns",
        },
        "threshold_configuration": "backend uses ml_classifier_min_confidence; below it a prediction is reported as uncertain, not asserted",
        "sklearn_version": sklearn.__version__,
        "model_version": "classifier_flow_v1",
        "evaluation_results": {
            "validation_all_candidates": val_results,
            "test_chosen_model": test_metrics,
            "selection_note": "candidates and threshold choices used validation only; test metrics computed once after selection",
        },
    }
    with open(os.path.join(out_dir, "model_metadata.json"), "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)
    return metadata


def main(argv=None) -> int:
    """CLI mirror of notebooks 05/06 for reproducibility outside Colab."""

    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="NF-UNSW-NB15-v2 CSV path")
    parser.add_argument("--out-dir", required=True, help="artifact output directory")
    parser.add_argument(
        "--benign-cap", type=int, default=None,
        help="optional cap on Benign rows only (default: use ALL rows; attack rows are never capped)",
    )
    args = parser.parse_args(argv)
    metadata = train_and_export(args.data, args.out_dir, benign_cap=args.benign_cap)
    cfg = metadata["training_configuration"]
    print(
        f"Selected {cfg['selected_model']} "
        f"(validation F1 in {args.out_dir}/model_metadata.json)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
