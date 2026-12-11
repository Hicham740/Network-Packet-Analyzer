"""Isolation Forest training, saving and loading.

What Isolation Forest does (briefly)
------------------------------------
It builds many random decision trees over random feature subsets.  Normal
points live in dense regions and need many splits to isolate; anomalies
are few and different, so random splits isolate them in very few steps.
Each point's *average path length* across the trees becomes its anomaly
score: short path = strange.  ``decision_function`` exposes that score
shifted so the training-set quantile implied by ``contamination`` sits at
0 -- negative means "in the anomalous tail".

Why it fits this project
------------------------
* Unsupervised: we have no labeled attack traffic (and must not invent
  any); it learns only the shape of assumed-normal windows.
* Lightweight/CPU-friendly: 100 small trees over 13 features trains in
  well under a second and predicts per window (not per packet).
* No scaling needed: tree splits are order-based, so raw feature units
  (bytes vs counts) do not distort it.  Simpler pipeline, fewer bugs.

What it does *not* do
----------------------
It knows nothing about attack types.  An alert therefore says "this window
did not look like your normal traffic" -- full stop.  Calling it a specific
attack would be inventing certainty the model does not have.

Training-data variance matters
------------------------------
If every training window were identical, most features would be constant
and the forest would learn almost nothing (and flag trivial deviations).
Real normal traffic varies -- counts, sizes, protocol mix -- and that
variance is precisely what defines the learned "normal" region.  Collect
across varied times of day, not one quiet minute repeated.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone

from detection.ml.dataset import load_dataset
from detection.ml.features import FEATURE_NAMES

logger = logging.getLogger(__name__)


def _import_sklearn():
    """Lazy sklearn import: detection must work with ML unavailable.

    Importing at module scope would make the whole backend fail to start
    on a machine without scikit-learn.  Importing here means only actual
    training/prediction paths require it, and they fail with a clear,
    catchable ImportError instead of a startup crash.
    """

    from sklearn.ensemble import IsolationForest

    return IsolationForest


def train_model(vectors: list[list[float]], contamination: float = 0.05):
    """Fit an Isolation Forest on feature vectors.  Returns the model.

    ``contamination`` is the expected fraction of anomalies *in the
    training data*: it tells the model where to draw the normal/anomaly
    boundary (a quantile of training scores).  With assumed-normal data
    the contamination default (5%) simply tolerates the odd unusual-but-
    innocent window in the training set instead of fitting it as "normal".
    """

    IsolationForest = _import_sklearn()
    if not (0.0 < float(contamination) < 0.5):
        raise ValueError("contamination must be in (0, 0.5)")

    model = IsolationForest(
        n_estimators=100,  # more trees = stabler scores; 100 is plenty here
        contamination=float(contamination),
        random_state=42,  # fixed seed: same data -> same model (reproducible)
        n_jobs=1,  # single-threaded: prediction happens in the capture path
    )
    model.fit(vectors)
    return model


def save_model(bundle: dict, path: str) -> str:
    """Persist a model bundle with joblib; returns the path written."""

    import joblib  # lazy: see _import_sklearn rationale

    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    joblib.dump(bundle, path)
    return path


def load_model_bundle(path: str) -> dict | None:
    """Load a saved bundle, or ``None`` when missing/unreadable/incompatible.

    Returning ``None`` (with a log line) instead of raising is deliberate:
    a missing or corrupt model file must degrade to "ML silent", never
    break capture or the API.  Bundles whose feature contract differs from
    the current FEATURE_NAMES are rejected for the same reason -- scoring
    with a misaligned vector would produce confident nonsense.
    """

    if not path or not os.path.exists(path):
        logger.info("ML model not found at %s; ML detection stays silent", path)
        return None
    try:
        import joblib

        bundle = joblib.load(path)
    except Exception:
        logger.exception("Failed to load ML model from %s; ML disabled", path)
        return None

    if not isinstance(bundle, dict) or "model" not in bundle:
        logger.warning("ML bundle at %s has no model; ML disabled", path)
        return None
    if bundle.get("feature_names") != FEATURE_NAMES:
        logger.warning(
            "ML bundle at %s was trained with different features %r (current: %r); ML disabled",
            path,
            bundle.get("feature_names"),
            FEATURE_NAMES,
        )
        return None
    return bundle


def load_artifacts(
    model_path: str,
    preprocessing_path: str | None = None,
    feature_config_path: str | None = None,
) -> dict | None:
    """Load the Colab-exported artifact set, normalized to a detector bundle.

    Two on-disk formats are supported, distinguished by content:

    * **Legacy bundle** (local train_model.py): a dict with ``model`` and
      window ``feature_names``.  Delegated to :func:`load_model_bundle`;
      the returned bundle gains ``mode="window"`` and ``pipeline=None``.
    * **Colab artifacts**: a bare IsolationForest in ``model_path``
      (``isolation_forest.joblib``), an optional fitted preprocessing
      pipeline, and ``feature_config.json`` declaring the exact ordered
      feature list.  The feature list MUST equal the canonical
      ``FLOW_FEATURE_NAMES`` from flow_features.py — any mismatch (names,
      order, count) disables ML with a clear error.  Scoring a model with
      a differently-ordered vector silently would be confident nonsense.

    Returns ``None`` (ML silent) on any problem — same policy as legacy.
    """

    import json

    from detection.ml.flow_features import FLOW_FEATURE_NAMES, FEATURE_SET_ID

    if not model_path or not os.path.exists(model_path):
        logger.info("ML model not found at %s; ML detection stays silent", model_path)
        return None

    try:
        import joblib

        loaded = joblib.load(model_path)
    except Exception:
        logger.exception("Failed to load ML model from %s; ML disabled", model_path)
        return None

    # Legacy dict bundle: validate exactly as before.
    if isinstance(loaded, dict) and "model" in loaded:
        if loaded.get("feature_names") != FEATURE_NAMES:
            logger.warning(
                "Legacy ML bundle at %s has incompatible features %r; ML disabled",
                model_path,
                loaded.get("feature_names"),
            )
            return None
        if loaded.get("mode") not in ("window", "flow"):
            loaded["mode"] = "window"
        loaded.setdefault("pipeline", None)
        return loaded

    # Colab artifact set: bare forest + feature_config.json (+ pipeline).
    feature_names = None
    if feature_config_path and os.path.exists(feature_config_path):
        try:
            with open(feature_config_path, encoding="utf-8") as fh:
                feature_config = json.load(fh)
            feature_names = feature_config.get("feature_names")
            if feature_config.get("feature_set_id") not in (None, FEATURE_SET_ID):
                logger.warning(
                    "feature_config.json declares feature_set_id=%r, expected %r; ML disabled",
                    feature_config.get("feature_set_id"),
                    FEATURE_SET_ID,
                )
                return None
        except Exception:
            logger.exception(
                "Failed to read feature config at %s; ML disabled", feature_config_path
            )
            return None

    if feature_names != FLOW_FEATURE_NAMES:
        logger.warning(
            "ML model at %s has no compatible flow feature_config (expected canonical %s, got %r); ML disabled",
            model_path,
            FEATURE_SET_ID,
            feature_names,
        )
        return None

    pipeline = None
    if preprocessing_path and os.path.exists(preprocessing_path):
        try:
            pipeline = joblib.load(preprocessing_path)
        except Exception:
            logger.exception(
                "Failed to load preprocessing pipeline at %s; ML disabled",
                preprocessing_path,
            )
            return None

    return {
        "model": loaded,
        "pipeline": pipeline,
        "feature_names": list(FLOW_FEATURE_NAMES),
        "mode": "flow",
        "contamination": getattr(loaded, "contamination", None),
        "n_samples": None,
    }


def train_and_save(
    dataset_path: str,
    model_path: str,
    contamination: float = 0.05,
    min_samples: int = 100,
) -> dict:
    """Train from a dataset CSV and save the bundle.  Returns the bundle.

    Raises ValueError when the dataset has fewer than ``min_samples``
    windows: an Isolation Forest fitted to a handful of points would just
    memorise noise.  Collect more normal traffic first (collect_data.py).
    """

    vectors, _labels, _rows = load_dataset(dataset_path)
    if len(vectors) < min_samples:
        raise ValueError(
            f"Need at least {min_samples} feature windows to train, "
            f"got {len(vectors)} in {dataset_path}. Collect more normal "
            f"traffic first (see collect_data.py)."
        )

    model = train_model(vectors, contamination=contamination)
    bundle = {
        "model": model,
        "feature_names": list(FEATURE_NAMES),
        "contamination": float(contamination),
        "n_samples": len(vectors),
        "dataset_path": dataset_path,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "trained_unix": time.time(),
        # Provenance honesty: what was this model actually trained on?
        "training_data_kind": "assumed_normal_windows (operator-collected; see dataset label column)",
    }
    save_model(bundle, model_path)
    logger.info(
        "Trained Isolation Forest on %d windows (contamination=%s) -> %s",
        len(vectors),
        contamination,
        model_path,
    )
    return bundle
