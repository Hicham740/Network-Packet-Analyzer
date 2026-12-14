"""Supervised threat classifier over completed flows (live detector).

Sits beside the rule detectors and the Isolation Forest detector, sharing
the same flow aggregator and canonical schema.  Semantics:

* **Every** completed flow gets a classification event (benign, malicious,
  or uncertain) — counted in stats and broadcast for the frontend feed.
* Only confident *malicious* predictions become stored alerts.  Benign
  flows are normal operation; uncertain ones (max probability below
  ``ml_classifier_min_confidence``) are reported as uncertain and never
  asserted as a category — forcing a label there would fabricate certainty.
* Probabilities are the model's own estimates (RandomForest/ExtraTrees/
  HistGradientBoosting vote fractions).  They are *relative* confidences
  on this feature representation, not calibrated real-world probabilities;
  the evidence records them as-is with that caveat in the description.

Failure policy is identical to the other ML component: missing/incompatible
artifacts, missing sklearn, or prediction errors degrade to silence (stats
still report status), never to failed capture.
"""

from __future__ import annotations

import collections
import json
import logging
import os
import time

from detection.config import DetectionConfig
from detection.ml.flow_aggregator import BidirectionalFlowAggregator
from detection.ml.flow_features import (
    FLOW_FEATURE_NAMES,
    flow_features_to_vector,
    validate_flow_features,
)
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
)

logger = logging.getLogger(__name__)

_PROTOCOL_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP"}


def _install_pickle_compat_shims() -> None:
    """Alias old sklearn module paths so cross-version pickles can load.

    Models trained under scikit-learn 1.6.1 pickle HistGradientBoosting's
    loss classes under the top-level module name ``_loss`` (its Cython
    extension imported bare).  In 1.10 that extension lives at
    ``sklearn._loss._loss`` and the bare name no longer resolves, so
    joblib.load fails with ``No module named '_loss'``.  Registering the
    extension under the old name lets the unpickler find its
    ``__pyx_unpickle_*`` reconstructors.  This is a narrow compatibility
    alias only -- predictions still come from the saved model itself.

    Long-term fix remains retraining pinned to the serving
    scikit-learn version (see ML/README.md); this shim exists so a
    1.6-trained artifact keeps working meanwhile.
    """

    import sys

    try:
        from sklearn._loss import _loss as _sklearn_loss_ext
    except Exception:  # pragma: no cover - sklearn absent/too old: no shim
        return
    sys.modules.setdefault("_loss", _sklearn_loss_ext)


def _patch_cross_version_pipeline(pipeline) -> None:
    """Repair renamed fitted attributes on cross-version pipeline pickles.

    scikit-learn 1.6.1's SimpleImputer stores ``_fit_dtype``; 1.10's
    ``transform()`` reads ``_fill_dtype`` instead and raises AttributeError
    on the older pickle (verified live: load succeeds, transform fails).
    When -- and only when -- the new attribute is missing, copy the old
    one across.  Native (same-version) pipelines already have the new
    attribute and are left untouched.  Same long-term advice as the module
    shim above: retrain pinned to the serving version when convenient.
    """

    steps = []
    if hasattr(pipeline, "steps"):
        try:
            steps = [step for _name, step in pipeline.steps]
        except Exception:  # pragma: no cover - defensive
            steps = []
    for step in steps or [pipeline]:
        if hasattr(step, "_fit_dtype") and not hasattr(step, "_fill_dtype"):
            try:
                step._fill_dtype = step._fit_dtype
            except Exception:  # pragma: no cover - frozen objects etc.
                pass


def load_classifier_artifacts(config: DetectionConfig) -> dict | None:
    """Load + validate classifier artifacts; None means "stay silent".

    Validation is strict because a feature mismatch must never silently
    produce predictions: the feature_config list must equal
    FLOW_FEATURE_NAMES exactly (names and order), the label mapping must
    cover exactly the model's classes, a bare estimator must have its
    preprocessing pipeline sidecar, and the model must expose
    ``predict_proba`` (confidence is part of the contract).  Missing or
    invalid sidecars therefore disable the classifier instead of risking
    predictions on the wrong feature representation.
    """

    model_path = config.ml_classifier_model_path
    if not model_path or not os.path.exists(model_path):
        logger.info("Threat classifier model not found at %s; classifier silent", model_path)
        return None

    try:
        import joblib

        _install_pickle_compat_shims()
        model = joblib.load(model_path)
    except Exception:
        logger.exception("Failed to load threat classifier from %s; classifier disabled", model_path)
        return None

    if not hasattr(model, "predict_proba"):
        logger.warning("Threat classifier at %s has no predict_proba; disabled", model_path)
        return None

    # A full Pipeline exported as one file is accepted too (pipeline=None then).
    pipeline = None
    if not hasattr(model, "steps"):  # bare estimator: sidecar pipeline is required
        pre_path = config.ml_classifier_preprocessing_path
        if not pre_path or not os.path.exists(pre_path):
            logger.warning(
                "Classifier preprocessing pipeline missing at %s; disabled "
                "(a bare estimator cannot be applied to raw features)",
                pre_path,
            )
            return None
        try:
            _install_pickle_compat_shims()
            pipeline = joblib.load(pre_path)
            _patch_cross_version_pipeline(pipeline)
        except Exception:
            logger.exception("Failed to load classifier pipeline at %s; disabled", pre_path)
            return None
        if not hasattr(pipeline, "transform"):
            logger.warning(
                "Classifier pipeline at %s has no transform(); disabled", pre_path
            )
            return None

    labels = [str(c) for c in getattr(model, "classes_", [])]
    if not labels:
        logger.warning("Threat classifier at %s exposes no classes_; disabled", model_path)
        return None

    fc_path = config.ml_classifier_feature_config_path
    if not fc_path or not os.path.exists(fc_path):
        logger.warning("Classifier feature config missing at %s; disabled", fc_path)
        return None
    try:
        with open(fc_path, encoding="utf-8") as fh:
            feature_config = json.load(fh)
        if feature_config.get("feature_names") != FLOW_FEATURE_NAMES:
            logger.warning(
                "Classifier feature_config at %s does not match canonical flow schema; disabled",
                fc_path,
            )
            return None
    except Exception:
        logger.exception("Failed to read classifier feature config at %s; disabled", fc_path)
        return None

    benign_label = "Benign"
    lm_path = config.ml_classifier_label_mapping_path
    if not lm_path or not os.path.exists(lm_path):
        logger.warning("Classifier label mapping missing at %s; disabled", lm_path)
        return None
    try:
        with open(lm_path, encoding="utf-8") as fh:
            mapping = json.load(fh)
        mapped_labels = [str(x) for x in mapping.get("labels", [])]
        benign_label = str(mapping.get("benign_label", benign_label))
        if not mapped_labels or set(mapped_labels) != set(labels):
            logger.warning(
                "label_mapping.json labels %r != model classes %r; disabled",
                mapped_labels,
                labels,
            )
            return None
    except Exception:
        logger.exception("Failed to read label mapping at %s; disabled", lm_path)
        return None

    metadata = {}
    meta_path = os.path.join(os.path.dirname(os.path.abspath(model_path)), "model_metadata.json")
    if os.path.exists(meta_path):
        try:
            with open(meta_path, encoding="utf-8") as fh:
                metadata = json.load(fh)
        except Exception:  # metadata is provenance, not required to run
            metadata = {}

    return {
        "model": model,
        "pipeline": pipeline,
        "feature_names": list(FLOW_FEATURE_NAMES),
        "labels": labels,
        "benign_label": benign_label,
        "model_version": metadata.get("model_version", "classifier_flow_v1"),
        "metadata": metadata,
    }


class ThreatClassifierDetector:
    """Predict a threat category for each completed flow.

    Parameters mirror MLAnomalyDetector: injected ``bundle``/``aggregator``
    exist for tests; production loads from config paths when enabled.
    """

    def __init__(
        self,
        config: DetectionConfig,
        bundle: dict | None = None,
        aggregator: BidirectionalFlowAggregator | None = None,
    ) -> None:
        self.config = config
        self.enabled = bool(config.ml_classifier_enabled)
        self.aggregator = aggregator or BidirectionalFlowAggregator(
            inactive_timeout_seconds=config.ml_flow_inactive_timeout_seconds,
            active_timeout_seconds=config.ml_flow_active_timeout_seconds,
            max_tracked_flows=config.ml_flow_max_tracked,
            sweep_interval_packets=config.ml_flow_sweep_interval_packets,
        )
        self._bundle: dict | None = bundle
        self._model = None
        self._pipeline = None
        self._error: str | None = None

        if self.enabled:
            if self._bundle is None:
                self._bundle = load_classifier_artifacts(config)
            if self._bundle is not None:
                self._model = self._bundle.get("model")
                self._pipeline = self._bundle.get("pipeline")
                if self._model is None or not hasattr(self._model, "predict_proba"):
                    self._error = "model bundle has no predict_proba estimator"
                    self._model = None
                else:
                    logger.info(
                        "Threat classifier active (%s, %d classes)",
                        self._bundle.get("model_version"),
                        len(self._bundle.get("labels") or []),
                    )
            else:
                self._error = f"no usable classifier artifacts at {config.ml_classifier_model_path}"

        self._reset_stats()

    @property
    def has_model(self) -> bool:
        return self._model is not None

    def _reset_stats(self) -> None:
        self._total = 0
        self._benign = 0
        self._malicious = 0
        self._uncertain = 0
        self._by_category: dict[str, int] = {}
        self._inference_ms_total = 0.0
        self._recent: collections.deque[dict] = collections.deque(maxlen=200)
        self._pending_events: list[dict] = []
        self._flow_seq = 0

    def reset(self) -> None:
        """New capture session: drop flows, counters and pending events."""

        self.aggregator.reset()
        self._reset_stats()

    def drain_events(self) -> list[dict]:
        """Return classification events accumulated since the last call."""

        events = self._pending_events
        self._pending_events = []
        return events

    def stats(self) -> dict:
        """Status snapshot for GET /api/ml/status and the dashboard."""

        total = self._total
        return {
            "enabled": self.enabled,
            "has_model": self.has_model,
            "error": self._error if not self.has_model else None,
            "model_version": (self._bundle or {}).get("model_version"),
            "labels": (self._bundle or {}).get("labels", []),
            "total_classified": total,
            "benign": self._benign,
            "malicious": self._malicious,
            "uncertain": self._uncertain,
            "by_category": dict(self._by_category),
            "avg_inference_ms": round(self._inference_ms_total / total, 3) if total else 0.0,
            "recent": list(reversed(self._recent)),
        }

    def check(self, packet) -> list[Alert]:
        """Classify each flow completed by this packet (alerts only)."""

        if not self.enabled or self._model is None:
            return []
        try:
            completed = self.aggregator.add(packet)
        except Exception:  # pragma: no cover - defensive by design
            logger.exception("Classifier flow aggregation failed; continuing capture")
            return []

        alerts = []
        for record in completed:
            alert = self._classify(record)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _classify(self, record: dict) -> Alert | None:
        ok, errors = validate_flow_features(record)
        if not ok:
            logger.warning("Flow failed canonical schema validation: %s", errors)
            return None

        vector = [flow_features_to_vector(record)]
        started = time.perf_counter()
        try:
            matrix = vector
            if self._pipeline is not None and hasattr(self._pipeline, "transform"):
                matrix = self._pipeline.transform(matrix)
            probabilities = self._model.predict_proba(matrix)[0]
        except Exception:  # pragma: no cover - defensive by design
            logger.exception("Threat classification failed; continuing capture")
            return None
        inference_ms = (time.perf_counter() - started) * 1000.0

        labels = [str(c) for c in self._model.classes_]
        best_idx = int(max(range(len(probabilities)), key=lambda i: probabilities[i]))
        predicted = labels[best_idx]
        confidence = float(probabilities[best_idx])
        benign_label = (self._bundle or {}).get("benign_label", "Benign")

        if confidence < float(self.config.ml_classifier_min_confidence):
            verdict = "uncertain"
        elif predicted == benign_label:
            verdict = "benign"
        else:
            verdict = "malicious"

        self._flow_seq += 1
        top = sorted(
            ((labels[i], float(p)) for i, p in enumerate(probabilities)),
            key=lambda kv: kv[1],
            reverse=True,
        )[:3]
        event = {
            "flow_id": self._flow_seq,
            "timestamp": float(record.get("_last_ts") or 0.0),
            "predicted_category": predicted,
            "verdict": verdict,
            "confidence": round(confidence, 6),
            "source_ip": record.get("_initiator_ip"),
            "source_port": record.get("_initiator_port"),
            "destination_ip": record.get("_responder_ip"),
            "destination_port": record.get("_responder_port"),
            "protocol": _PROTOCOL_NAMES.get(int(record.get("_protocol", 0)), str(record.get("_protocol"))),
            "top_probabilities": {label: round(prob, 6) for label, prob in top},
            "inference_ms": round(inference_ms, 3),
            "model_version": (self._bundle or {}).get("model_version"),
        }
        self._pending_events.append(event)
        self._recent.append(event)
        self._total += 1
        self._inference_ms_total += inference_ms
        self._by_category[predicted] = self._by_category.get(predicted, 0) + 1
        if verdict == "benign":
            self._benign += 1
        elif verdict == "malicious":
            self._malicious += 1
        else:
            self._uncertain += 1

        if verdict != "malicious":
            return None  # benign/uncertain flows are counted+broadcast, not alerts

        return Alert(
            id=0,
            threat_type=ThreatType.ML_CLASSIFICATION,
            severity=Severity.HIGH if confidence >= 0.9 else Severity.MEDIUM,
            status=DetectionStatus.SUSPICIOUS,
            source_ip=record.get("_initiator_ip"),
            destination_ip=record.get("_responder_ip"),
            timestamp=float(record.get("_last_ts") or 0.0),
            description=(
                f"ML threat classification: predicted '{predicted}' with "
                f"confidence {confidence:.1%} for this completed flow. "
                "This is a model prediction, not proof of maliciousness."
            ),
            evidence={
                "predicted_category": predicted,
                "confidence": round(confidence, 6),
                "verdict": verdict,
                "top_probabilities": event["top_probabilities"],
                "flow_id": self._flow_seq,
                "inference_ms": round(inference_ms, 3),
                "model_version": event["model_version"],
                "protocol": event["protocol"],
                "source_port": record.get("_initiator_port"),
                "destination_port": record.get("_responder_port"),
                "features": {name: record.get(name) for name in FLOW_FEATURE_NAMES},
            },
        )
