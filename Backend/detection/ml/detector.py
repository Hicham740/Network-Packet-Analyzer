"""Live ML anomaly detector: windowed prediction next to the rules.

The detector deliberately follows the same ``check(packet)`` protocol as
the rule-based detectors, so ``DetectionEngine`` treats it uniformly.  The
differences are inside:

* It accumulates packets via :class:`FeatureExtractor` and predicts once
  per completed window -- per-packet prediction would be both expensive
  and statistically meaningless.
* With no model (disabled, missing file, incompatible bundle) it returns
  ``None`` immediately and does not even accumulate windows.  ML failure
  modes are all "silent", never "crash capture".
* Its alerts are always ``ML_ANOMALY`` + ``SUSPICIOUS`` + ``MEDIUM``:
  the model can say a window is *unusual*, never that a specific attack
  occurred.  Naming an attack from an anomaly score would be fabrication.
* Duplicate suppression is inherited from AlertManager: window-mode alerts
  share the key ``(ml_anomaly, None, None)`` (60 s cooldown).  Flow-mode
  alerts key by their flow endpoints instead.

Two feature modes, chosen by the loaded bundle's feature contract:

* ``window`` (legacy local bundles): one prediction per time window over
  aggregate packet statistics (features.py).
* ``flow`` (Colab NF-UNSW-NB15-v2 artifacts): one prediction per completed
  bidirectional flow over the canonical schema in flow_features.py, with
  the exported preprocessing pipeline applied first.  This is the mode
  whose training/inference representations actually match.
"""

from __future__ import annotations

import logging

from detection.config import DetectionConfig
from detection.ml.features import FEATURE_NAMES, FeatureExtractor, features_to_vector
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


class MLAnomalyDetector:
    """Isolation-Forest detector over aggregated traffic windows.

    Parameters
    ----------
    config:
        Central configuration; ``ml_enabled`` gates construction-time
        behaviour along with window/threshold/contamination settings.
    model_bundle:
        Optional pre-loaded bundle (see model.load_model_bundle).  ``None``
        means "try loading from config.ml_model_path".  Tests inject a
        freshly trained bundle directly.
    extractor:
        Optional pre-built FeatureExtractor (tests).
    """

    def __init__(
        self,
        config: DetectionConfig,
        model_bundle: dict | None = None,
        extractor: FeatureExtractor | None = None,
        flow_aggregator: BidirectionalFlowAggregator | None = None,
    ) -> None:
        self.config = config
        self.enabled = bool(config.ml_enabled)
        self.extractor = extractor or FeatureExtractor(
            window_seconds=config.ml_prediction_window_seconds
        )
        self.flow_aggregator = flow_aggregator or BidirectionalFlowAggregator(
            inactive_timeout_seconds=config.ml_flow_inactive_timeout_seconds,
            active_timeout_seconds=config.ml_flow_active_timeout_seconds,
            max_tracked_flows=config.ml_flow_max_tracked,
            sweep_interval_packets=config.ml_flow_sweep_interval_packets,
        )

        self._bundle: dict | None = None
        self._model = None
        self._pipeline = None
        # "window" (legacy) until a bundle proves otherwise.
        self.mode: str = "window"
        if self.enabled:
            bundle = model_bundle
            if bundle is None:
                # Deferred import: keeps ML optional at module load time.
                # load_artifacts handles both the legacy dict bundle and
                # the Colab artifact set, validating feature contracts.
                from detection.ml.model import load_artifacts

                bundle = load_artifacts(
                    config.ml_model_path,
                    config.ml_preprocessing_path,
                    config.ml_feature_config_path,
                )
            if bundle is not None:
                # Mode from the bundle's declared contract; injected test
                # bundles without "mode" are inferred from feature_names.
                declared = bundle.get("mode")
                if declared in ("window", "flow"):
                    self.mode = declared
                elif bundle.get("feature_names") == FLOW_FEATURE_NAMES:
                    self.mode = "flow"
                elif bundle.get("feature_names") == FEATURE_NAMES:
                    self.mode = "window"
                self._bundle = bundle
                self._model = bundle.get("model")
                self._pipeline = bundle.get("pipeline")
                logger.info(
                    "ML anomaly detection active in %s mode (trained on %s samples, contamination=%s)",
                    self.mode,
                    bundle.get("n_samples"),
                    bundle.get("contamination"),
                )
            else:
                logger.warning(
                    "ML enabled but no usable model at %s; ML stays silent "
                    "(collect + train first, see detection/ml/collect_data.py)",
                    config.ml_model_path,
                )

    @property
    def has_model(self) -> bool:
        return self._model is not None

    def reset(self) -> None:
        """Drop incomplete window/flow state (new capture session)."""

        self.extractor.reset()
        self.flow_aggregator.reset()

    def check(self, packet):
        """Count the packet; predict on window/flow completion.

        Returns ``None``, a single Alert (window mode), or a list of Alerts
        (flow mode: several flows can complete on one packet, e.g. an
        expiry sweep).  DetectionEngine normalises all three shapes.
        """

        # Disabled or model-less: stay silent *and* save the work.  This is
        # also the missing-model behaviour required by the spec: capture
        # proceeds exactly as before.
        if not self.enabled or self._model is None:
            return None

        if self.mode == "flow":
            return self._check_flow(packet)

        try:
            features = self.extractor.add(packet)
        except Exception:  # pragma: no cover - defensive by design
            logger.exception("ML feature extraction failed; continuing capture")
            return None

        if features is None:
            return None  # window still accumulating

        return self._predict_window(features)

    def _check_flow(self, packet) -> list[Alert]:
        try:
            completed = self.flow_aggregator.add(packet)
        except Exception:  # pragma: no cover - defensive by design
            logger.exception("ML flow aggregation failed; continuing capture")
            return []
        alerts = []
        for record in completed:
            alert = self._predict_flow(record)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _score_vector(self, vector: list[float]) -> tuple[float, int] | None:
        """Apply the exported preprocessing pipeline, then score.

        The pipeline object from Colab is fitted on training data only
        (imputer + scaler); applying the *same object* here is what makes
        training/inference preprocessing identical by construction rather
        than by convention.
        """

        try:
            matrix = [vector]
            if self._pipeline is not None and hasattr(self._pipeline, "transform"):
                matrix = self._pipeline.transform(matrix)
            decision = float(self._model.decision_function(matrix)[0])
            predicted = int(self._model.predict(matrix)[0])
        except Exception:  # pragma: no cover - defensive by design
            logger.exception("ML prediction failed; continuing capture")
            return None
        return -decision, predicted

    def _predict_flow(self, record: dict) -> Alert | None:
        """Score one completed flow against the canonical schema."""

        ok, errors = validate_flow_features(record)
        if not ok:
            # Incompatible live features must disable this prediction
            # loudly in logs, never silently score a wrong-shaped vector.
            logger.warning("Flow features failed schema validation: %s", errors)
            return None

        scored = self._score_vector(flow_features_to_vector(record))
        if scored is None:
            return None
        anomaly_score, predicted = scored
        if predicted != -1 or anomaly_score < self.config.ml_anomaly_threshold:
            return None

        features = {name: record.get(name) for name in FLOW_FEATURE_NAMES}
        return Alert(
            id=0,  # Assigned by AlertManager when stored.
            threat_type=ThreatType.ML_ANOMALY,
            severity=Severity.MEDIUM,
            status=DetectionStatus.SUSPICIOUS,
            source_ip=record.get("_initiator_ip"),
            destination_ip=record.get("_responder_ip"),
            timestamp=float(record.get("_last_ts") or 0.0),
            description=(
                "ML anomaly: this completed flow differs from learned normal "
                f"traffic (anomaly_score={anomaly_score:.4f}). This is not "
                "proof of an attack and does not identify one; inspect the "
                "flow features and packet capture."
            ),
            evidence={
                "anomaly_score": round(anomaly_score, 6),
                "decision_function": round(-anomaly_score, 6),
                "contamination": (self._bundle or {}).get("contamination"),
                "model_n_samples": (self._bundle or {}).get("n_samples"),
                "protocol": record.get("_protocol"),
                "initiator_port": record.get("_initiator_port"),
                "features": features,
            },
        )

    def _predict_window(self, features: dict) -> Alert | None:
        """Score one completed window; alert when it looks anomalous.

        ``decision_function`` returns higher-is-more-normal scores; we
        negate it into ``anomaly_score`` (higher = stranger) because that
        is how operators naturally read thresholds.  A window alerts only
        when the model itself calls it an outlier (``predict == -1``) *and*
        the score reaches the configured threshold -- the threshold alone
        could fire on windows inside the training quantile boundary
        semantics, and predict alone ignores the operator's extra gate.
        """

        vector = features_to_vector(features)
        scored = self._score_vector(vector)
        if scored is None:
            return None
        anomaly_score, predicted = scored

        if predicted != -1 or anomaly_score < self.config.ml_anomaly_threshold:
            return None

        window_start = features.get("window_start")
        return Alert(
            id=0,  # Assigned by AlertManager when stored.
            threat_type=ThreatType.ML_ANOMALY,
            # Always MEDIUM + SUSPICIOUS: an anomaly is a reason to look,
            # never proof of attack, and never a named attack type.
            severity=Severity.MEDIUM,
            status=DetectionStatus.SUSPICIOUS,
            # Aggregates have no single source/destination; evidence carries
            # the feature values instead of inventing an IP attribution.
            source_ip=None,
            destination_ip=None,
            timestamp=float(window_start or 0.0) + float(features.get("window_seconds", 0.0)),
            description=(
                "ML anomaly: this traffic window differs from learned normal "
                f"traffic (anomaly_score={anomaly_score:.4f}). This is not "
                "proof of an attack; inspect the window features and packet "
                "capture."
            ),
            evidence={
                "anomaly_score": round(anomaly_score, 6),
                "decision_function": round(-anomaly_score, 6),
                "contamination": (self._bundle or {}).get("contamination"),
                "model_n_samples": (self._bundle or {}).get("n_samples"),
                "window_seconds": features.get("window_seconds"),
                "packet_count": features.get("packet_count"),
                "features": {
                    name: features.get(name)
                    for name in (
                        "packet_rate",
                        "avg_packet_size",
                        "unique_dst_ports",
                        "syn_count",
                        "connection_frequency",
                    )
                },
            },
        )
