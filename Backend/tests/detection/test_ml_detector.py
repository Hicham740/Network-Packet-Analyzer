"""ML detector + engine-integration tests (synthetic training data).

The model under test is trained on *synthetic* normal windows
(packet_builders.synthetic_normal_packets) -- the assertions verify the
integration contract (silent when model-less, suspicious-only ML alerts
with scores in evidence, dedup through AlertManager, rules unaffected),
not real-world accuracy.  Measured behaviour of these synthetic scenarios
is exactly what the assertions pin.
"""

from dataclasses import replace

import pytest

pytest.importorskip("sklearn")

from detection.alert_manager import AlertManager  # noqa: E402
from detection.config import DEFAULT_CONFIG  # noqa: E402
from detection.detection_engine import DetectionEngine  # noqa: E402
from detection.ml.detector import MLAnomalyDetector  # noqa: E402
from detection.ml.features import FEATURE_NAMES, FeatureExtractor, features_to_vector  # noqa: E402
from detection.ml.model import train_model  # noqa: E402
from detection.models import DetectionStatus, Severity, ThreatType  # noqa: E402

from packet_builders import feed, synthetic_normal_packets, tcp_packet  # noqa: E402

WINDOW = 2.0
CFG = replace(
    DEFAULT_CONFIG,
    ml_enabled=True,
    ml_prediction_window_seconds=WINDOW,
    ml_contamination=0.05,
)


def _train_synthetic_bundle(n_windows=200):
    """Train on synthetic normal windows; return a loadable bundle dict."""

    extractor = FeatureExtractor(window_seconds=WINDOW)
    vectors = []
    for packet in synthetic_normal_packets(n_windows=n_windows, window_seconds=WINDOW):
        features = extractor.add(packet)
        if features is not None:
            vectors.append(features_to_vector(features))
    model = train_model(vectors, contamination=0.05)
    return {
        "model": model,
        "feature_names": list(FEATURE_NAMES),
        "contamination": 0.05,
        "n_samples": len(vectors),
    }


@pytest.fixture(scope="module")
def bundle():
    return _train_synthetic_bundle()


def _normal_window_packets(start=5000.0):
    """One ordinary browsing-like window (matches synthetic training shape)."""

    return [
        tcp_packet(dport=443, sport=51000 + i, flags="PA", ts=start + i * 0.2)
        for i in range(7)
    ]


def _scan_window_packets(start=6000.0):
    """One extreme scanning window: 400 SYNs, 100 distinct ports, ~1s."""

    packets = [
        tcp_packet(dport=1000 + i % 100, sport=52000 + i, flags="S", ts=start + i * 0.0025)
        for i in range(400)
    ]
    packets.append(tcp_packet(dport=443, sport=59999, flags="PA", ts=start + 3.0))
    return packets


def test_missing_model_stays_silent_and_never_crashes(tmp_path):
    cfg = replace(CFG, ml_model_path=str(tmp_path / "absent.joblib"))
    detector = MLAnomalyDetector(cfg)  # must not raise
    assert detector.has_model is False
    results = [detector.check(p) for p in _scan_window_packets()]
    assert all(r is None for r in results)


def test_disabled_detector_stays_silent_even_with_model(bundle):
    detector = MLAnomalyDetector(
        replace(CFG, ml_enabled=False), model_bundle=bundle
    )
    assert detector.check(_scan_window_packets()[0]) is None


def test_normal_window_produces_no_ml_alert(bundle):
    detector = MLAnomalyDetector(CFG, model_bundle=bundle)
    alerts = []
    for packet in _normal_window_packets():
        result = detector.check(packet)
        alerts.append(result)
    closing = detector.check(tcp_packet(dport=443, flags="PA", ts=5000.0 + WINDOW + 0.5))
    assert all(a is None for a in alerts)
    assert closing is None  # normal window judged normal


def test_anomalous_window_produces_ml_alert(bundle):
    detector = MLAnomalyDetector(CFG, model_bundle=bundle)
    alerts = [
        a for a in (detector.check(p) for p in _scan_window_packets()) if a
    ]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.threat_type == ThreatType.ML_ANOMALY
    # An anomaly is never proof of a named attack: always suspicious/medium.
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.source_ip is None  # aggregate window: no invented attribution
    assert "anomaly_score" in alert.evidence
    assert "features" in alert.evidence
    assert "not proof of an attack" in alert.description


def test_engine_ml_integration_and_duplicate_suppression(bundle):
    """ML alerts flow through the engine; AlertManager cooldown dedups them."""

    detector = MLAnomalyDetector(CFG, model_bundle=bundle)
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=60.0),
        rules=[],  # isolate ML: no rule alerts in this test
        ml_detector=detector,
    )
    emitted = feed(engine, _scan_window_packets(start=7000.0))
    assert [a.threat_type for a in emitted] == [ThreatType.ML_ANOMALY]

    # A second identical extreme window seconds later: same dedup key
    # (ml_anomaly, None, None) inside the 60s cooldown -> suppressed.
    second = feed(engine, _scan_window_packets(start=7010.0))
    assert second == []
    assert len(engine.get_alerts()) == 1


def test_engine_with_rules_and_ml_both_fire_independently(bundle):
    """Existing rules are unaffected by ML being present (and vice versa)."""

    detector = MLAnomalyDetector(CFG, model_bundle=bundle)
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        rules=None,  # production default rules
        config=CFG,
        ml_detector=detector,
    )
    # A classic fast scan also trips the port-scan *rule*; whatever ML does
    # on top must not break or duplicate the rule alert.
    packets = [
        tcp_packet(dport=8000 + i, sport=53000 + i, flags="S", ts=8000.0 + i * 0.01)
        for i in range(30)
    ]
    packets.append(tcp_packet(dport=443, flags="PA", ts=8000.0 + WINDOW + 1.0))
    emitted = feed(engine, packets)
    types = [a.threat_type for a in emitted]
    assert ThreatType.PORT_SCAN in types
    # No duplicate ids in what the engine emitted/stored.
    assert len({a.id for a in emitted}) == len(emitted)


def test_default_engine_has_no_ml_detector():
    """ML is opt-in: a default engine behaves exactly as before."""
    assert DetectionEngine().ml_detector is None


def test_engine_reset_clears_ml_window_state(bundle):
    detector = MLAnomalyDetector(CFG, model_bundle=bundle)
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        rules=[],
        ml_detector=detector,
    )
    # Partial window, then reset: the partial evidence must be forgotten.
    for packet in _scan_window_packets(start=9000.0)[:50]:
        engine.process(packet)
    engine.reset()
    assert detector.extractor.flush() is None
    assert engine.get_alerts() == []
