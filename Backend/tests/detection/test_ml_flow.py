"""Flow-mode ML tests: aggregation, schema parity, artifacts, detector.

All traffic here is *synthetic* (packet_builders + local generators).  The
tiny Isolation Forest trained in the fixture exists only to exercise the
artifact-loading and prediction contract -- it is not the production model
(that one is trained in Google Colab on NF-UNSW-NB15-v2, see ML/README.md).
"""

from __future__ import annotations

import json
import random
from dataclasses import replace

import pytest

pytest.importorskip("sklearn")

from detection.alert_manager import AlertManager  # noqa: E402
from detection.config import DEFAULT_CONFIG  # noqa: E402
from detection.detection_engine import DetectionEngine  # noqa: E402
from detection.ml.detector import MLAnomalyDetector  # noqa: E402
from detection.ml.features import FEATURE_NAMES  # noqa: E402
from detection.ml.flow_aggregator import BidirectionalFlowAggregator  # noqa: E402
from detection.ml.flow_features import (  # noqa: E402
    FLOW_FEATURE_NAMES,
    dataset_row_to_flow_features,
    flow_features_to_vector,
    validate_flow_features,
)
from detection.ml.model import load_artifacts, train_model  # noqa: E402
from detection.models import DetectionStatus, Severity, ThreatType  # noqa: E402

from packet_builders import tcp_packet, udp_packet  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic flow generators (deterministic seeds)
# ---------------------------------------------------------------------------


def _normal_flow_packets(rng, sport, start, src="10.0.0.1", dst="10.0.0.2"):
    """One ordinary short TCP flow, shaped like the training flows."""

    seq = [
        tcp_packet(src=src, dst=dst, sport=sport, dport=443, flags="S", ts=start),
        tcp_packet(src=dst, dst=src, sport=443, dport=sport, flags="SA", ts=start + 0.1),
    ]
    t = start + 0.2
    for _ in range(rng.randint(5, 12)):
        t += rng.uniform(0.05, 0.4)
        seq.append(tcp_packet(src=src, dst=dst, sport=sport, dport=443, flags="PA", ts=t))
    seq.append(tcp_packet(src=src, dst=dst, sport=sport, dport=443, flags="FA", ts=t + 0.1))
    seq.append(tcp_packet(src=dst, dst=src, sport=443, dport=sport, flags="FA", ts=t + 0.2))
    return seq


def _extreme_flow_packets(sport=59999, start=5000.0, src="10.0.0.9", dst="10.0.0.2"):
    """One absurd flow: 300 data packets in ~1s (far outside normal shape)."""

    seq = [tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="S", ts=start)]
    for i in range(300):
        seq.append(
            tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="PA", ts=start + 0.5 + i * 0.001)
        )
    seq.append(tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="FA", ts=start + 1.0))
    seq.append(tcp_packet(src=dst, dst=src, sport=80, dport=sport, flags="FA", ts=start + 1.1))
    return seq


@pytest.fixture(scope="module")
def flow_artifacts(tmp_path_factory):
    """Train a tiny synthetic flow model + pipeline; write Colab-style artifacts."""

    import joblib
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import RobustScaler

    rng = random.Random(11)
    vectors = []
    ts = 1000.0
    for i in range(160):
        agg = BidirectionalFlowAggregator(inactive_timeout_seconds=5.0, sweep_interval_packets=10_000)
        records = []
        for packet in _normal_flow_packets(rng, sport=41000 + i, start=ts):
            records += agg.add(packet)
        assert records, "normal flow should complete on FIN/FIN"
        vectors.append(flow_features_to_vector(records[0]))
        ts += 10.0

    pipeline = Pipeline(
        [("imputer", SimpleImputer(strategy="median")), ("scaler", RobustScaler())]
    ).fit(vectors)
    model = train_model(pipeline.transform(vectors), contamination=0.05)

    out = tmp_path_factory.mktemp("flow_artifacts")
    joblib.dump(model, out / "isolation_forest.joblib")
    joblib.dump(pipeline, out / "preprocessing_pipeline.joblib")
    (out / "feature_config.json").write_text(
        json.dumps({"feature_set_id": "flow_v1", "feature_names": FLOW_FEATURE_NAMES})
    )
    (out / "model_metadata.json").write_text(json.dumps({"model_version": "flow_v1-test"}))
    return {
        "dir": str(out),
        "model_path": str(out / "isolation_forest.joblib"),
        "pipeline_path": str(out / "preprocessing_pipeline.joblib"),
        "feature_config_path": str(out / "feature_config.json"),
    }


def _flow_config(paths):
    return replace(
        DEFAULT_CONFIG,
        ml_enabled=True,
        ml_model_path=paths["model_path"],
        ml_preprocessing_path=paths["pipeline_path"],
        ml_feature_config_path=paths["feature_config_path"],
    )


# ---------------------------------------------------------------------------
# Flow aggregator
# ---------------------------------------------------------------------------


def test_aggregator_emits_on_tcp_fin_both_directions_with_features():
    agg = BidirectionalFlowAggregator(sweep_interval_packets=10_000)
    packets = [
        tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=50000, dport=443, flags="S", ts=100.0),
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=50000, flags="SA", ts=100.1),
        tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=50000, dport=443, flags="PA", ts=100.5),
        tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=50000, dport=443, flags="FA", ts=101.0),
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=50000, flags="FA", ts=101.1),
    ]
    completed = []
    for packet in packets:
        completed += agg.add(packet)

    assert len(completed) == 1
    rec = completed[0]
    ok, errors = validate_flow_features(rec)
    assert ok, errors
    assert rec["IN_PKTS"] == 3 and rec["OUT_PKTS"] == 2
    assert rec["_initiator_ip"] == "10.0.0.1"
    assert rec["_responder_ip"] == "10.0.0.2"
    assert rec["FLOW_DURATION_MILLISECONDS"] == pytest.approx(1100.0, abs=1.0)
    # Second-bytes uses the canonical denominator max(duration_s, 0.001).
    assert rec["SRC_TO_DST_SECOND_BYTES"] == pytest.approx(rec["IN_BYTES"] / 1.1, rel=0.01)
    # Flag unions: forward S(2)|PA(24)|FA(17) = 27; reverse SA(18)|FA(17) = 19.
    assert rec["CLIENT_TCP_FLAGS"] == 2 | 24 | 17
    assert rec["SERVER_TCP_FLAGS"] == 18 | 17
    assert rec["TCP_FLAGS"] == 27


def test_aggregator_expires_idle_udp_flow_on_later_packet():
    agg = BidirectionalFlowAggregator(
        inactive_timeout_seconds=15.0, sweep_interval_packets=1
    )
    assert agg.add(udp_packet(sport=53000, dport=53, ts=1000.0)) == []
    assert agg.add(udp_packet(sport=53000, dport=53, ts=1001.0)) == []
    # 20s later, an unrelated packet triggers the sweep -> first flow emitted.
    completed = agg.add(udp_packet(sport=54000, dport=53, ts=1020.0))
    assert len(completed) == 1
    assert completed[0]["IN_PKTS"] == 2


def test_aggregator_rst_completes_immediately_and_cap_bounds_state():
    agg = BidirectionalFlowAggregator(max_tracked_flows=3, sweep_interval_packets=10_000)
    emitted = []
    for i in range(20):
        emitted += agg.add(
            tcp_packet(sport=60000 + i, dport=80, flags="S", ts=2000.0 + i)
        )
    assert agg.tracked_flows <= 3
    assert emitted, "evicted flows must be emitted, not silently dropped"

    rst_agg = BidirectionalFlowAggregator(sweep_interval_packets=10_000)
    assert rst_agg.add(tcp_packet(flags="S", sport=61000, ts=3000.0)) == []
    done = rst_agg.add(
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=80, dport=61000, flags="RA", ts=3000.1)
    )
    assert len(done) == 1


# ---------------------------------------------------------------------------
# Schema parity (the anti-divergence guards)
# ---------------------------------------------------------------------------


def test_dataset_row_mapping_matches_aggregator_schema():
    """A dataset row and a live flow record must land on the same vector."""

    row = {name: float(i + 1) for i, name in enumerate(FLOW_FEATURE_NAMES)}
    row.update({"IPV4_SRC_ADDR": "10.0.0.1", "Label": 0, "attack_cat": "Benign"})
    features = dataset_row_to_flow_features(row)
    ok, errors = validate_flow_features(features)
    assert ok, errors
    assert flow_features_to_vector(features) == [float(i + 1) for i in range(len(FLOW_FEATURE_NAMES))]

    # Missing/invalid values are rejected, never silently scored.
    bad = dict(features)
    del bad["IN_PKTS"]
    ok, errors = validate_flow_features(bad)
    assert not ok and any("IN_PKTS" in e for e in errors)
    with pytest.raises(ValueError):
        flow_features_to_vector(bad)


def test_incompatible_feature_config_disables_ml(flow_artifacts, tmp_path):
    """Shuffled feature order in feature_config.json => ML stays silent."""

    bad_config = tmp_path / "feature_config.json"
    bad_config.write_text(
        json.dumps(
            {
                "feature_set_id": "flow_v1",
                "feature_names": list(reversed(FLOW_FEATURE_NAMES)),
            }
        )
    )
    cfg = replace(
        _flow_config(flow_artifacts), ml_feature_config_path=str(bad_config)
    )
    from detection.ml.detector import MLAnomalyDetector

    detector = MLAnomalyDetector(cfg)
    assert detector.has_model is False
    assert detector.check(tcp_packet(ts=1000.0)) is None


def test_load_artifacts_accepts_colab_format_and_legacy_bundle(flow_artifacts, tmp_path):
    bundle = load_artifacts(
        flow_artifacts["model_path"],
        flow_artifacts["pipeline_path"],
        flow_artifacts["feature_config_path"],
    )
    assert bundle is not None
    assert bundle["mode"] == "flow"
    assert bundle["feature_names"] == FLOW_FEATURE_NAMES
    assert bundle["pipeline"] is not None

    # Legacy dict bundle still loads as window mode (backward compatible).
    import joblib

    legacy = tmp_path / "legacy.joblib"
    joblib.dump(
        {"model": object(), "feature_names": list(FEATURE_NAMES), "mode": None}, legacy
    )
    # object() has no predict; loader only checks the contract, which is
    # the point here (detector would fail safe at prediction time).
    loaded = load_artifacts(str(legacy))
    assert loaded is not None and loaded["mode"] == "window"


# ---------------------------------------------------------------------------
# Detector end-to-end (flow mode)
# ---------------------------------------------------------------------------


def test_flow_detector_normal_flow_silent_extreme_flow_alerts(flow_artifacts):
    detector = MLAnomalyDetector(_flow_config(flow_artifacts))
    assert detector.mode == "flow"
    assert detector.has_model

    rng = random.Random(99)
    normal_alerts = []
    for packet in _normal_flow_packets(rng, sport=47000, start=9000.0):
        result = detector.check(packet)
        normal_alerts += result if isinstance(result, list) else ([result] if result else [])
    assert normal_alerts == []

    extreme_alerts = []
    for packet in _extreme_flow_packets():
        result = detector.check(packet)
        extreme_alerts += result if isinstance(result, list) else ([result] if result else [])
    assert len(extreme_alerts) == 1
    alert = extreme_alerts[0]
    assert alert.threat_type == ThreatType.ML_ANOMALY
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.source_ip == "10.0.0.9"
    assert alert.destination_ip == "10.0.0.2"
    assert "anomaly_score" in alert.evidence
    assert set(alert.evidence["features"]) == set(FLOW_FEATURE_NAMES)
    assert "not proof of an attack" in alert.description


def test_flow_detector_missing_artifacts_stays_silent(tmp_path):
    cfg = replace(
        _flow_config(
            {
                "model_path": str(tmp_path / "absent.joblib"),
                "pipeline_path": str(tmp_path / "absent-pipe.joblib"),
                "feature_config_path": str(tmp_path / "absent.json"),
            }
        )
    )
    detector = MLAnomalyDetector(cfg)
    assert detector.has_model is False
    assert detector.check(tcp_packet(ts=1000.0)) is None


def test_preprocessing_consistency_detector_uses_pipeline(flow_artifacts):
    """Detector scores must equal pipeline.transform + model scoring."""

    detector = MLAnomalyDetector(_flow_config(flow_artifacts))
    record = {
        name: 1.0 for name in FLOW_FEATURE_NAMES
    }
    record.update(
        FLOW_FEATURE_NAMES and {
            "FLOW_DURATION_MILLISECONDS": 1200.0,
            "IN_PKTS": 6.0,
            "OUT_PKTS": 2.0,
            "IN_BYTES": 3000.0,
            "OUT_BYTES": 900.0,
        }
    )
    record.update(
        {
            "_initiator_ip": "10.0.0.1",
            "_responder_ip": "10.0.0.2",
            "_initiator_port": 50000,
            "_protocol": 6,
            "_first_ts": 1000.0,
            "_last_ts": 1001.2,
        }
    )
    vector = flow_features_to_vector(record)
    score, _pred = detector._score_vector(vector)
    expected_matrix = detector._pipeline.transform([vector])
    expected = -float(detector._model.decision_function(expected_matrix)[0])
    assert score == pytest.approx(expected)


def test_engine_flow_ml_dedup_and_rules_coexist(flow_artifacts):
    detector = MLAnomalyDetector(_flow_config(flow_artifacts))
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=60.0),
        rules=[],  # isolate ML + manager behaviour
        ml_detector=detector,
    )
    emitted = []
    for packet in _extreme_flow_packets(sport=59001, start=10000.0):
        emitted += engine.process(packet)
    assert [a.threat_type for a in emitted] == [ThreatType.ML_ANOMALY]

    # Same endpoints seconds later: AlertManager cooldown suppresses it.
    again = []
    for packet in _extreme_flow_packets(sport=59002, start=10010.0):
        again += engine.process(packet)
    assert again == []
    assert len(engine.get_alerts()) == 1
