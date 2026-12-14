"""Supervised classifier tests (synthetic labelled fixtures only).

The production classifier is trained in Google Colab on NF-UNSW-NB15-v2
(see ML/notebooks/05_supervised_training.ipynb).  These tests train a tiny
model on *synthetic* flows with known labels to verify the mechanics:
artifact export, schema validation, confidence gating, alert/event
semantics, and engine integration.  Nothing here measures or claims
real-dataset accuracy.
"""

from __future__ import annotations

import csv
import random
from dataclasses import replace

import pytest

pytest.importorskip("sklearn")

from detection.alert_manager import AlertManager  # noqa: E402
from detection.config import DEFAULT_CONFIG  # noqa: E402
from detection.detection_engine import DetectionEngine  # noqa: E402
from detection.ml.classifier import ThreatClassifierDetector, load_classifier_artifacts  # noqa: E402
from detection.ml.classifier_training import label_for_row, load_labelled_dataset, train_and_export  # noqa: E402
from detection.ml.flow_aggregator import BidirectionalFlowAggregator  # noqa: E402
from detection.ml.flow_features import FLOW_FEATURE_NAMES  # noqa: E402
from detection.models import DetectionStatus, Severity, ThreatType  # noqa: E402

from packet_builders import tcp_packet  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic labelled flow generation (clearly synthetic fixtures)
# ---------------------------------------------------------------------------


def _normal_flow(rng, sport, start, src="10.0.0.1", dst="10.0.0.2"):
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


def _dos_flow(sport, start, src="10.0.0.9", dst="10.0.0.2", count=250):
    seq = [tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="S", ts=start)]
    for i in range(count):
        seq.append(
            tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="PA", ts=start + 0.5 + i * 0.001)
        )
    seq.append(tcp_packet(src=src, dst=dst, sport=sport, dport=80, flags="FA", ts=start + 1.0))
    seq.append(tcp_packet(src=dst, dst=src, sport=80, dport=sport, flags="FA", ts=start + 1.1))
    return seq


def _flow_records(packets):
    agg = BidirectionalFlowAggregator(sweep_interval_packets=10_000)
    records = []
    for packet in packets:
        records += agg.add(packet)
    return records


def _write_labelled_csv(path, n_benign=120, n_dos=60):
    rng = random.Random(23)
    rows = []
    ts = 1000.0
    for i in range(n_benign):
        for rec in _flow_records(_normal_flow(rng, sport=41000 + i, start=ts)):
            rows.append((rec, 0, "Benign"))
        ts += 10.0
    for i in range(n_dos):
        for rec in _flow_records(_dos_flow(sport=42000 + i, start=ts)):
            rows.append((rec, 1, "DoS"))
        ts += 10.0

    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([*FLOW_FEATURE_NAMES, "Label", "attack_cat"])
        for rec, label, category in rows:
            writer.writerow([rec[name] for name in FLOW_FEATURE_NAMES] + [label, category])
    return len(rows)


@pytest.fixture(scope="module")
def trained_artifacts(tmp_path_factory):
    """Train the synthetic fixture classifier and export Colab-style artifacts."""

    out = tmp_path_factory.mktemp("classifier_artifacts")
    data_csv = out / "synthetic_labelled.csv"
    _write_labelled_csv(data_csv)
    metadata = train_and_export(str(data_csv), str(out / "artifacts"))
    assert metadata["training_configuration"]["selected_model"] in (
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    )
    return out / "artifacts"


def _classifier_config(artifacts_dir, **overrides):
    cfg = replace(
        DEFAULT_CONFIG,
        ml_classifier_enabled=True,
        ml_classifier_model_path=str(artifacts_dir / "threat_classifier.joblib"),
        ml_classifier_preprocessing_path=str(
            artifacts_dir / "classifier_preprocessing_pipeline.joblib"
        ),
        ml_classifier_feature_config_path=str(
            artifacts_dir / "classifier_feature_config.json"
        ),
        ml_classifier_label_mapping_path=str(artifacts_dir / "label_mapping.json"),
    )
    return replace(cfg, **overrides) if overrides else cfg


# ---------------------------------------------------------------------------
# Training-data labelling rules
# ---------------------------------------------------------------------------


def test_label_for_row_derivation():
    assert label_for_row({"Label": 0, "attack_cat": "Benign"}) == "Benign"
    assert label_for_row({"Label": 1, "attack_cat": "DoS"}) == "DoS"
    assert label_for_row({"Label": 1, "attack_cat": "reconnaissance"}) == "Reconnaissance"
    assert label_for_row({"Label": 1, "attack_cat": ""}) == "Other"
    assert label_for_row({"Label": "1"}) == "Other"


def test_load_labelled_dataset_dedupes_identical_feature_rows(tmp_path):
    """Exact feature+label duplicates are removed, like notebook 05."""

    csv_path = tmp_path / "mini.csv"
    _write_labelled_csv(csv_path, n_benign=6, n_dos=3)
    vectors, labels, stats = load_labelled_dataset(str(csv_path))
    # The three synthetic DoS flows share identical feature vectors, so two
    # are exact duplicates and are dropped (the notebook does the same).
    assert len(vectors) == 7
    assert len(labels) == 7
    assert stats["duplicate_rows_dropped"] == 2
    assert stats["class_distribution"] == {"Benign": 6, "DoS": 1}
    assert all(len(v) == len(FLOW_FEATURE_NAMES) for v in vectors)


# ---------------------------------------------------------------------------
# Detector behaviour
# ---------------------------------------------------------------------------


def test_classifier_benign_flow_counted_no_alert(trained_artifacts):
    detector = ThreatClassifierDetector(_classifier_config(trained_artifacts))
    assert detector.has_model
    rng = random.Random(5)
    alerts = []
    for packet in _normal_flow(rng, sport=47000, start=9000.0):
        alerts += detector.check(packet)

    assert alerts == []
    events = detector.drain_events()
    assert len(events) == 1
    assert events[0]["verdict"] == "benign"
    assert events[0]["predicted_category"] == "Benign"
    stats = detector.stats()
    assert stats["total_classified"] == 1 and stats["benign"] == 1
    assert stats["recent"][0]["flow_id"] == events[0]["flow_id"]


def test_classifier_malicious_flow_alerts_with_confidence(trained_artifacts):
    detector = ThreatClassifierDetector(_classifier_config(trained_artifacts))
    alerts = []
    for packet in _dos_flow(sport=47111, start=10000.0):
        alerts += detector.check(packet)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.threat_type == ThreatType.ML_CLASSIFICATION
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.source_ip == "10.0.0.9"
    assert alert.evidence["predicted_category"] == "DoS"
    assert alert.evidence["confidence"] >= 0.60
    assert alert.evidence["verdict"] == "malicious"
    assert "model prediction" in alert.description or "prediction" in alert.description


def test_low_confidence_is_uncertain_not_alerted(trained_artifacts):
    # Threshold above any attainable probability (max is 1.0) deterministically
    # exercises the uncertainty gate; with separable synthetic classes a
    # merely high threshold like 0.999 would still be met at confidence 1.0.
    cfg = _classifier_config(trained_artifacts, ml_classifier_min_confidence=1.01)
    detector = ThreatClassifierDetector(cfg)
    alerts = []
    for packet in _dos_flow(sport=47222, start=11000.0):
        alerts += detector.check(packet)

    assert alerts == []
    events = detector.drain_events()
    assert len(events) == 1
    assert events[0]["verdict"] == "uncertain"
    stats = detector.stats()
    assert stats["uncertain"] == 1 and stats["malicious"] == 0


def test_missing_and_incompatible_artifacts_stay_silent(tmp_path):
    missing_cfg = _classifier_config(tmp_path)  # nothing exists there
    detector = ThreatClassifierDetector(missing_cfg)
    assert detector.has_model is False
    assert detector.stats()["error"]
    assert detector.check(tcp_packet(ts=1000.0)) == []


def test_incompatible_feature_config_rejected(trained_artifacts, tmp_path):
    import json as _json
    import shutil

    bad_dir = tmp_path / "bad_artifacts"
    shutil.copytree(trained_artifacts, bad_dir)
    cfg_path = bad_dir / "classifier_feature_config.json"
    data = _json.loads(cfg_path.read_text())
    data["feature_names"] = list(reversed(data["feature_names"]))
    cfg_path.write_text(_json.dumps(data))

    assert load_classifier_artifacts(_classifier_config(bad_dir)) is None
    detector = ThreatClassifierDetector(_classifier_config(bad_dir))
    assert detector.has_model is False


@pytest.mark.parametrize(
    "missing",
    [
        "classifier_preprocessing_pipeline.joblib",
        "classifier_feature_config.json",
        "label_mapping.json",
    ],
)
def test_missing_required_sidecar_rejected(trained_artifacts, tmp_path, missing):
    """Fail closed: a bare estimator needs its pipeline and schema sidecars."""

    import shutil

    bad_dir = tmp_path / "missing_sidecar"
    shutil.copytree(trained_artifacts, bad_dir)
    (bad_dir / missing).unlink()

    assert load_classifier_artifacts(_classifier_config(bad_dir)) is None
    detector = ThreatClassifierDetector(_classifier_config(bad_dir))
    assert detector.has_model is False


def test_engine_integration_dedup_and_status(trained_artifacts):
    detector = ThreatClassifierDetector(_classifier_config(trained_artifacts))
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=60.0),
        rules=[],
        classifier_detector=detector,
    )

    emitted = []
    for packet in _dos_flow(sport=47333, start=12000.0):
        emitted += engine.process(packet)
    assert [a.threat_type for a in emitted] == [ThreatType.ML_CLASSIFICATION]
    events = engine.pop_ml_events()
    assert len(events) == 1 and events[0]["verdict"] == "malicious"
    assert engine.pop_ml_events() == []  # drained

    # Same endpoints within cooldown: alert suppressed, event still broadcast.
    again = []
    for packet in _dos_flow(sport=47334, start=12010.0):
        again += engine.process(packet)
    assert again == []
    assert len(engine.pop_ml_events()) == 1

    status = engine.ml_status()
    assert status["total_classified"] == 2
    assert status["malicious"] == 2
    assert status["by_category"].get("DoS") == 2
    assert status["avg_inference_ms"] >= 0


def test_classifier_coexists_with_default_rules(trained_artifacts):
    detector = ThreatClassifierDetector(_classifier_config(trained_artifacts))
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        classifier_detector=detector,
    )
    # Port-scan rule fires on this; classifier must not break or duplicate it.
    packets = [
        tcp_packet(dport=8000 + i, sport=53000 + i, flags="S", ts=13000.0 + i * 0.01)
        for i in range(30)
    ]
    emitted = []
    for packet in packets:
        emitted += engine.process(packet)
    assert any(a.threat_type == ThreatType.PORT_SCAN for a in emitted)
    assert len({a.id for a in emitted}) == len(emitted)


def test_cross_version_pipeline_patch():
    """The 1.6->1.10 SimpleImputer attribute rename must be repaired on load.

    Simulates an old pickle by deleting the new attribute after fitting;
    the loader's patch helper must restore transform() behaviour.  Native
    pipelines (attribute present) must be left untouched.
    """

    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import RobustScaler

    from detection.ml.classifier import _patch_cross_version_pipeline

    pipe = Pipeline(
        [("imputer", SimpleImputer(strategy="median")), ("scaler", RobustScaler())]
    ).fit([[1.0, 2.0], [3.0, 4.0], [5.0, 6.0]])
    imputer = pipe.named_steps["imputer"]
    saved = imputer._fill_dtype
    del imputer._fill_dtype
    _patch_cross_version_pipeline(pipe)
    assert imputer._fill_dtype == saved
    assert pipe.transform([[1.0, 2.0]]).shape == (1, 2)


def test_ws_format_for_ml_classification():
    from services.capture_manager import CaptureManager

    payload = {"flow_id": 1, "predicted_category": "DoS"}
    frontend = CaptureManager._format_message("frontend", "ml_classification", payload)
    assert frontend == {"type": "ml_classification", "classification": payload}
    event = CaptureManager._format_message("event", "ml_classification", payload)
    assert event == {"event": "ml_classification", "data": payload}


def test_group_splits_never_straddle_a_flow_5tuple():
    """Leakage guard: identical endpoint groups stay in ONE split only."""

    from detection.ml.classifier_training import make_group_splits

    vectors, labels, groups = [], [], []
    for group_id in range(30):
        label = "Benign" if group_id % 3 else "DoS"
        for copy in range(4):  # 4 near-identical rows per conversation
            vectors.append([float(group_id), float(copy)])
            labels.append(label)
            groups.append(f"10.0.0.1|10.0.0.2|{50000 + group_id}|443|6")
    Xtr, ytr, Xva, yva, Xte, yte = make_group_splits(vectors, labels, groups)
    split_groups = [
        {g for g, v in zip(groups, vectors) if v in X} for X in (Xtr, Xva, Xte)
    ]
    # Vectors are unique per row, so membership reconstruction is exact here.
    assert not (split_groups[0] & split_groups[1])
    assert not (split_groups[0] & split_groups[2])
    assert not (split_groups[1] & split_groups[2])
    assert len(Xtr) + len(Xva) + len(Xte) == len(vectors)


def test_rate_features_recomputed_with_canonical_formula(tmp_path):
    """Zero-duration rows: exporter SECOND_BYTES ignored, formula applied."""

    from detection.ml.classifier_training import load_labelled_dataset

    idx = {name: i for i, name in enumerate(FLOW_FEATURE_NAMES)}
    csv_path = tmp_path / "rates.csv"
    with open(csv_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([*FLOW_FEATURE_NAMES, "Label", "attack_cat"])
        row = [0.0] * len(FLOW_FEATURE_NAMES)
        row[idx["FLOW_DURATION_MILLISECONDS"]] = 0.0  # zero-duration flow
        row[idx["IN_BYTES"]] = 1000.0
        row[idx["OUT_BYTES"]] = 500.0
        # Deliberately wrong exporter values that MUST be overwritten:
        row[idx["SRC_TO_DST_SECOND_BYTES"]] = 123.0
        row[idx["DST_TO_SRC_SECOND_BYTES"]] = 456.0
        writer.writerow(row + [0, "Benign"])
    vectors, labels, _stats = load_labelled_dataset(str(csv_path))
    src_rate = vectors[0][idx["SRC_TO_DST_SECOND_BYTES"]]
    dst_rate = vectors[0][idx["DST_TO_SRC_SECOND_BYTES"]]
    assert src_rate == 1000.0 / 0.001
    assert dst_rate == 500.0 / 0.001
    assert labels == ["Benign"]


def test_nan_duration_becomes_zero_duration_before_rates(tmp_path):
    """A missing duration is a zero-duration flow, matching the notebook."""

    from detection.ml.classifier_training import _recompute_rate_features

    features = {name: 0.0 for name in FLOW_FEATURE_NAMES}
    features["FLOW_DURATION_MILLISECONDS"] = float("nan")
    features["IN_BYTES"] = 200.0
    features["OUT_BYTES"] = 100.0
    result = _recompute_rate_features(dict(features))
    assert result["FLOW_DURATION_MILLISECONDS"] == 0.0
    assert result["SRC_TO_DST_SECOND_BYTES"] == 200.0 / 0.001
    assert result["DST_TO_SRC_SECOND_BYTES"] == 100.0 / 0.001


def test_loader_keeps_nonfinite_rows_and_drops_exact_duplicates(tmp_path):
    """Notebook parity: NaN/inf are imputed later, duplicates are removed."""

    import math

    from detection.ml.classifier_training import load_labelled_dataset

    idx = {name: i for i, name in enumerate(FLOW_FEATURE_NAMES)}

    def row(in_bytes, in_pkts):
        values = [0.0] * len(FLOW_FEATURE_NAMES)
        values[idx["IN_BYTES"]] = in_bytes
        values[idx["IN_PKTS"]] = in_pkts
        values[idx["FLOW_DURATION_MILLISECONDS"]] = 10.0
        return values

    csv_path = tmp_path / "nonfinite.csv"
    with open(csv_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([*FLOW_FEATURE_NAMES, "Label", "attack_cat"])
        writer.writerow(row(float("nan"), 1) + [0, "Benign"])
        writer.writerow(row(float("nan"), 1) + [0, "Benign"])  # exact duplicate
        writer.writerow(row(float("inf"), 2) + [1, "DoS"])
        writer.writerow(row(float("inf"), 2) + [1, "DoS"])  # exact duplicate

    vectors, labels, stats = load_labelled_dataset(str(csv_path))
    assert stats["rows_used"] == 2
    assert stats["duplicate_rows_dropped"] == 2
    # Counted before dedupe, matching the notebook's printed count (4 rows
    # carried a non-finite value; only 2 unique rows remain after dedupe).
    assert stats["rows_with_nonfinite_values"] == 4
    assert labels == ["Benign", "DoS"]
    # NaN kept for the imputer; inf sanitised to NaN like the notebook.
    assert math.isnan(vectors[0][idx["IN_BYTES"]])
    assert math.isnan(vectors[1][idx["IN_BYTES"]])


def test_evaluate_classifier_reports_zero_support_classes_and_confusion():
    """Rare classes with no test rows must still appear in the report."""

    from detection.ml.classifier_training import evaluate_classifier

    class StubModel:
        def predict(self, _X):
            return ["Benign", "DoS"]

    metrics = evaluate_classifier(
        StubModel(), [[0.0], [1.0]], ["Benign", "Benign"],
        labels=["Benign", "DoS", "Worms"],
    )
    assert metrics["accuracy"] == 0.5
    assert set(metrics["per_class"]) == {"Benign", "DoS", "Worms"}
    assert metrics["per_class"]["Worms"]["support"] == 0
    assert metrics["confusion_matrix_labels"] == ["Benign", "DoS", "Worms"]
    assert metrics["confusion_matrix"] == [[1, 1, 0], [0, 0, 0], [0, 0, 0]]
    assert metrics["n_samples"] == 2
