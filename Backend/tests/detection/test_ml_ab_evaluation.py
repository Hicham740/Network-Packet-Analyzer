"""A/B evaluation script tests (synthetic fixtures, mechanics only).

Two tiny synthetic-trained models are written as artifact directories
(old contract: exporter rate columns; new contract: recomputed rates)
and evaluate_ab.main() runs against a synthetic held-out CSV.  This
verifies loading, per-model preprocessing, identical-row comparison and
output files -- it says nothing about real NF-UNSW-NB15-v2 performance.
"""

import csv
import json
import random

import pytest

pytest.importorskip("sklearn")

from detection.ml import evaluate_ab  # noqa: E402
from detection.ml.classifier_training import _recompute_rate_features  # noqa: E402
from detection.ml.flow_aggregator import BidirectionalFlowAggregator  # noqa: E402
from detection.ml.flow_features import FLOW_FEATURE_NAMES  # noqa: E402

from packet_builders import tcp_packet  # noqa: E402


def _normal_flow(rng, sport, start):
    seq = [
        tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=sport, dport=443, flags="S", ts=start),
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=sport, flags="SA", ts=start + 0.1),
    ]
    t = start + 0.2
    for _ in range(rng.randint(5, 12)):
        t += rng.uniform(0.05, 0.4)
        seq.append(tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=sport, dport=443, flags="PA", ts=t))
    seq.append(tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=sport, dport=443, flags="FA", ts=t + 0.1))
    seq.append(tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=sport, flags="FA", ts=t + 0.2))
    return seq


def _dos_flow(sport, start):
    seq = [tcp_packet(src="10.0.0.9", dst="10.0.0.2", sport=sport, dport=80, flags="S", ts=start)]
    for i in range(250):
        seq.append(tcp_packet(src="10.0.0.9", dst="10.0.0.2", sport=sport, dport=80, flags="PA", ts=start + 0.5 + i * 0.001))
    seq.append(tcp_packet(src="10.0.0.9", dst="10.0.0.2", sport=sport, dport=80, flags="FA", ts=start + 1.0))
    seq.append(tcp_packet(src="10.0.0.2", dst="10.0.0.9", sport=80, dport=sport, flags="FA", ts=start + 1.1))
    return seq


def _records(packets):
    agg = BidirectionalFlowAggregator(sweep_interval_packets=10_000)
    out = []
    for p in packets:
        out += agg.add(p)
    return out


def _make_artifact_dir(path, recompute_rates: bool, model_type: str):
    import joblib
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import RobustScaler

    rng = random.Random(3 if recompute_rates else 4)
    vectors, labels = [], []
    ts = 1000.0
    for i in range(50):
        for rec in _records(_normal_flow(rng, 41000 + i, ts)):
            feats = dict(rec)
            if recompute_rates:
                feats = _recompute_rate_features(feats)
            vectors.append([float(feats[n]) for n in FLOW_FEATURE_NAMES]); labels.append("Benign")
        ts += 10
    for i in range(30):
        for rec in _records(_dos_flow(42000 + i, ts)):
            feats = dict(rec)
            if recompute_rates:
                feats = _recompute_rate_features(feats)
            vectors.append([float(feats[n]) for n in FLOW_FEATURE_NAMES]); labels.append("DoS")
        ts += 10

    pipeline = Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", RobustScaler())])
    X = pipeline.fit_transform(vectors)
    model = (
        HistGradientBoostingClassifier(random_state=42)
        if model_type == "hgb"
        else RandomForestClassifier(n_estimators=50, class_weight="balanced", random_state=42, n_jobs=-1)
    ).fit(X, labels)

    path.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path / "threat_classifier.joblib")
    joblib.dump(pipeline, path / "classifier_preprocessing_pipeline.joblib")
    (path / "classifier_feature_config.json").write_text(json.dumps(
        {"feature_set_id": "flow_v1", "feature_names": FLOW_FEATURE_NAMES}))
    (path / "label_mapping.json").write_text(json.dumps(
        {"labels": [str(c) for c in model.classes_], "benign_label": "Benign"}))
    (path / "model_metadata.json").write_text(json.dumps({
        "model_version": "classifier_flow_v1-test",
        "training_configuration": {
            "selected_model": model_type,
            **({"rate_features": "recomputed canonically"} if recompute_rates else {}),
        },
    }))


def _write_test_csv(path):
    rng = random.Random(99)
    rows = []
    ts = 9000.0
    for i in range(20):
        for rec in _records(_normal_flow(rng, 31000 + i, ts)):
            rows.append((rec, 0, "Benign")); ts += 10
    for i in range(15):
        for rec in _records(_dos_flow(32000 + i, ts)):
            rows.append((rec, 1, "DoS")); ts += 10
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([*FLOW_FEATURE_NAMES, "Label", "attack_cat",
                    "IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL"])
        for rec, label, cat in rows:
            w.writerow([rec[n] for n in FLOW_FEATURE_NAMES] + [label, cat,
                        rec["_initiator_ip"], rec["_responder_ip"],
                        rec["_initiator_port"], rec["_responder_port"], rec["_protocol"]])
    return len(rows)


def test_ab_evaluation_end_to_end(tmp_path):
    old_dir = tmp_path / "old_model"
    new_dir = tmp_path / "new_model"
    _make_artifact_dir(old_dir, recompute_rates=False, model_type="random_forest")
    _make_artifact_dir(new_dir, recompute_rates=True, model_type="hgb")
    test_csv = tmp_path / "heldout.csv"
    n_rows = _write_test_csv(test_csv)
    out_prefix = str(tmp_path / "ab")

    rc = evaluate_ab.main([
        "--old-dir", str(old_dir), "--new-dir", str(new_dir),
        "--test-csv", str(test_csv), "--out-prefix", out_prefix,
    ])
    assert rc == 0

    report = (tmp_path / "ab_report.txt").read_text()
    assert "CONCLUSION:" in report
    assert "rates_recomputed=False" in report and "rates_recomputed=True" in report
    assert "Benign" in report and "DoS" in report

    with open(f"{out_prefix}_predictions.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == n_rows
    assert rows[0]["true_label"] in ("Benign", "DoS")
    assert "old_pred" in rows[0] and "new_pred" in rows[0]


def test_ab_evaluation_missing_artifacts_fail_clearly(tmp_path):
    with pytest.raises(SystemExit, match="missing or incompatible"):
        evaluate_ab.load_bundle_for_dir(str(tmp_path / "nope"), "OLD")


def test_ab_true_label_prefers_exported_category_column():
    """Notebook 05's test_split.csv has ``category`` but no Label/Attack.

    Re-deriving from Label would silently call every row Benign; the A/B
    report must use the exported label instead.
    """

    assert evaluate_ab._row_label({"category": "DoS", "Label": 0}) == "DoS"
    assert evaluate_ab._row_label({"category": "Shellcode"}) == "Shellcode"
    # Legacy/raw rows without the derived column still work.
    assert evaluate_ab._row_label({"Label": 1, "attack_cat": "Worms"}) == "Worms"
    assert evaluate_ab._row_label({"Label": 0, "attack_cat": "Benign"}) == "Benign"
