"""Dataset collection + model training/loading tests.

All training data here is *synthetic* (see packet_builders.synthetic_normal_packets):
the tests verify the mechanics (CSV round-trip, refusal below the minimum
sample count, bundle save/load, graceful rejection of bad bundles), not any
claim about real-world traffic.
"""

import csv

import pytest

pytest.importorskip("sklearn")  # training/prediction genuinely need it

from detection.ml.collect_data import collect_from_pcap  # noqa: E402
from detection.ml.dataset import DatasetCollector, load_dataset  # noqa: E402
from detection.ml.features import FEATURE_NAMES, FeatureExtractor  # noqa: E402
from detection.ml.model import load_model_bundle, train_and_save  # noqa: E402

from packet_builders import synthetic_normal_packets  # noqa: E402


def _collect_synthetic_csv(path, n_windows=40):
    """Run synthetic normal packets through the extractor into a CSV."""

    extractor = FeatureExtractor(window_seconds=2.0)
    collector = DatasetCollector(str(path))
    for packet in synthetic_normal_packets(n_windows=n_windows, window_seconds=2.0):
        features = extractor.add(packet)
        if features is not None:
            collector.add_features(features, timestamp=float(packet.time))
    tail = extractor.flush()
    if tail is not None:
        collector.add_features(tail)
    return collector.rows_written


def test_dataset_round_trip_and_header_stability(tmp_path):
    path = tmp_path / "normal.csv"
    written = _collect_synthetic_csv(path)
    assert written >= 30

    # A second collector on the same file appends without duplicating header.
    DatasetCollector(str(path))
    lines = path.read_text().splitlines()
    assert lines[0].startswith("timestamp,window_seconds,packet_count,")
    assert sum(1 for line in lines if line.startswith("timestamp,")) == 1

    vectors, labels, _rows = load_dataset(str(path))
    assert len(vectors) == written
    assert len(vectors[0]) == len(FEATURE_NAMES)
    assert set(labels) == {"normal_assumed"}  # honesty label preserved


def test_load_dataset_missing_file_is_empty_not_crash(tmp_path):
    vectors, labels, rows = load_dataset(str(tmp_path / "nope.csv"))
    assert vectors == [] and labels == [] and rows == []


def test_training_refuses_too_few_samples(tmp_path):
    data = tmp_path / "tiny.csv"
    _collect_synthetic_csv(data, n_windows=5)
    with pytest.raises(ValueError, match="at least"):
        train_and_save(str(data), str(tmp_path / "m.joblib"), min_samples=50)


def test_train_save_load_bundle_round_trip(tmp_path):
    data = tmp_path / "normal.csv"
    model_path = tmp_path / "model.joblib"
    _collect_synthetic_csv(data, n_windows=40)

    bundle = train_and_save(
        str(data), str(model_path), contamination=0.05, min_samples=20
    )
    assert bundle["feature_names"] == FEATURE_NAMES
    assert bundle["n_samples"] >= 20
    assert model_path.exists()

    loaded = load_model_bundle(str(model_path))
    assert loaded is not None
    assert loaded["feature_names"] == FEATURE_NAMES
    # The loaded model actually predicts on a current feature vector.
    assert loaded["model"].predict([[0.0] * len(FEATURE_NAMES)])[0] in (-1, 1)


def test_load_model_bundle_missing_corrupt_and_incompatible(tmp_path):
    assert load_model_bundle(str(tmp_path / "missing.joblib")) is None

    corrupt = tmp_path / "corrupt.joblib"
    corrupt.write_text("this is not a joblib file")
    assert load_model_bundle(str(corrupt)) is None

    # A bundle trained against a different feature contract must be refused.
    import joblib

    wrong = tmp_path / "wrong.joblib"
    joblib.dump({"model": object(), "feature_names": ["bogus"]}, wrong)
    assert load_model_bundle(str(wrong)) is None


def test_collect_from_pcap_writes_windows(tmp_path):
    from scapy.all import wrpcap

    packets = synthetic_normal_packets(n_windows=6, window_seconds=2.0)
    pcap_path = str(tmp_path / "normal.pcap")
    wrpcap(pcap_path, packets)

    out_csv = tmp_path / "from_pcap.csv"
    collector = DatasetCollector(str(out_csv))
    written = collect_from_pcap(pcap_path, collector, window_seconds=2.0)
    assert written >= 5
    vectors, _labels, _rows = load_dataset(str(out_csv))
    assert len(vectors) == written


def test_collect_data_module_cli_refuses_ambiguous_source(tmp_path):
    from detection.ml.collect_data import main

    # Neither --interface nor --pcap: argparse must reject (exit code 2).
    with pytest.raises(SystemExit) as excinfo:
        main(["--output", str(tmp_path / "x.csv")])
    assert excinfo.value.code == 2
