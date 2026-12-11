"""Train an Isolation Forest model from a collected normal-traffic CSV.

Usage (from the project root):

    Backend/venv/bin/python -m detection.ml.train_model \
        --data Backend/detection/ml/dataset/normal_traffic.csv \
        --model Backend/detection/ml/model.joblib \
        --contamination 0.05 \
        --min-samples 100

``--contamination`` is the expected fraction of anomalous windows *in the
training data*: the model draws its normal/anomaly boundary at that
quantile of training scores.  Higher contamination -> more of the tail is
treated as normal -> fewer alerts (and less sensitivity).  0.05 is a sane
default for assumed-normal data.

The saved .joblib bundle records exactly what it was trained on (dataset
path, sample count, timestamp, feature list) so provenance is auditable.
Retraining is manual and deliberate -- never automatic during capture.
"""

from __future__ import annotations

import argparse
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from detection.ml.model import train_and_save  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="training CSV from collect_data.py")
    parser.add_argument("--model", required=True, help="output .joblib model bundle path")
    parser.add_argument("--contamination", type=float, default=0.05, help="expected anomaly fraction in training data (0..0.5)")
    parser.add_argument("--min-samples", type=int, default=100, help="minimum training windows required")
    args = parser.parse_args(argv)

    try:
        bundle = train_and_save(
            dataset_path=args.data,
            model_path=args.model,
            contamination=args.contamination,
            min_samples=args.min_samples,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"Training refused: {exc}")
        return 2

    print(
        f"Saved model to {args.model} "
        f"(trained on {bundle['n_samples']} assumed-normal windows, "
        f"contamination={bundle['contamination']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
