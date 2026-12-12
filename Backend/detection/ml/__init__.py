"""Lightweight ML anomaly detection (Isolation Forest) beside the rules.

Modules
-------
features    tumbling-window aggregation -> fixed numeric feature vectors
dataset     assumed-normal CSV collection/loading for training data
model       Isolation Forest train/save/load (joblib bundles)
detector    MLAnomalyDetector: the live, failure-silent check() adapter
collect_data  CLI: sniff/replay traffic into assumed-normal CSV windows
train_model   CLI: CSV -> trained model.joblib bundle

Design contract
---------------
* Optional by construction: everything imports and runs with ML disabled;
  sklearn is only needed to actually train/predict.
* An ML alert says "unusual window", never a specific attack type, and is
  always severity MEDIUM / status SUSPICIOUS.
* No retraining during capture; models change only when an operator runs
  train_model.py deliberately.
"""

from detection.ml.classifier import ThreatClassifierDetector
from detection.ml.detector import MLAnomalyDetector
from detection.ml.features import FEATURE_NAMES, FeatureExtractor, features_to_vector
from detection.ml.flow_aggregator import BidirectionalFlowAggregator
from detection.ml.flow_features import FLOW_FEATURE_NAMES

__all__ = [
    "FEATURE_NAMES",
    "FLOW_FEATURE_NAMES",
    "BidirectionalFlowAggregator",
    "FeatureExtractor",
    "MLAnomalyDetector",
    "ThreatClassifierDetector",
    "features_to_vector",
]
