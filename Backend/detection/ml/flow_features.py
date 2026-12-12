"""Canonical flow feature schema shared by training and live inference.

This module is the *contract* between three parties that must never drift
apart:

1. the NF-UNSW-NB15-v2 dataset columns (training, in Google Colab),
2. the notebooks' preprocessing (ML/notebooks/*.ipynb), and
3. the live Scapy flow aggregator (flow_aggregator.py).

Phase 2/compatibility audit summary (dataset = official "NetFlow v2
Features" definitions from the University of Queensland, 43 features):

* **Keep (selected below):** features a passive Scapy observer can compute
  per bidirectional flow with identical semantics — packet/byte counts per
  direction, duration, TCP flag unions, TTL extremes, IP packet-length
  extremes and size buckets, per-direction byte rates, TCP window maxima.
* **Exclude — identifiers:** IPV4_SRC_ADDR, IPV4_DST_ADDR, L4_SRC_PORT,
  L4_DST_PORT, PROTOCOL (categorical; flows are per-protocol by
  construction), L7_PROTO (needs DPI heuristics Scapy does not provide
  generically).  Identifiers also cause host memorisation / leakage.
* **Exclude — duplicates:** LONGEST_FLOW_PKT / SHORTEST_FLOW_PKT duplicate
  MAX/MIN_IP_PKT_LEN; SRC/DST_TO_DST_AVG_THROUGHPUT is SECOND_BYTES × 8.
* **Exclude — unreliable parity:** RETRANSMITTED_* (our TCP sequence
  tracking cannot be shown to match nProbe's retransmission accounting),
  DNS_QUERY_ID/TYPE, DNS_TTL_ANSWER, FTP_COMMAND_RET_CODE (L7 payload
  fields, empty for almost all flows), ICMP_TYPE/ICMP_IPV4_TYPE (sparse,
  protocol-specific; kept out rather than encoding mostly-zero columns).

Direction convention (applies everywhere): **forward = initiator →
responder**, i.e. the direction of the flow's first observed packet; in
the dataset this is the src→dst direction of the recorded flow.  The
notebooks assert this by checking e.g. IN_PKTS ≥ 1 on connection flows.

Units: durations in milliseconds; bytes are IP-layer octets (matching
NetFlow L3 accounting); rates are bytes/second with the denominator
``max(duration_seconds, 0.001)`` so single-packet flows stay finite.
"""

from __future__ import annotations

import math

# The exact ordered feature list.  Order is part of the model contract:
# feature_config.json exported from Colab must match this list exactly,
# element for element, or the backend refuses to load the model.
FLOW_FEATURE_NAMES = [
    "FLOW_DURATION_MILLISECONDS",
    "IN_PKTS",
    "OUT_PKTS",
    "IN_BYTES",
    "OUT_BYTES",
    "TCP_FLAGS",
    "CLIENT_TCP_FLAGS",
    "SERVER_TCP_FLAGS",
    "MIN_TTL",
    "MAX_TTL",
    "MIN_IP_PKT_LEN",
    "MAX_IP_PKT_LEN",
    "SRC_TO_DST_SECOND_BYTES",
    "DST_TO_SRC_SECOND_BYTES",
    "NUM_PKTS_UP_TO_128_BYTES",
    "NUM_PKTS_128_TO_256_BYTES",
    "NUM_PKTS_256_TO_512_BYTES",
    "NUM_PKTS_512_TO_1024_BYTES",
    "NUM_PKTS_1024_TO_1514_BYTES",
    "TCP_WIN_MAX_IN",
    "TCP_WIN_MAX_OUT",
]

FEATURE_SET_ID = "flow_v1"

# name -> (unit, dataset source, live calculation).  Kept next to the list
# so the audit table and the schema can never disagree about meaning.
FEATURE_DEFINITIONS: dict[str, dict[str, str]] = {
    "FLOW_DURATION_MILLISECONDS": {
        "unit": "milliseconds",
        "calculation": "last packet ts - first packet ts, x1000 (0 for single-packet flows)",
    },
    "IN_PKTS": {"unit": "packets", "calculation": "packets in initiator->responder direction"},
    "OUT_PKTS": {"unit": "packets", "calculation": "packets in responder->initiator direction"},
    "IN_BYTES": {"unit": "bytes (IP octets)", "calculation": "sum of IP total lengths, forward direction"},
    "OUT_BYTES": {"unit": "bytes (IP octets)", "calculation": "sum of IP total lengths, reverse direction"},
    "TCP_FLAGS": {"unit": "bitmask (OR of flags)", "calculation": "bitwise OR of TCP flags over all packets in flow (0 for non-TCP)"},
    "CLIENT_TCP_FLAGS": {"unit": "bitmask", "calculation": "OR of TCP flags, forward direction only"},
    "SERVER_TCP_FLAGS": {"unit": "bitmask", "calculation": "OR of TCP flags, reverse direction only"},
    "MIN_TTL": {"unit": "hops", "calculation": "minimum IP TTL observed in flow"},
    "MAX_TTL": {"unit": "hops", "calculation": "maximum IP TTL observed in flow"},
    "MIN_IP_PKT_LEN": {"unit": "bytes", "calculation": "minimum IP total length in flow"},
    "MAX_IP_PKT_LEN": {"unit": "bytes", "calculation": "maximum IP total length in flow"},
    "SRC_TO_DST_SECOND_BYTES": {
        "unit": "bytes/second",
        "calculation": "IN_BYTES / max(duration_seconds, 0.001) — RECOMPUTED in training from IN_BYTES+duration (exporter column ignored, so train/live formulas match exactly, incl. zero-duration flows)",
    },
    "DST_TO_SRC_SECOND_BYTES": {
        "unit": "bytes/second",
        "calculation": "OUT_BYTES / max(duration_seconds, 0.001) — recomputed in training, same note as above",
    },
    "NUM_PKTS_UP_TO_128_BYTES": {"unit": "packets", "calculation": "count of packets with IP length <= 128"},
    "NUM_PKTS_128_TO_256_BYTES": {"unit": "packets", "calculation": "count with 128 < IP length <= 256"},
    "NUM_PKTS_256_TO_512_BYTES": {"unit": "packets", "calculation": "count with 256 < IP length <= 512"},
    "NUM_PKTS_512_TO_1024_BYTES": {"unit": "packets", "calculation": "count with 512 < IP length <= 1024"},
    "NUM_PKTS_1024_TO_1514_BYTES": {"unit": "packets", "calculation": "count with 1024 < IP length <= 1514 ( larger packets fall in no bucket, as in the dataset definition)"},
    "TCP_WIN_MAX_IN": {"unit": "bytes", "calculation": "maximum TCP window field, forward direction (0 for non-TCP)"},
    "TCP_WIN_MAX_OUT": {"unit": "bytes", "calculation": "maximum TCP window field, reverse direction (0 for non-TCP)"},
}


def validate_flow_features(features: dict) -> tuple[bool, list[str]]:
    """Check a feature dict against the canonical schema.

    Returns ``(ok, errors)``.  Prediction must never proceed on a bad dict:
    training/inference parity depends on failing loudly (and silently
    disabling ML) rather than scoring a misaligned vector.
    """

    errors: list[str] = []
    if not isinstance(features, dict):
        return False, ["feature record is not a dict"]

    for name in FLOW_FEATURE_NAMES:
        if name not in features:
            errors.append(f"missing feature {name}")
            continue
        value = features[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{name} is not numeric: {type(value).__name__}")
        elif not math.isfinite(float(value)):
            errors.append(f"{name} is not finite: {value!r}")
        elif float(value) < 0:
            errors.append(f"{name} is negative: {value}")
    return (not errors), errors


def flow_features_to_vector(features: dict) -> list[float]:
    """Project a validated flow-feature dict to the model vector (schema order)."""

    ok, errors = validate_flow_features(features)
    if not ok:
        raise ValueError("invalid flow features: " + "; ".join(errors))
    return [float(features[name]) for name in FLOW_FEATURE_NAMES]


def dataset_row_to_flow_features(row: dict) -> dict:
    """Map one NF-UNSW-NB15-v2 CSV row (dict) to canonical flow features.

    Used by the Colab notebooks' logic (re-implemented there in pandas,
    with this module as the backend reference) and by parity tests:
    selecting exactly FLOW_FEATURE_NAMES from a dataset row must satisfy
    validate_flow_features (after the notebooks' imputation of missing
    values -- raw rows may legitimately contain NaN/inf, which validation
    rejects here by design).
    """

    selected = {}
    for name in FLOW_FEATURE_NAMES:
        value = row.get(name, 0.0)
        try:
            selected[name] = float(value)
        except (TypeError, ValueError):
            selected[name] = 0.0
    return selected
