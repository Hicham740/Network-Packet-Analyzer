"""Dataset collection/loading: feature windows in CSV.

Training data is *assumed-normal* traffic: windows collected while an
operator believes the network is behaving normally.  That assumption is
recorded in every row's ``label`` column (``normal_assumed``) so a dataset
can never silently masquerade as verified ground truth.  Isolation Forest
is unsupervised -- it learns the shape of this data and flags windows that
do not fit that shape, whatever they turn out to be.

CSV (stdlib ``csv`` only -- no pandas dependency for one flat file) layout:

    timestamp,window_seconds,packet_count,<FEATURE_NAMES...>,label

``timestamp`` is when the window finished, for operator auditing (e.g.
"was that Monday-evening backup included?").
"""

from __future__ import annotations

import csv
import logging
import os
import threading
import time

from detection.ml.features import FEATURE_NAMES

logger = logging.getLogger(__name__)

# Written into every collected row.  The word "assumed" is deliberate and
# load-bearing: see the module docstring.
DEFAULT_LABEL = "normal_assumed"

_HEADER = ["timestamp", "window_seconds", "packet_count", *FEATURE_NAMES, "label"]


class DatasetCollector:
    """Append feature windows to a CSV file, thread-safely.

    Appending (one open/write/close per window) keeps the collector useful
    for long-running collection scripts: a crash loses at most the current
    window, and the file is valid at every moment.  The lock makes the
    collector safe to share between a capture callback and a flush path.
    """

    def __init__(self, path: str, label: str = DEFAULT_LABEL) -> None:
        self.path = path
        self.label = label
        self._lock = threading.Lock()
        self._rows_written = 0
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self._ensure_header()

    def _ensure_header(self) -> None:
        if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
            return  # appending to an existing dataset: keep its header
        with open(self.path, "w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow(_HEADER)

    def add_features(self, features: dict, timestamp: float | None = None) -> None:
        """Append one window's features as a labeled CSV row."""

        row = {
            "timestamp": time.time() if timestamp is None else float(timestamp),
            "window_seconds": features.get("window_seconds", ""),
            "packet_count": features.get("packet_count", ""),
            "label": self.label,
        }
        for name in FEATURE_NAMES:
            row[name] = features.get(name, 0.0)

        with self._lock:
            with open(self.path, "a", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=_HEADER)
                writer.writerow(row)
            self._rows_written += 1

    @property
    def rows_written(self) -> int:
        return self._rows_written


def load_dataset(path: str) -> tuple[list[list[float]], list[str], list[dict]]:
    """Load a dataset CSV as (feature vectors, labels, raw rows).

    Vectors follow FEATURE_NAMES order.  Unparseable numeric cells become
    0.0 (same degrade-don't-crash policy as prediction).  Returns empty
    lists for a missing/empty file; callers (training) decide whether that
    is an error via their minimum-samples check.
    """

    if not os.path.exists(path):
        logger.warning("ML dataset not found: %s", path)
        return [], [], []

    vectors: list[list[float]] = []
    labels: list[str] = []
    rows: list[dict] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for raw in reader:
            rows.append(raw)
            vector = []
            for name in FEATURE_NAMES:
                try:
                    vector.append(float(raw.get(name) or 0.0))
                except (TypeError, ValueError):
                    vector.append(0.0)
            vectors.append(vector)
            labels.append(str(raw.get("label") or ""))
    return vectors, labels, rows
