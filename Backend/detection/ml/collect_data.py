"""Collect assumed-normal traffic windows into a training CSV.

When to use this
----------------
Run it during a period you believe is *normal* (no attacks, no planned
scans): the resulting windows teach Isolation Forest what "normal" looks
like on *your* network.  Every row is labelled ``normal_assumed`` -- that
word matters.  If an incident happens to occur during collection, those
windows become part of "normal" and the model will learn to ignore similar
traffic.  Garbage assumption in, garbage model out.

How much data?
--------------
At the default 10-second window, 100 windows ≈ 17 minutes -- the training
script's minimum.  Several hours across different times of day (morning
ramp, lunch, evening) generalise far better.  More windows of the *same*
quiet hour mainly teach the model that hour.

Usage examples
--------------
Live capture on an interface (needs the same capture privileges as the
backend — root or CAP_NET_RAW):

    Backend/venv/bin/python -m detection.ml.collect_data \
        --interface lo --seconds 1800 \
        --output Backend/detection/ml/dataset/normal_traffic.csv

Replay an existing pcap instead (no privileges, great for labs/repro):

    Backend/venv/bin/python -m detection.ml.collect_data \
        --pcap /path/to/normal-traffic.pcap \
        --output Backend/detection/ml/dataset/normal_traffic.csv

Run from the project root so ``python -m detection...`` resolves the
Backend package the same way uvicorn's --app-dir Backend does.  If run
from inside Backend/, drop the ``detection.`` assumptions by setting
PYTHONPATH=Backend first.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time

# Support both invocations: `python -m detection.ml.collect_data` from the
# project root (Backend/ on path via PYTHONPATH/uvicorn conventions) and
# direct script execution.  When run as a file, __package__ is empty and
# the imports below need Backend/ added explicitly.
if __package__ in (None, ""):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from detection.ml.dataset import DatasetCollector  # noqa: E402
from detection.ml.features import FeatureExtractor  # noqa: E402

logger = logging.getLogger(__name__)


def collect_from_pcap(pcap_path: str, collector: DatasetCollector, window_seconds: float) -> int:
    """Replay a pcap through the extractor; returns windows written."""

    from scapy.all import PcapReader

    extractor = FeatureExtractor(window_seconds=window_seconds)
    written = 0
    with PcapReader(pcap_path) as reader:
        for packet in reader:
            features = extractor.add(packet)
            if features is not None:
                collector.add_features(features, timestamp=float(packet.time))
                written += 1
    tail = extractor.flush()
    if tail is not None:
        collector.add_features(tail)
        written += 1
    return written


def collect_live(interface: str, seconds: float, collector: DatasetCollector, window_seconds: float) -> int:
    """Sniff live traffic for ``seconds`` into completed windows."""

    from scapy.all import sniff

    extractor = FeatureExtractor(window_seconds=window_seconds)
    written = 0

    def _on_packet(packet):
        nonlocal written
        features = extractor.add(packet)
        if features is not None:
            collector.add_features(features)
            written += 1
            print(f"window {written} collected ({collector.path})", flush=True)

    sniff(iface=interface, prn=_on_packet, store=False, timeout=float(seconds))
    tail = extractor.flush()
    if tail is not None:
        collector.add_features(tail)
        written += 1
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="CSV dataset path (appended to if it exists)")
    parser.add_argument("--window-seconds", type=float, default=10.0, help="aggregation window (default 10)")
    parser.add_argument("--interface", help="live interface to sniff (e.g. lo, wlan0)")
    parser.add_argument("--seconds", type=float, default=1800, help="live collection duration (default 1800)")
    parser.add_argument("--pcap", help="replay this pcap instead of sniffing live")
    args = parser.parse_args(argv)

    if bool(args.interface) == bool(args.pcap):
        parser.error("give exactly one of --interface or --pcap")

    collector = DatasetCollector(args.output)
    if args.pcap:
        written = collect_from_pcap(args.pcap, collector, args.window_seconds)
    else:
        print(
            f"Collecting ASSUMED-NORMAL traffic on {args.interface} for "
            f"{args.seconds:g}s -> {args.output}\n"
            "Make sure this period really is normal; anything unusual "
            "collected here becomes 'normal' for the model.",
            flush=True,
        )
        written = collect_live(args.interface, args.seconds, collector, args.window_seconds)

    print(f"Done: {written} window(s) appended to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
