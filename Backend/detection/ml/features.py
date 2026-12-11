"""Numerical feature extraction over tumbling traffic windows.

Isolation Forest consumes fixed-length numeric vectors, but packets arrive
one at a time.  Aggregation is therefore the core design choice here: we
accumulate packets into tumbling (non-overlapping) time windows and emit
one feature vector per window.  That gives the model behaviour-level
signals ("how much traffic, of what shape?") instead of per-packet noise,
and bounds prediction cost to one call per window.

Selected features (``FEATURE_NAMES`` order is the model's input contract --
training and prediction must use the identical order):

===========================  ================================================
feature                      why it helps
===========================  ================================================
packet_rate                  overall load; floods/scans move this first
avg_packet_size              scans/floods skew small; bulk transfers large
total_bytes                  volume per window (exfiltration, downloads)
tcp_count / udp_count        protocol mix shifts (scans are TCP-heavy,
icmp_count / arp_count       DNS tunnels UDP-heavy, ping sweeps ICMP)
other_count                  catches IPv6/other stacks without exploding
                             the feature list
unique_src_ports             fan-out: one host contacting many source
                             ports quickly (connection churn)
unique_dst_ports             the classic scan signature, as a *feature*
                             the model can combine with rate/size
unique_src_ips               fan-in/out breadth (distributed sources);
                             a COUNT only -- raw IPs are never features
syn_count                    connection-initiation pressure (SYN scans
                             and floods both raise it)
connection_frequency         SYNs per second (rate-normalised syn_count,
                             so window length cannot skew it)
===========================  ================================================

Raw IP addresses are deliberately excluded: the model must learn traffic
*shape*, not memorise hosts (and memorising IPs would not generalise to a
new network, besides leaking addressing into the model file).
"""

from __future__ import annotations

from scapy.all import ARP, ICMP, IP, TCP, UDP

from detection.models import packet_timestamp

# TCP flag bits, named once (same convention as rules/syn_flood.py).
_SYN = 0x02
_ACK = 0x10

# The feature contract.  Append-only: never reorder or rename entries,
# because trained models store this list and prediction must match it.
FEATURE_NAMES = [
    "packet_rate",
    "avg_packet_size",
    "total_bytes",
    "tcp_count",
    "udp_count",
    "icmp_count",
    "arp_count",
    "other_count",
    "unique_src_ports",
    "unique_dst_ports",
    "unique_src_ips",
    "syn_count",
    "connection_frequency",
]


def _safe_len(packet) -> int:
    """Packet length, tolerating undecodable synthetic/broken frames."""

    try:
        return int(len(packet))
    except Exception:  # pragma: no cover - defensive
        return 0


class FeatureExtractor:
    """Accumulate packets into tumbling windows; emit feature dicts.

    Usage pattern (used identically by live detection, dataset collection
    and tests): call :meth:`add` for every packet; it returns a completed
    window's features when the packet crosses into a new window, else
    ``None``.  Call :meth:`flush` at end-of-stream to get the final partial
    window (collection scripts and tests use it; live detection mostly
    relies on rollover, because a partial window is a biased sample).

    Memory is bounded by design: counters are O(1) and the only sets are
    distinct ports/IPs *within one window*, discarded at rollover.
    """

    def __init__(self, window_seconds: float = 10.0) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = float(window_seconds)
        self.reset()

    def reset(self) -> None:
        """Discard the current (incomplete) window."""

        self._window_start: float | None = None
        self._last_ts: float | None = None
        self._packet_count = 0
        self._total_bytes = 0
        self._tcp = 0
        self._udp = 0
        self._icmp = 0
        self._arp = 0
        self._other = 0
        self._syn_count = 0
        self._src_ports: set[int] = set()
        self._dst_ports: set[int] = set()
        self._src_ips: set[str] = set()

    def add(self, packet) -> dict | None:
        """Count one packet; return finished-window features on rollover."""

        now = packet_timestamp(packet)

        if self._window_start is None:
            self._window_start = now
            finished = None
        elif now >= self._window_start + self.window_seconds:
            # Packet belongs to the next window: finish the current one
            # first, then start counting this packet into the new window.
            finished = self._features(duration=self.window_seconds)
            self.reset()
            self._window_start = now
        else:
            finished = None

        self._count_packet(packet, now)
        return finished

    def flush(self) -> dict | None:
        """Finish the current partial window (end of stream), or ``None``.

        Returns ``None`` for an empty window.  Rates use the *observed*
        span (first to last packet, minimum 1s so a single packet cannot
        produce an infinite rate).  Prefer rollover windows for training;
        flushed partials are marked by their shorter duration downstream.
        """

        if self._window_start is None or self._packet_count == 0:
            return None
        span = (self._last_ts or self._window_start) - self._window_start
        duration = max(span, 1.0)
        features = self._features(duration=duration)
        self.reset()
        return features

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _count_packet(self, packet, now: float) -> None:
        self._last_ts = now
        self._packet_count += 1
        self._total_bytes += _safe_len(packet)

        # Layer checks are haslayer()-based throughout the codebase; broken
        # or payload-only frames simply land in `other`.
        has_ip = False
        try:
            has_ip = packet.haslayer(IP)
            if has_ip:
                src = str(packet[IP].src)
                if src:
                    self._src_ips.add(src)

            if packet.haslayer(TCP):
                self._tcp += 1
                tcp = packet[TCP]
                self._src_ports.add(int(tcp.sport))
                self._dst_ports.add(int(tcp.dport))
                flags = int(tcp.flags)
                if flags & _SYN and not flags & _ACK:
                    self._syn_count += 1
            elif packet.haslayer(UDP):
                self._udp += 1
                udp = packet[UDP]
                self._src_ports.add(int(udp.sport))
                self._dst_ports.add(int(udp.dport))
            elif packet.haslayer(ICMP):
                self._icmp += 1
            elif packet.haslayer(ARP):
                self._arp += 1
            else:
                self._other += 1
        except Exception:  # pragma: no cover - malformed synthetic frames
            self._other += 1

    def _features(self, duration: float) -> dict:
        """Build the feature dict for the window being finished."""

        duration = max(float(duration), 1e-9)
        count = self._packet_count
        return {
            # Bookkeeping (not model features): lets callers/datasets
            # reason about the window the vector came from.
            "window_start": self._window_start,
            "window_seconds": duration,
            "packet_count": count,
            # Model features, in FEATURE_NAMES semantics.
            "packet_rate": count / duration,
            "avg_packet_size": (self._total_bytes / count) if count else 0.0,
            "total_bytes": float(self._total_bytes),
            "tcp_count": float(self._tcp),
            "udp_count": float(self._udp),
            "icmp_count": float(self._icmp),
            "arp_count": float(self._arp),
            "other_count": float(self._other),
            "unique_src_ports": float(len(self._src_ports)),
            "unique_dst_ports": float(len(self._dst_ports)),
            "unique_src_ips": float(len(self._src_ips)),
            "syn_count": float(self._syn_count),
            "connection_frequency": self._syn_count / duration,
        }


def features_to_vector(features: dict) -> list[float]:
    """Project a feature dict onto FEATURE_NAMES as a model-ready vector.

    Missing keys become 0.0 rather than raising: a partially-seen feature
    set at prediction time must degrade, not crash capture.
    """

    return [float(features.get(name, 0.0) or 0.0) for name in FEATURE_NAMES]
