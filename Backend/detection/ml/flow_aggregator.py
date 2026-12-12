"""Bidirectional flow aggregator: packets -> canonical flow features.

The dataset is made of *flows*; live Scapy delivers *packets*.  This
aggregator is the bridge: it groups packets by the canonical 5-tuple
``(ip_a, port_a, ip_b, port_b, protocol)`` with endpoints unordered, and
the direction of the first packet defines forward (initiator→responder) —
the same convention flow_features.py documents for the dataset.

Completion policies (a flow record is emitted when):
* TCP: FIN seen in both directions, or RST in either direction, or
* inactive timeout (no packet for ``inactive_timeout_seconds``), or
* active timeout (flow age exceeds ``active_timeout_seconds``).

Timeout expiry is checked lazily: on every ``add`` the touched flow is
checked, and every ``sweep_interval_packets`` packets all flows are swept
— amortised cleanup, mirroring the rule-based detectors.  State is
bounded by ``max_tracked_flows`` (earliest-expiring flow evicted first;
its record is still emitted, never silently dropped).

Retransmissions are counted as ordinary packets (packet/byte totals),
consistent with NetFlow accounting; RETRANSMITTED_* dataset features are
excluded from the schema precisely because matching nProbe's
retransmission detection live would not be reliable parity.
"""

from __future__ import annotations

import collections

from scapy.all import ICMP, IP, TCP, UDP

from detection.models import packet_timestamp

_FIN = 0x01
_RST = 0x04


def _ip_len(packet) -> int:
    """IP total length in bytes (NetFlow counts L3 octets), frame fallback."""

    try:
        ip = packet[IP]
        return int(ip.len) if ip.len else int(len(packet))
    except Exception:  # pragma: no cover - defensive
        try:
            return int(len(packet))
        except Exception:
            return 0


class _FlowState:
    """Mutable counters for one in-progress bidirectional flow."""

    __slots__ = (
        "key", "initiator", "proto", "first_ts", "last_ts",
        "in_pkts", "out_pkts", "in_bytes", "out_bytes",
        "tcp_flags", "client_flags", "server_flags",
        "min_ttl", "max_ttl", "min_len", "max_len",
        "buckets", "win_in_max", "win_out_max",
        "fin_in", "fin_out",
    )

    def __init__(self, key, initiator, proto, ts):
        self.key = key
        self.initiator = initiator  # (ip, port) of the first packet's source
        self.proto = proto
        self.first_ts = ts
        self.last_ts = ts
        self.in_pkts = 0
        self.out_pkts = 0
        self.in_bytes = 0
        self.out_bytes = 0
        self.tcp_flags = 0
        self.client_flags = 0
        self.server_flags = 0
        self.min_ttl = None
        self.max_ttl = None
        self.min_len = None
        self.max_len = None
        self.buckets = [0, 0, 0, 0, 0]
        self.win_in_max = 0
        self.win_out_max = 0
        self.fin_in = False
        self.fin_out = False


class BidirectionalFlowAggregator:
    """Group live packets into flows and emit canonical feature dicts."""

    def __init__(
        self,
        inactive_timeout_seconds: float = 15.0,
        active_timeout_seconds: float = 300.0,
        max_tracked_flows: int = 4096,
        sweep_interval_packets: int = 512,
    ) -> None:
        if inactive_timeout_seconds <= 0 or active_timeout_seconds <= 0:
            raise ValueError("flow timeouts must be positive")
        if max_tracked_flows < 1:
            raise ValueError("max_tracked_flows must be at least 1")
        self.inactive_timeout = float(inactive_timeout_seconds)
        self.active_timeout = float(active_timeout_seconds)
        self.max_tracked_flows = int(max_tracked_flows)
        self.sweep_interval = int(sweep_interval_packets)
        # canonical key -> state.  Insertion order ≈ flow start order,
        # which is also roughly expiry order -- used for cap eviction.
        self._flows: collections.OrderedDict[tuple, _FlowState] = collections.OrderedDict()
        self._since_sweep = 0

    @property
    def tracked_flows(self) -> int:
        return len(self._flows)

    def reset(self) -> None:
        self._flows.clear()
        self._since_sweep = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add(self, packet) -> list[dict]:
        """Count one packet; return any flow records completed by it."""

        flow_key = self._flow_key(packet)
        if flow_key is None:
            return []  # non-IP traffic has no NetFlow representation

        now = packet_timestamp(packet)
        completed: list[dict] = []

        self._since_sweep += 1
        if self.sweep_interval > 0 and self._since_sweep >= self.sweep_interval:
            self._since_sweep = 0
            completed.extend(self._sweep_expired(now))

        key, initiator, proto = flow_key
        state = self._flows.get(key)
        if state is not None and self._is_expired(state, now):
            # Same tuple reappearing after expiry is a *new* flow (e.g. a
            # reused ephemeral port), not a continuation.
            completed.append(self._finish(key))
            state = None

        if state is None:
            state = _FlowState(key, initiator, proto, now)
            self._flows[key] = state
            self._evict_over_cap(completed)
        else:
            self._flows.move_to_end(key)

        finished = self._count_packet(state, packet, now)
        if finished:
            completed.append(self._finish(key))
        return completed

    def flush_all(self) -> list[dict]:
        """Finish and return every tracked flow (capture stop / tests)."""

        records = [self._record(state) for state in self._flows.values()]
        self.reset()
        return records

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    @staticmethod
    def _flow_key(packet):
        """Canonical unordered flow key + initiator endpoint, or None.

        Returns ``((ip_a, port_a, ip_b, port_b, proto), initiator, proto)``
        where ``(ip_a, port_a) <= (ip_b, port_b)`` lexicographically and
        ``initiator`` is this packet's (src, sport).  ICMP has no ports;
        both endpoints use port 0, so echo flows key by address pair.
        """

        if not packet.haslayer(IP):
            return None
        ip = packet[IP]
        src, dst = str(ip.src), str(ip.dst)
        proto = int(ip.proto)

        if packet.haslayer(TCP):
            sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        elif packet.haslayer(UDP):
            sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)
        elif packet.haslayer(ICMP):
            sport = dport = 0
        else:
            sport = dport = 0

        a, b = (src, sport), (dst, dport)
        first, second = (a, b) if a <= b else (b, a)
        key = (first[0], first[1], second[0], second[1], proto)
        return key, a, proto

    def _count_packet(self, state: _FlowState, packet, now: float) -> bool:
        """Update counters for one packet; True if the flow completes."""

        ip = packet[IP]
        forward = (str(ip.src), self._sport(packet)) == state.initiator
        size = _ip_len(packet)
        state.last_ts = now

        ttl = int(ip.ttl) if ip.ttl is not None else 0
        state.min_ttl = ttl if state.min_ttl is None else min(state.min_ttl, ttl)
        state.max_ttl = ttl if state.max_ttl is None else max(state.max_ttl, ttl)
        state.min_len = size if state.min_len is None else min(state.min_len, size)
        state.max_len = size if state.max_len is None else max(state.max_len, size)
        if size <= 128:
            state.buckets[0] += 1
        elif size <= 256:
            state.buckets[1] += 1
        elif size <= 512:
            state.buckets[2] += 1
        elif size <= 1024:
            state.buckets[3] += 1
        elif size <= 1514:
            state.buckets[4] += 1
        # Packets > 1514 bytes fall in no dataset bucket -- by definition.

        if forward:
            state.in_pkts += 1
            state.in_bytes += size
        else:
            state.out_pkts += 1
            state.out_bytes += size

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags = int(tcp.flags)
            state.tcp_flags |= flags
            if forward:
                state.client_flags |= flags
                state.win_in_max = max(state.win_in_max, int(tcp.window))
                if flags & _FIN:
                    state.fin_in = True
            else:
                state.server_flags |= flags
                state.win_out_max = max(state.win_out_max, int(tcp.window))
                if flags & _FIN:
                    state.fin_out = True
            if flags & _RST:
                return True  # RST aborts the flow immediately
            return state.fin_in and state.fin_out

        return False

    @staticmethod
    def _sport(packet) -> int:
        if packet.haslayer(TCP):
            return int(packet[TCP].sport)
        if packet.haslayer(UDP):
            return int(packet[UDP].sport)
        return 0

    def _is_expired(self, state: _FlowState, now: float) -> bool:
        return (
            now - state.last_ts >= self.inactive_timeout
            or now - state.first_ts >= self.active_timeout
        )

    def _sweep_expired(self, now: float) -> list[dict]:
        records = []
        for key in list(self._flows):
            if self._is_expired(self._flows[key], now):
                records.append(self._finish(key))
        return records

    def _evict_over_cap(self, completed: list[dict]) -> None:
        """Bound memory: finish+emit least-recently-active flows over cap."""

        while len(self._flows) > self.max_tracked_flows:
            oldest_key = next(iter(self._flows))
            completed.append(self._finish(oldest_key))

    def _finish(self, key) -> dict:
        state = self._flows.pop(key)
        return self._record(state)

    @staticmethod
    def _record(state: _FlowState) -> dict:
        """Render one completed flow as canonical features + endpoints."""

        duration_ms = max(0.0, (state.last_ts - state.first_ts) * 1000.0)
        duration_s = max(duration_ms / 1000.0, 0.001)
        ip_a, port_a, ip_b, port_b, proto = state.key
        return {
            # Canonical model features (flow_features.FLOW_FEATURE_NAMES).
            "FLOW_DURATION_MILLISECONDS": duration_ms,
            "IN_PKTS": float(state.in_pkts),
            "OUT_PKTS": float(state.out_pkts),
            "IN_BYTES": float(state.in_bytes),
            "OUT_BYTES": float(state.out_bytes),
            "TCP_FLAGS": float(state.tcp_flags),
            "CLIENT_TCP_FLAGS": float(state.client_flags),
            "SERVER_TCP_FLAGS": float(state.server_flags),
            "MIN_TTL": float(state.min_ttl or 0),
            "MAX_TTL": float(state.max_ttl or 0),
            "MIN_IP_PKT_LEN": float(state.min_len or 0),
            "MAX_IP_PKT_LEN": float(state.max_len or 0),
            "SRC_TO_DST_SECOND_BYTES": state.in_bytes / duration_s,
            "DST_TO_SRC_SECOND_BYTES": state.out_bytes / duration_s,
            "NUM_PKTS_UP_TO_128_BYTES": float(state.buckets[0]),
            "NUM_PKTS_128_TO_256_BYTES": float(state.buckets[1]),
            "NUM_PKTS_256_TO_512_BYTES": float(state.buckets[2]),
            "NUM_PKTS_512_TO_1024_BYTES": float(state.buckets[3]),
            "NUM_PKTS_1024_TO_1514_BYTES": float(state.buckets[4]),
            "TCP_WIN_MAX_IN": float(state.win_in_max),
            "TCP_WIN_MAX_OUT": float(state.win_out_max),
            # Bookkeeping for alerts/debugging -- NOT model features.
            "_initiator_ip": state.initiator[0],
            "_responder_ip": ip_b if state.initiator == (ip_a, port_a) else ip_a,
            "_initiator_port": state.initiator[1],
            "_responder_port": port_b if state.initiator == (ip_a, port_a) else port_a,
            "_protocol": state.proto,
            "_first_ts": state.first_ts,
            "_last_ts": state.last_ts,
        }
