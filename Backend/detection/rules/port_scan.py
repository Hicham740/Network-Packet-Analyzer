"""Port-scan detection rule.

Cybersecurity background
------------------------
Before attacking a service, an attacker usually needs to discover which
ports are open.  A *port scan* sends probes (typically TCP SYN packets) to
many different destination ports on a victim and watches which ones reply.
Tools such as nmap automate this; a full scan can touch thousands of ports.

Why this rule works
-------------------
A normal application talks to very few ports on a given server: a browser
uses 443, DNS uses 53, and so on.  One source probing *many distinct ports*
on one destination inside a short window is therefore a strong signal --
much stronger than merely counting packets, because a busy but legitimate
client also sends many packets, just to few ports.

Why only *initiating* packets count (false-positive reduction)
-----------------------------------------------------------------
A scan *starts* conversations; it does not continue them.  This rule
therefore counts only connection-initiating packets:

* TCP: SYN set and ACK clear (the first packet of a handshake).
* UDP: every packet (UDP has no handshake to distinguish initiators).

Counting every TCP packet would produce a classic false positive: a busy
server replying to many short-lived client connections sends packets to
many different *ephemeral* destination ports, which looks exactly like a
scan if direction and flags are ignored.

Honest limitations
------------------
Behind NAT or a proxy many users share one source IP, so their combined
ports can cross the suspicious line.  That is why the first threshold is
only "suspicious": the alert says "investigate this source", never "this
host is definitely an attacker".  Authorised vulnerability scanners must
be allow-listed by the operator (raise the thresholds in
``detection/config.py`` for their network segment), not by this rule
guessing.

Thresholds themselves live in ``detection/config.py``; constructor
parameters still override single values for tests.
"""

from __future__ import annotations

import collections

from scapy.all import IP, TCP, UDP

from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
    packet_timestamp,
)

# TCP flag bits (SYN=0x02, ACK=0x10) used to recognise initiating packets.
_TCP_SYN = 0x02
_TCP_ACK = 0x10


class PortScanRule:
    """Detect one source probing many distinct ports on one destination."""

    def __init__(
        self,
        window_seconds: float | None = None,
        suspicious_distinct_ports: int | None = None,
        confirmed_distinct_ports: int | None = None,
        *,
        config: DetectionConfig | None = None,
        max_tracked_pairs: int | None = None,
        cleanup_interval_packets: int | None = None,
    ) -> None:
        # Resolution order, for every parameter: explicit constructor value
        # (tests, one-off tuning) wins, then the supplied config, then the
        # production defaults in detection/config.py.
        cfg = config or DEFAULT_CONFIG
        self.window_seconds = (
            window_seconds if window_seconds is not None else cfg.port_scan_window_seconds
        )
        self.suspicious_distinct_ports = (
            suspicious_distinct_ports
            if suspicious_distinct_ports is not None
            else cfg.port_scan_suspicious_ports
        )
        self.confirmed_distinct_ports = (
            confirmed_distinct_ports
            if confirmed_distinct_ports is not None
            else cfg.port_scan_confirmed_ports
        )
        self._max_tracked_pairs = (
            max_tracked_pairs
            if max_tracked_pairs is not None
            else cfg.port_scan_max_tracked_pairs
        )
        self._cleanup_interval = (
            cleanup_interval_packets
            if cleanup_interval_packets is not None
            else cfg.port_scan_cleanup_interval_packets
        )

        if self.confirmed_distinct_ports < self.suspicious_distinct_ports:
            raise ValueError(
                "confirmed_distinct_ports must be >= suspicious_distinct_ports"
            )
        if self._max_tracked_pairs < 1:
            raise ValueError("max_tracked_pairs must be at least 1")

        # (source_ip, destination_ip) -> deque of (timestamp, destination port).
        # An OrderedDict doubles as an LRU list: least-recently-seen pair is
        # first, so eviction (when the cap is hit) discards the pair least
        # likely to matter again.  A deque is ideal for the sliding window:
        # old probes fall off the left in O(1) as time moves forward.
        self._probes: collections.OrderedDict[
            tuple[str, str], collections.deque[tuple[float, int]]
        ] = collections.OrderedDict()
        # Counted packets since the last expiry sweep (see _sweep_expired).
        self._since_sweep = 0

    def reset(self) -> None:
        """Forget all probe history (called when a new capture starts)."""

        self._probes.clear()
        self._since_sweep = 0

    def _sweep_expired(self, now: float) -> None:
        """Delete pairs whose probes have all aged out of the window.

        Pruning one pair's deque only happens when that pair is seen again;
        without this sweep, pairs that go silent would stay in memory
        forever -- the classic slow leak in long captures.  Sweeping every
        N packets keeps the cost amortised to almost nothing per packet.
        """

        cutoff = now - self.window_seconds
        expired = []
        for key, history in self._probes.items():
            while history and history[0][0] < cutoff:
                history.popleft()
            if not history:
                expired.append(key)
        for key in expired:
            del self._probes[key]

    def check(self, packet) -> Alert | None:
        """Examine one packet; return an alert candidate or ``None``."""

        if not packet.haslayer(IP):
            return None  # Port scans target IP hosts; ARP etc. have no ports.
        ip = packet[IP]

        # A port probe needs a transport header with a destination port.
        # TCP SYN scans are the classic case, but UDP scans exist too, so we
        # accept both.  (SYN-flood detection is a separate rule.)
        #
        # False-positive reduction: for TCP only *initiating* packets count
        # -- SYN set, ACK clear.  ACK/data/reply packets to many ephemeral
        # ports are normal server/client behaviour, not probing (see the
        # module docstring).  UDP has no handshake, so every UDP packet to a
        # new destination port counts as a probe.
        if packet.haslayer(TCP):
            flags = int(packet[TCP].flags)
            if not (flags & _TCP_SYN) or (flags & _TCP_ACK):
                return None
            destination_port = int(packet[TCP].dport)
        elif packet.haslayer(UDP):
            destination_port = int(packet[UDP].dport)
        else:
            return None

        now = packet_timestamp(packet)

        # Periodic cleanup of pairs that went silent (bounded memory on
        # long captures), amortised over many packets.
        self._since_sweep += 1
        if self._cleanup_interval > 0 and self._since_sweep >= self._cleanup_interval:
            self._since_sweep = 0
            self._sweep_expired(now)

        key = (str(ip.src), str(ip.dst))
        history = self._probes.get(key)
        if history is None:
            history = collections.deque()
            self._probes[key] = history
            # Memory bound: evict least-recently-seen pairs (front of the
            # OrderedDict) until within the cap.  Eviction only loses the
            # window history of a pair silent long enough to reach the
            # front -- by definition the least suspicious pair we track.
            while len(self._probes) > self._max_tracked_pairs:
                self._probes.popitem(last=False)
        else:
            # Mark this pair as most-recently-seen for LRU eviction.
            self._probes.move_to_end(key)
        history.append((now, destination_port))

        # Slide the window: probes older than the window no longer count.
        # This is what makes the rule a *rate* detector rather than a
        # lifetime counter -- slow, spaced-out probing is treated leniently.
        cutoff = now - self.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        # Distinct ports, not total packets: resending to the same closed
        # port ten times is one probed port, not ten.
        distinct_ports = {port for _ts, port in history}
        count = len(distinct_ports)

        if count >= self.confirmed_distinct_ports:
            severity = Severity.HIGH
            status = DetectionStatus.CONFIRMED
            if count >= 2 * self.confirmed_distinct_ports:
                severity = Severity.CRITICAL
        elif count >= self.suspicious_distinct_ports:
            severity = Severity.MEDIUM
            status = DetectionStatus.SUSPICIOUS
        else:
            return None

        return Alert(
            id=0,  # Assigned by AlertManager when the alert is stored.
            threat_type=ThreatType.PORT_SCAN,
            severity=severity,
            status=status,
            source_ip=key[0],
            destination_ip=key[1],
            timestamp=now,
            description=(
                f"{key[0]} probed {count} distinct ports on {key[1]} "
                f"within {self.window_seconds:g}s "
                f"({status.value} port scan behaviour)"
            ),
            evidence={
                "distinct_ports": count,
                "window_seconds": self.window_seconds,
                "ports_sample": sorted(distinct_ports)[:20],
            },
        )
