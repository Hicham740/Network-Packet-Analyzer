"""SYN-flood detection rule.

Cybersecurity background
------------------------
TCP connections start with a three-way handshake:

    1. client -> server : SYN
    2. server -> client : SYN/ACK   (server reserves a slot in its backlog)
    3. client -> server : ACK       (connection established)

In a *SYN flood*, the attacker sends huge numbers of SYN packets -- often
with spoofed source addresses -- and never sends step 3.  Each half-open
connection occupies a slot in the server's listen backlog until it times
out.  Once the backlog is full, the server cannot accept legitimate
connections: a denial of service.

Why this rule works
-------------------
The key observation is not "many SYNs" (a busy server legitimately receives
many SYNs during a flash crowd).  It is "many SYNs that never complete".
So this rule keeps a list of *pending* handshakes per destination service
``(destination IP, destination port)`` and removes an entry when the client
completes the handshake with a pure ACK.  A flood is recognised when the
number of pending (uncompleted) half-open connections stays high.

Unlike the port-scan rule we key by *destination service*, not by source:
a distributed flood may use thousands of spoofed sources, but they all hit
the same victim port.

Threshold choices (in ``detection/config.py``)
---------------------------------------------
Defaults assume a modest server and are deliberately tunable:

* ``syn_flood_suspicious_pending = 100`` unanswered SYNs within 10 seconds:
  unusual, but a genuine traffic surge can look like this briefly -- hence
  only "suspicious", never a verdict on its own.
* ``syn_flood_confirmed_pending = 500``: far beyond normal handshake churn;
  the backlog of most small servers is itself only a few hundred entries.

False-positive care
------------------
Two everyday events look flood-like and are handled explicitly:

* **SYN retransmissions.**  If a client hears nothing (loss, slow server),
  TCP retransmits the *same* SYN (same source port).  Counting each retry
  as a new half-open connection inflates the tally, so pending handshakes
  are keyed by flow ``(src_ip, src_port)``: a retransmission refreshes the
  existing entry instead of adding a new one.
* **Slow-but-legitimate handshakes.**  Entries expire after the window
  (10s), so a busy client whose ACK is merely delayed does not accumulate
  forever.  Expiry mirrors real server backlog timeouts.

Even with these, a flash crowd of real users is indistinguishable from a
flood at the packet level until handshakes actually complete -- which is
exactly why low pending counts stay "suspicious" and only sustained,
backlog-filling counts become "confirmed".
"""

from __future__ import annotations

import collections

from scapy.all import IP, TCP

from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
    packet_timestamp,
)

# TCP flag bits (RFC 793).  Naming them keeps the checks below readable
# instead of scattering magic numbers like ``0x02`` through the logic.
SYN = 0x02
ACK = 0x10


class SynFloodRule:
    """Detect many uncompleted TCP handshakes aimed at one service."""

    def __init__(
        self,
        window_seconds: float | None = None,
        suspicious_pending: int | None = None,
        confirmed_pending: int | None = None,
        *,
        config: DetectionConfig | None = None,
        max_tracked_services: int | None = None,
        cleanup_interval_packets: int | None = None,
    ) -> None:
        # Explicit values win, then config, then production defaults
        # (same resolution order as every other rule).
        cfg = config or DEFAULT_CONFIG
        self.window_seconds = (
            window_seconds if window_seconds is not None else cfg.syn_flood_window_seconds
        )
        self.suspicious_pending = (
            suspicious_pending
            if suspicious_pending is not None
            else cfg.syn_flood_suspicious_pending
        )
        self.confirmed_pending = (
            confirmed_pending
            if confirmed_pending is not None
            else cfg.syn_flood_confirmed_pending
        )
        self._max_tracked_services = (
            max_tracked_services
            if max_tracked_services is not None
            else cfg.syn_flood_max_tracked_services
        )
        self._cleanup_interval = (
            cleanup_interval_packets
            if cleanup_interval_packets is not None
            else cfg.syn_flood_cleanup_interval_packets
        )

        if self.confirmed_pending < self.suspicious_pending:
            raise ValueError("confirmed_pending must be >= suspicious_pending")
        if self._max_tracked_services < 1:
            raise ValueError("max_tracked_services must be at least 1")

        # (dst_ip, dst_port) -> { (src_ip, src_port): first_seen_timestamp }.
        #
        # Why a dict keyed by flow instead of a list of SYNs?
        #  1. A retransmitted SYN (same flow) refreshes one entry instead of
        #     inflating the pending count -- fewer false positives.
        #  2. Completing a handshake is a dict deletion: O(1), no scanning.
        # Insertion order is preserved, and a retransmission moves its entry
        # to the end, so the front of the dict is always the oldest pending
        # handshake -- which makes window expiry a cheap front-prune.
        # The outer OrderedDict is an LRU over services for the memory cap.
        self._pending: collections.OrderedDict[
            tuple[str, int], dict[tuple[str, int], float]
        ] = collections.OrderedDict()
        self._since_sweep = 0

    def reset(self) -> None:
        """Forget all pending-handshake history (new capture session)."""

        self._pending.clear()
        self._since_sweep = 0

    def _sweep_expired(self, now: float) -> None:
        """Prune expired handshakes everywhere and drop empty services.

        Without this, services that received SYNs once would keep their
        (stale) entries forever -- unbounded memory on long captures.
        """

        for service in list(self._pending):
            pending = self._pending[service]
            self._prune(pending, now)
            if not pending:
                del self._pending[service]

    def check(self, packet) -> Alert | None:
        """Track handshake progress for one packet; alert if pending explodes."""

        if not packet.haslayer(IP) or not packet.haslayer(TCP):
            return None  # SYN floods are a TCP-over-IP phenomenon.

        ip = packet[IP]
        tcp = packet[TCP]
        flags = int(tcp.flags)
        now = packet_timestamp(packet)
        service = (str(ip.dst), int(tcp.dport))

        if flags & SYN and not flags & ACK:
            # Step 1 of the handshake from the client: record it as pending,
            # keyed by flow so a retransmission refreshes, not duplicates.
            self._since_sweep += 1
            if self._cleanup_interval > 0 and self._since_sweep >= self._cleanup_interval:
                self._since_sweep = 0
                self._sweep_expired(now)

            pending = self._pending.get(service)
            if pending is None:
                pending = {}
                self._pending[service] = pending
                # Memory bound: evict least-recently-seen services (front).
                while len(self._pending) > self._max_tracked_services:
                    self._pending.popitem(last=False)
            else:
                self._pending.move_to_end(service)

            flow = (str(ip.src), int(tcp.sport))
            # Refresh semantics: re-inserting an existing flow moves it to
            # the newest end, keeping dict order == age order for pruning.
            pending.pop(flow, None)
            pending[flow] = now
            self._prune(pending, now)
            return self._maybe_alert(service, pending, now)

        if flags & ACK and not flags & SYN and not flags & (0x01 | 0x04):
            # A pure ACK travelling client -> server is step 3: the handshake
            # completed, so delete that flow's pending entry -- O(1) with the
            # dict design.  Pure ACKs also carry ordinary data, but the first
            # ACK for a flow is what completes its handshake; later ACKs find
            # no entry and are ignored.
            pending = self._pending.get(service)
            if pending is not None:
                self._prune(pending, now)
                pending.pop((str(ip.src), int(tcp.sport)), None)
                if not pending:
                    del self._pending[service]

        return None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _prune(self, pending: dict[tuple[str, int], float], now: float) -> None:
        """Drop pending entries older than the detection window.

        Servers eventually time out half-open connections, so very old SYNs
        should no longer count against the current flood picture.  Entries
        are oldest-first (retransmissions refresh to the back), so pruning
        stops at the first still-fresh entry.
        """

        cutoff = now - self.window_seconds
        while pending:
            oldest_flow = next(iter(pending))
            if pending[oldest_flow] >= cutoff:
                break
            del pending[oldest_flow]

    def _maybe_alert(
        self,
        service: tuple[str, int],
        pending: dict[tuple[str, int], float],
        now: float,
    ) -> Alert | None:
        """Build an alert when the pending count crosses a threshold."""

        count = len(pending)
        if count >= self.confirmed_pending:
            severity = Severity.HIGH
            status = DetectionStatus.CONFIRMED
            if count >= 2 * self.confirmed_pending:
                severity = Severity.CRITICAL
        elif count >= self.suspicious_pending:
            severity = Severity.MEDIUM
            status = DetectionStatus.SUSPICIOUS
        else:
            return None

        dst_ip, dst_port = service
        return Alert(
            id=0,  # Assigned by AlertManager when stored.
            threat_type=ThreatType.SYN_FLOOD,
            severity=severity,
            status=status,
            source_ip=None,  # Floods often spoof sources; no single attacker.
            destination_ip=dst_ip,
            timestamp=now,
            description=(
                f"{count} uncompleted TCP handshakes pending for "
                f"{dst_ip}:{dst_port} within {self.window_seconds:g}s "
                f"({status.value} SYN flood behaviour)"
            ),
            evidence={
                "pending_handshakes": count,
                "destination_port": dst_port,
                "window_seconds": self.window_seconds,
            },
        )
