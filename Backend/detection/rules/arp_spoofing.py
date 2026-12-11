"""ARP-spoofing detection rule.

Cybersecurity background
------------------------
ARP (Address Resolution Protocol) maps an IPv4 address to a MAC address on
a local network: "who has 192.168.1.1? tell 192.168.1.5".  ARP has *no
authentication* -- a host simply trusts announcements.

In *ARP spoofing* (also called ARP cache poisoning) an attacker sends fake
ARP replies claiming "the gateway's IP is at *my* MAC address".  Victims
update their ARP caches and start sending the gateway's traffic to the
attacker, who can read or modify it (a man-in-the-middle position) before
forwarding it on.

Why this rule works
-------------------
On a stable LAN, one IP address belongs to one MAC address (per interface).
If we suddenly observe the *same IP claimed by two different MACs*, at
least one claim is false.  That is exactly what this rule tracks: the first
MAC seen for each IP becomes the baseline, and any later contradictory
claim is a conflict.

Suspicious vs. confirmed
------------------------
A single conflict is flagged ``suspicious`` because legitimate events can
cause it: plugging in a replacement NIC, failover to a standby gateway, or
a laptop roaming between docks.  Repeated conflicts for the same IP are far
harder to explain innocently, so after ``confirmed_conflicts`` conflicting
announcements *inside the conflict window* we escalate to ``confirmed``.
"Confirmed" still means "the evidence is strong", not mathematical proof:
ARP itself offers no way to prove which claimant is genuine (that needs
switch features such as Dynamic ARP Inspection).

Legitimate MAC changes and safe re-baselining
---------------------------------------------
Keeping the original baseline forever (the naive approach) has a real
false-positive failure mode: replace a NIC and every future ARP reply from
the new card "conflicts" with the dead card's MAC, escalating to a false
confirmed alert.

So this rule re-baselines -- adopts the new MAC -- only when *both* hold:

1. the same candidate MAC has claimed the IP before (consistent claimant,
   not a one-off flap), and
2. the original baseline MAC has been completely silent for
   ``rebaseline_quiet_seconds`` (default 5 minutes).

A device replacement satisfies both: the old card is gone, the new one
announces consistently.  An active spoofing attack satisfies neither,
because the real owner keeps answering ARP, resetting its silence timer.
Earlier conflicts were already reported as suspicious before any
re-baseline, so nothing is hidden silently.

Honest limitation: an attacker who first silences the real owner (cable
pull, DoS) and waits out the quiet period could eventually be adopted as
the baseline.  No passive rule can fully prevent that -- ARP has no
authentication.  The long default quiet period makes accidental adoption
very unlikely, and operators should corroborate confirmed alerts with the
switch CAM table.

Memory bounds
-------------
Baselines are kept in an LRU-capped OrderedDict (``arp_max_tracked_ips``);
evicting an IP simply means it is re-learned on its next announcement.
Conflict timestamps are kept in a sliding-window deque per IP and pruned
on every claim for that IP, so conflict memory cannot grow without bound.
"""

from __future__ import annotations

import collections

from scapy.all import ARP, Ether

from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
    packet_timestamp,
)


class ArpSpoofingRule:
    """Detect one IP address being claimed by multiple MAC addresses."""

    def __init__(
        self,
        confirmed_conflicts: int | None = None,
        *,
        config: DetectionConfig | None = None,
        conflict_window_seconds: float | None = None,
        rebaseline_quiet_seconds: float | None = None,
        max_tracked_ips: int | None = None,
    ) -> None:
        """
        Parameters
        ----------
        confirmed_conflicts:
            How many conflicting announcements for the same IP, inside
            ``conflict_window_seconds``, are needed before we call the
            spoofing ``confirmed`` instead of merely ``suspicious``.
            ``None`` takes the value from ``config`` (or the defaults).
        """

        cfg = config or DEFAULT_CONFIG
        # Explicit value wins, then config, then production defaults.
        self.confirmed_conflicts = (
            confirmed_conflicts
            if confirmed_conflicts is not None
            else cfg.arp_confirmed_conflicts
        )
        self.conflict_window_seconds = (
            conflict_window_seconds
            if conflict_window_seconds is not None
            else cfg.arp_conflict_window_seconds
        )
        self.rebaseline_quiet_seconds = (
            rebaseline_quiet_seconds
            if rebaseline_quiet_seconds is not None
            else cfg.arp_rebaseline_quiet_seconds
        )
        self._max_tracked_ips = (
            max_tracked_ips if max_tracked_ips is not None else cfg.arp_max_tracked_ips
        )

        if self.confirmed_conflicts < 1:
            raise ValueError("confirmed_conflicts must be at least 1")
        if self._max_tracked_ips < 1:
            raise ValueError("max_tracked_ips must be at least 1")
        if self.rebaseline_quiet_seconds < 0:
            raise ValueError("rebaseline_quiet_seconds cannot be negative")

        # ip -> MAC first observed claiming it (the trusted baseline).
        # OrderedDict gives LRU eviction for the memory cap.
        self._ip_to_mac: collections.OrderedDict[str, str] = collections.OrderedDict()
        # ip -> last time the *baseline* MAC claimed the IP.  This is the
        # silence timer used by the re-baseline decision above.
        self._baseline_last_seen: dict[str, float] = {}
        # ip -> timestamps of conflicts still inside the counting window.
        # A deque per IP makes window pruning O(expired) instead of keeping
        # an ever-growing lifetime counter.
        self._conflict_times: dict[str, collections.deque[float]] = {}
        # ip -> (candidate_mac, first_seen_timestamp): the MAC that most
        # recently conflicted with the baseline.  Lets us distinguish a
        # consistent replacement device from random flapping claims.
        self._candidates: dict[str, tuple[str, float]] = {}

    def reset(self) -> None:
        """Forget all IP-to-MAC baselines (called on a new capture)."""

        self._ip_to_mac.clear()
        self._baseline_last_seen.clear()
        self._conflict_times.clear()
        self._candidates.clear()

    def _forget(self, ip: str) -> None:
        """Drop every piece of state belonging to one IP (eviction helper)."""

        self._ip_to_mac.pop(ip, None)
        self._baseline_last_seen.pop(ip, None)
        self._conflict_times.pop(ip, None)
        self._candidates.pop(ip, None)

    def _prune_conflicts(self, ip: str, now: float) -> collections.deque[float]:
        """Return the live conflict deque for ``ip``, expiring old entries."""

        times = self._conflict_times.setdefault(ip, collections.deque())
        cutoff = now - self.conflict_window_seconds
        while times and times[0] < cutoff:
            times.popleft()
        return times

    def check(self, packet) -> Alert | None:
        """Compare the ARP sender mapping in ``packet`` with the baseline."""

        if not packet.haslayer(ARP):
            return None  # Only ARP packets can contradict an IP->MAC mapping.

        arp = packet[ARP]
        claimed_ip = str(arp.psrc)
        # hwsrc is the sender's claimed MAC.  Fall back to the Ethernet
        # source for frames where Scapy left hwsrc unset.
        claimed_mac = str(arp.hwsrc or "").lower()
        if not claimed_mac and packet.haslayer(Ether):
            claimed_mac = str(packet[Ether].src).lower()
        if not claimed_ip or claimed_ip == "0.0.0.0" or not claimed_mac:
            return None  # Incomplete claim: nothing trustworthy to compare.

        now = packet_timestamp(packet)
        known_mac = self._ip_to_mac.get(claimed_ip)

        if known_mac is None:
            # First claim wins and becomes the baseline for this session.
            self._ip_to_mac[claimed_ip] = claimed_mac
            self._baseline_last_seen[claimed_ip] = now
            # Memory bound: evict least-recently-seen IPs (front of LRU).
            while len(self._ip_to_mac) > self._max_tracked_ips:
                evicted_ip, _mac = self._ip_to_mac.popitem(last=False)
                self._forget(evicted_ip)
                # _forget(claimed_ip) cannot happen: just inserted = newest.
            return None

        # Any claim for a tracked IP counts as "seen" for LRU purposes.
        self._ip_to_mac.move_to_end(claimed_ip)

        if known_mac == claimed_mac:
            # Baseline owner is alive and consistent.  Refresh its silence
            # timer and cancel any pending re-baseline candidacy: an active
            # owner must never be displaced by a quiet-period timer.
            self._baseline_last_seen[claimed_ip] = now
            self._candidates.pop(claimed_ip, None)
            return None

        # --- Conflicting claim: same IP, different MAC -------------------
        # Legitimate-change path first (before counting/alerting this
        # packet): same candidate seen before AND baseline owner silent
        # for the full quiet period -> adopt the candidate as the new
        # baseline.  See the module docstring for the safety reasoning.
        candidate = self._candidates.get(claimed_ip)
        baseline_silence = now - self._baseline_last_seen.get(claimed_ip, now)
        if (
            candidate is not None
            and candidate[0] == claimed_mac
            and candidate[1] < now
            and baseline_silence >= self.rebaseline_quiet_seconds
        ):
            self._ip_to_mac[claimed_ip] = claimed_mac
            self._baseline_last_seen[claimed_ip] = now
            self._candidates.pop(claimed_ip, None)
            self._conflict_times.pop(claimed_ip, None)
            return None

        # Record this claimant as the current re-baseline candidate.  A
        # different conflicting MAC replaces the candidacy (flapping
        # attackers never build a consistent candidate history).
        if candidate is None or candidate[0] != claimed_mac:
            self._candidates[claimed_ip] = (claimed_mac, now)

        # Count conflicts inside the sliding window only: a conflict from
        # an hour ago should not combine with one today into a "confirmed"
        # verdict.  The deque length *is* the count.
        times = self._prune_conflicts(claimed_ip, now)
        times.append(now)
        conflicts = len(times)

        if conflicts >= self.confirmed_conflicts:
            severity = Severity.HIGH
            status = DetectionStatus.CONFIRMED
        else:
            severity = Severity.MEDIUM
            status = DetectionStatus.SUSPICIOUS

        return Alert(
            id=0,  # Assigned by AlertManager when stored.
            threat_type=ThreatType.ARP_SPOOFING,
            severity=severity,
            status=status,
            # The suspected impostor is the source of the conflicting claim.
            source_ip=claimed_ip,
            destination_ip=str(arp.pdst) if arp.pdst else None,
            timestamp=now,
            description=(
                f"IP {claimed_ip} is claimed by both {known_mac} (first "
                f"seen) and {claimed_mac} (conflict #{conflicts} within "
                f"{self.conflict_window_seconds:g}s); possible "
                f"ARP spoofing ({status.value})"
            ),
            evidence={
                "claimed_ip": claimed_ip,
                "known_mac": known_mac,
                "conflicting_mac": claimed_mac,
                "conflict_count": conflicts,
                "arp_operation": int(arp.op),
            },
        )
