"""Unusual traffic-spike detection rule (global and per-host).

Cybersecurity background
------------------------
Many attacks -- volumetric DDoS, worm propagation, data exfiltration --
reveal themselves as a sudden jump in traffic volume.  The challenge is
defining "sudden": 5,000 packets/second is normal for a busy server and
catastrophic for a quiet home LAN.  An *absolute* threshold would produce
constant false alarms on one network and miss real incidents on another.

Why this rule works (baseline comparison)
-----------------------------------------
Instead of a fixed limit, the rule learns recent behaviour and flags
*deviation from that baseline*:

1. Traffic is counted into one-second buckets.
2. When a second completes, its count is compared with the *median* of the
   previous seconds in the baseline window.  The median is used instead of
   the mean on purpose: the mean would be dragged upward by the spike
   seconds themselves, hiding a sustained flood after a few seconds.  The
   median describes "a typical second" and ignores outliers.
3. A second is a spike when it is both much larger than the baseline
   (``spike_factor`` times) *and* larger in absolute terms
   (``min_spike_pps``), so going from 1 to 4 packets/second on a quiet LAN
   does not raise an alarm.

Two scopes are evaluated for every packet:

* **Global** -- the whole link's rate.  Catches floods spread over many
  sources, where no single host looks extreme.
* **Per-host** -- each source IP's own rate against its own baseline.
  Catches one infected/compromised host exfiltrating or scanning at a rate
  that is invisible in the global aggregate (one host at 200 pps inside a
  link baseline of 5,000 pps is a spike *for that host*).

Both scopes use the same bucket machinery; they differ only in thresholds.
Host alerts carry the offending IP in ``source_ip`` and ``"scope": "host"``
in the evidence; global alerts have ``scope: "global"`` and no single source.

Suspicious vs. confirmed
------------------------
One spiking second might be a burst of legitimate traffic (a software
update starting, a backup job).  We therefore only call it ``suspicious``
at first; if spike seconds repeat consecutively, the status escalates to
``confirmed``.  A short burst stays a low-key warning, a sustained flood or
exfiltration becomes a confirmed incident.  Steady high-volume traffic --
however large -- is *not* a spike once it becomes the baseline: the rule
detects change, not volume.

Why per-second buckets?
-----------------------
Keeping every packet timestamp for a minute would use lots of memory at
high rates and make each check expensive.  One counter per second is
O(1) per packet and O(window) per evaluation -- cheap enough to run inside
the capture callback without dropping packets.

Memory bounds
-------------
The global tracker holds at most ``baseline_window_seconds`` buckets.
Per-host trackers are capped (``spike_max_tracked_hosts``, LRU eviction)
and hosts silent for longer than the baseline window are swept -- a host
with no recent traffic has no usable baseline anyway, so forgetting it
costs no accuracy.

Known limitation: the *first* seconds of a capture have no baseline, so
the rule stays silent until enough history exists.  That is deliberate --
judging "unusual" with no reference point would be guessing.
"""

from __future__ import annotations

import collections

from scapy.all import IP

from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
    packet_timestamp,
)


def _median(values: list[int]) -> float:
    """Median of a non-empty list (middle value, or mean of the two middles)."""

    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (ordered[middle - 1] + ordered[middle]) / 2


class _BucketTracker:
    """One sender's (or the whole link's) per-second packet counters.

    Extracted as a tiny internal class because global and per-host scopes
    share exactly the same bookkeeping; only their thresholds differ.  This
    is deliberately *not* part of the public API.
    """

    __slots__ = ("buckets", "current_second", "current_count", "consecutive_spikes", "last_seen")

    def __init__(self) -> None:
        # Completed one-second buckets: (second since epoch, packet count).
        self.buckets: collections.deque[tuple[int, int]] = collections.deque()
        # The second currently being counted, and its running total.
        self.current_second: int | None = None
        self.current_count = 0
        # Completed seconds in a row that spiked (sustained-attack check).
        self.consecutive_spikes = 0
        # Last packet timestamp seen (per-host idle sweeping uses this;
        # unused for the global tracker).
        self.last_seen = 0.0

    def add(self, second: int) -> tuple[int, int] | None:
        """Count one packet; return ``(second, count)`` if a second finished."""

        if self.current_second is None:
            self.current_second = second
            self.current_count = 1
            return None
        if second == self.current_second:
            self.current_count += 1
            return None

        # The packet belongs to a later second, so the previous second is
        # complete.  (Gaps are not back-filled: an idle second with zero
        # packets should not drag the baseline down unfairly -- and in a
        # live capture, seconds with no packets simply never rotate.)
        completed = (self.current_second, self.current_count)
        self.current_second = second
        self.current_count = 1
        return completed

    def finish(self) -> tuple[int, int] | None:
        """Close the current bucket without counting a new packet into it.

        Used when the *global* clock moves past this tracker's second but
        this host itself sends nothing: its last second is still complete
        and deserves evaluation (a one-second spike followed by silence
        must not escape detection).  After finishing, the next packet from
        this host simply starts a fresh bucket.
        """

        if self.current_second is None:
            return None
        completed = (self.current_second, self.current_count)
        self.current_second = None
        self.current_count = 0
        return completed


class TrafficSpikeRule:
    """Detect seconds whose packet rate deviates sharply from the baseline."""

    def __init__(
        self,
        baseline_window_seconds: int | None = None,
        min_baseline_seconds: int | None = None,
        spike_factor: float | None = None,
        min_spike_pps: int | None = None,
        confirmed_after_consecutive: int | None = None,
        *,
        config: DetectionConfig | None = None,
        per_host_min_baseline_seconds: int | None = None,
        per_host_min_pps: int | None = None,
        per_host_spike_factor: int | float | None = None,
        max_tracked_hosts: int | None = None,
        cleanup_interval_packets: int | None = None,
    ) -> None:
        """
        Parameters
        ----------
        baseline_window_seconds:
            How many completed seconds are kept for the baseline median.
            One minute adapts reasonably fast to changed usage patterns.
        min_baseline_seconds:
            History required before the *global* scope judges anything.
        spike_factor / min_spike_pps:
            Global spike test: a second must exceed both
            ``spike_factor * baseline median`` and the absolute floor.
        confirmed_after_consecutive:
            Consecutive spiking seconds needed to escalate from
            ``suspicious`` to ``confirmed`` (shared by both scopes).
        per_host_*:
            The same three knobs for the per-source-IP scope.  Per-host
            floors are lower because one host matters at lower absolute
            rates than the whole link does.

        Every parameter defaults to ``detection/config.py`` when omitted;
        explicit values (used heavily in tests) always win.
        """

        cfg = config or DEFAULT_CONFIG

        def pick(value, fallback):
            return value if value is not None else fallback

        self.baseline_window_seconds = pick(
            baseline_window_seconds, cfg.traffic_spike_baseline_window_seconds
        )
        self.min_baseline_seconds = pick(
            min_baseline_seconds, cfg.traffic_spike_min_baseline_seconds
        )
        self.spike_factor = pick(spike_factor, cfg.traffic_spike_factor)
        self.min_spike_pps = pick(min_spike_pps, cfg.traffic_spike_min_pps)
        self.confirmed_after_consecutive = pick(
            confirmed_after_consecutive, cfg.traffic_spike_confirmed_after_consecutive
        )
        self.per_host_min_baseline_seconds = pick(
            per_host_min_baseline_seconds, cfg.per_host_spike_min_baseline_seconds
        )
        self.per_host_min_pps = pick(per_host_min_pps, cfg.per_host_spike_min_pps)
        self.per_host_spike_factor = pick(
            per_host_spike_factor, cfg.per_host_spike_factor
        )
        self._max_tracked_hosts = pick(
            max_tracked_hosts, cfg.spike_max_tracked_hosts
        )
        self._cleanup_interval = pick(
            cleanup_interval_packets, cfg.spike_cleanup_interval_packets
        )

        if self._max_tracked_hosts < 1:
            raise ValueError("max_tracked_hosts must be at least 1")

        # Global scope: one tracker for the whole link.
        self._global = _BucketTracker()
        # Per-host scope: source IP -> tracker, LRU-ordered for the cap.
        self._hosts: collections.OrderedDict[str, _BucketTracker] = (
            collections.OrderedDict()
        )
        self._since_sweep = 0
        # Kept for backward-compatible introspection in tests/tools that
        # read the old attribute names.
        self._consecutive_spikes = 0

    # -- backward-compatible views onto the global tracker ---------------
    # (Older tests/tools referenced rule._buckets etc.; expose them as
    # properties delegating to the global tracker instead of duplicating
    # state, which would be a bug factory.)

    @property
    def _buckets(self):  # noqa: D102 - see note above
        return self._global.buckets

    @_buckets.setter
    def _buckets(self, value):
        self._global.buckets = value

    def reset(self) -> None:
        """Forget all buckets and spike streaks (new capture session)."""

        self._global = _BucketTracker()
        self._hosts.clear()
        self._since_sweep = 0
        self._consecutive_spikes = 0

    def check(self, packet) -> list[Alert]:
        """Count ``packet`` in both scopes; return any spike alerts.

        Returns a *list* (possibly empty, possibly two alerts when a global
        and a per-host spike finish in the same second).  The engine accepts
        lists from rules; older single-alert rules still work.
        """

        timestamp = packet_timestamp(packet)
        second = int(timestamp)
        alerts: list[Alert] = []

        self._since_sweep += 1
        if self._cleanup_interval > 0 and self._since_sweep >= self._cleanup_interval:
            self._since_sweep = 0
            self._sweep_idle_hosts(timestamp)

        # Identify the sender up front: at a global second boundary we must
        # close *other* hosts' finished seconds too (see _close_stale_hosts).
        source_ip = str(packet[IP].src) if packet.haslayer(IP) else None

        if (
            self._global.current_second is not None
            and second != self._global.current_second
        ):
            alerts.extend(self._close_stale_hosts(second, excluding=source_ip))

        # --- Global scope -------------------------------------------------
        completed = self._global.add(second)
        if completed is not None:
            alert = self._evaluate(
                self._global,
                completed,
                min_baseline=self.min_baseline_seconds,
                factor=float(self.spike_factor),
                min_pps=float(self.min_spike_pps),
                scope="global",
                source_ip=None,
            )
            self._consecutive_spikes = self._global.consecutive_spikes
            if alert is not None:
                alerts.append(alert)

        # --- Per-host scope ----------------------------------------------
        if source_ip is not None:
            tracker = self._hosts.get(source_ip)
            if tracker is None:
                tracker = _BucketTracker()
                self._hosts[source_ip] = tracker
                # Memory bound: evict least-recently-seen hosts (front).
                while len(self._hosts) > self._max_tracked_hosts:
                    self._hosts.popitem(last=False)
            else:
                self._hosts.move_to_end(source_ip)
            tracker.last_seen = timestamp

            completed = tracker.add(second)
            if completed is not None:
                alert = self._evaluate(
                    tracker,
                    completed,
                    min_baseline=self.per_host_min_baseline_seconds,
                    factor=float(self.per_host_spike_factor),
                    min_pps=float(self.per_host_min_pps),
                    scope="host",
                    source_ip=source_ip,
                )
                if alert is not None:
                    alerts.append(alert)

        return alerts

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _close_stale_hosts(self, second: int, excluding: str | None) -> list[Alert]:
        """Evaluate host seconds that ended with the previous global second.

        A host's own bucket normally rotates when that host next sends.  But
        a host that spikes for one second and then goes silent would never
        rotate -- and never be judged.  So whenever any packet crosses a
        global second boundary, every *other* host whose current bucket
        belongs to an earlier second is finished and evaluated here.  This
        costs O(tracked hosts) once per second (bounded by the host cap),
        not per packet.
        """

        alerts: list[Alert] = []
        for ip, tracker in list(self._hosts.items()):
            if ip == excluding:
                continue  # the current sender's tracker rotates via add()
            if tracker.current_second is None or tracker.current_second >= second:
                continue
            completed = tracker.finish()
            if completed is None:
                continue
            alert = self._evaluate(
                tracker,
                completed,
                min_baseline=self.per_host_min_baseline_seconds,
                factor=float(self.per_host_spike_factor),
                min_pps=float(self.per_host_min_pps),
                scope="host",
                source_ip=ip,
            )
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _sweep_idle_hosts(self, now: float) -> None:
        """Forget hosts silent for longer than the baseline window.

        Such a host's buckets are all expired, so its baseline would be
        rebuilt from scratch on return anyway -- forgetting it now only
        saves memory, never accuracy.  Sweeping every N packets amortises
        the scan cost.
        """

        cutoff = now - self.baseline_window_seconds
        idle = [
            ip for ip, tracker in self._hosts.items() if tracker.last_seen < cutoff
        ]
        for ip in idle:
            del self._hosts[ip]

    def _evaluate(
        self,
        tracker: _BucketTracker,
        completed: tuple[int, int],
        *,
        min_baseline: int,
        factor: float,
        min_pps: float,
        scope: str,
        source_ip: str | None,
    ) -> Alert | None:
        """Compare one finished second against its tracker's baseline."""

        second, count = completed

        # Baseline = median of the *previous* completed seconds still in
        # the window.  The candidate second itself is excluded, and the
        # median (rather than the mean) keeps earlier spike seconds from
        # inflating the baseline and masking a sustained attack.
        cutoff = second - self.baseline_window_seconds
        while tracker.buckets and tracker.buckets[0][0] < cutoff:
            tracker.buckets.popleft()
        baseline_buckets = [c for _sec, c in tracker.buckets]
        baseline_pps = _median(baseline_buckets) if baseline_buckets else 0.0

        # The candidate becomes part of the baseline for future seconds,
        # whatever the verdict -- history should reflect reality.  (The
        # median keeps a few spike seconds from bending it.)
        tracker.buckets.append((second, count))

        if len(baseline_buckets) < min_baseline:
            # Not enough reference data yet: stay silent rather than guess.
            tracker.consecutive_spikes = 0
            return None

        threshold = max(factor * baseline_pps, min_pps)
        if count < threshold:
            tracker.consecutive_spikes = 0
            return None

        # --- This second is a spike -------------------------------------
        tracker.consecutive_spikes += 1
        if tracker.consecutive_spikes >= self.confirmed_after_consecutive:
            severity = Severity.HIGH
            status = DetectionStatus.CONFIRMED
        else:
            severity = Severity.MEDIUM
            status = DetectionStatus.SUSPICIOUS

        who = f"host {source_ip}" if scope == "host" else "link"
        return Alert(
            id=0,  # Assigned by AlertManager when stored.
            threat_type=ThreatType.TRAFFIC_SPIKE,
            severity=severity,
            status=status,
            # Global spikes have no single source; host spikes name theirs.
            source_ip=source_ip,
            destination_ip=None,
            timestamp=float(second),
            description=(
                f"Traffic spike ({scope} scope, {who}): {count} packets in "
                f"one second versus a baseline median of {baseline_pps:.1f} "
                f"pps ({tracker.consecutive_spikes} consecutive spiking "
                f"second(s))"
            ),
            evidence={
                "scope": scope,
                "packets_per_second": count,
                "baseline_pps": round(baseline_pps, 3),
                "spike_factor": factor,
                "consecutive_spikes": tracker.consecutive_spikes,
                "baseline_seconds": len(baseline_buckets),
            },
        )
