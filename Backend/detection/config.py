"""Central configuration for the detection engine.

Every threshold and time window that used to be a magic number inside a
rule now lives here, in one place.  To tune detection on your network,
edit the defaults below and restart the backend -- no rule code changes
needed.

Why centralise?
----------------
Thresholds are *policy*, not logic.  The port-scan rule's algorithm ("count
distinct ports per pair in a sliding window") never changes when you move
the suspicious line from 10 ports to 15; only this file does.  Keeping
policy separate from mechanism also makes tests honest: they pass a small
``DetectionConfig`` with tiny thresholds instead of editing rule code.

How rules consume this
----------------------
Each rule accepts an optional ``config=`` argument, and individual
constructor parameters still override single values (handy in tests).
``DetectionEngine(config=...)`` builds the default rule set and the
:class:`~detection.alert_manager.AlertManager` from one config object.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    """All detection thresholds and limits, with production defaults.

    ``frozen=True`` prevents accidental runtime mutation of the shared
    defaults; create a modified copy with ``dataclasses.replace`` instead.

    Memory-related limits (``*_max_tracked_*``, ``*_cleanup_interval_*``) are
    explained in the memory-management notes of each rule.  In short: every
    rule remembers only a bounded number of hosts/services, and idle entries
    are swept periodically, so a week-long capture uses the same memory as a
    one-minute one.
    """

    # ------------------------------------------------------------------
    # Port scan (rules/port_scan.py)
    # ------------------------------------------------------------------

    # Sliding window: only probes inside the last 10 seconds are counted.
    # Ten seconds is long enough to catch a fast nmap-style SYN sweep, short
    # enough that an afternoon of browsing never accumulates into an alert.
    port_scan_window_seconds: float = 10.0
    # 10 distinct ports on one victim in 10s is unusual for a normal client
    # (browsers talk to 80/443, DNS to 53), but a couple of health-checkers
    # or a misconfigured agent can do this legitimately -> "suspicious".
    port_scan_suspicious_ports: int = 10
    # 25 distinct ports is essentially never accidental -> "confirmed".
    # At 50 distinct ports the rule escalates severity to CRITICAL.
    port_scan_confirmed_ports: int = 25
    # Memory bound: at most this many (source, destination) pairs are
    # tracked at once; the least-recently-seen pair is evicted first.  Far
    # above any realistic LAN host count, so eviction should never trigger
    # in practice -- it exists so hostile/random traffic cannot grow memory.
    port_scan_max_tracked_pairs: int = 4096
    # Every N counted probes, expired pairs are swept from memory.
    port_scan_cleanup_interval_packets: int = 512

    # ------------------------------------------------------------------
    # SYN flood (rules/syn_flood.py)
    # ------------------------------------------------------------------

    # Half-open handshakes expire after 10s, mirroring typical server
    # SYN-timeout behaviour: older SYNs no longer describe current load.
    syn_flood_window_seconds: float = 10.0
    # 100 uncompleted handshakes to one service in 10s can be a genuine
    # flash crowd (e.g. a popular page going viral) -> "suspicious" only.
    syn_flood_suspicious_pending: int = 100
    # 500 pending exceeds what a modest server's backlog can absorb and far
    # exceeds normal handshake churn -> "confirmed" (CRITICAL at 1000).
    syn_flood_confirmed_pending: int = 500
    # Memory bound: at most this many victim services tracked at once.
    syn_flood_max_tracked_services: int = 1024
    syn_flood_cleanup_interval_packets: int = 512

    # ------------------------------------------------------------------
    # ARP spoofing (rules/arp_spoofing.py)
    # ------------------------------------------------------------------

    # Conflicting MAC claims for the same IP within this window are counted
    # together; older conflicts expire.  Five minutes distinguishes a
    # one-off announcement glitch from a sustained poisoning attempt.
    arp_conflict_window_seconds: float = 300.0
    # This many conflicts inside the window -> "confirmed" instead of the
    # default "suspicious".  One conflict alone is never confirmation,
    # because legitimate NIC/gateway changes also produce exactly one.
    arp_confirmed_conflicts: int = 3
    # Legitimate-change handling: if the original MAC has been completely
    # silent for this long while one new MAC keeps claiming the IP, the
    # engine re-baselines to the new MAC (device replaced/moved) instead of
    # escalating forever.  Five minutes of total silence from the old owner
    # is strong evidence it is gone; an active spoof victim keeps answering
    # ARP, so the baseline is never surrendered in that case.
    arp_rebaseline_quiet_seconds: float = 300.0
    # Memory bound: at most this many IP baselines are remembered (LRU).
    # Evicting a baseline only means its IP is re-learned on next sight.
    arp_max_tracked_ips: int = 8192

    # ------------------------------------------------------------------
    # Traffic spikes, global (rules/traffic_spike.py)
    # ------------------------------------------------------------------

    # Baseline = median packets/second over the previous 60 seconds.
    traffic_spike_baseline_window_seconds: int = 60
    # No judgement before 10 seconds of history exist.  The start of a
    # capture is the worst possible moment to guess what "normal" is.
    traffic_spike_min_baseline_seconds: int = 10
    # A second must beat 3x the baseline median to count as a spike.
    traffic_spike_factor: float = 3.0
    # Absolute floor: below 50 pps a "spike" (e.g. 2 -> 7 pps on a quiet LAN)
    # is noise, not an incident, whatever the ratio.
    traffic_spike_min_pps: int = 50
    # One spiking second is "suspicious"; three in a row is "confirmed".
    # This stops single software-update bursts from paging anyone.
    traffic_spike_confirmed_after_consecutive: int = 3

    # ------------------------------------------------------------------
    # Traffic spikes, per host (same rule, per-source-IP scope)
    # ------------------------------------------------------------------

    # Per-host baselines need less history: a single host's habits are more
    # stable than the whole link's, so 10 seconds is enough here too, but
    # the absolute floor is lower because one host matters at lower rates.
    per_host_spike_min_baseline_seconds: int = 10
    # A single host above 25 pps *and* 3x its own median is worth a look:
    # one infected laptop can exfiltrate or scan at rates invisible in the
    # global aggregate.
    per_host_spike_min_pps: int = 25
    per_host_spike_factor: float = 3.0
    # Memory bound: at most this many source IPs get per-host buckets.
    spike_max_tracked_hosts: int = 1024
    spike_cleanup_interval_packets: int = 512

    # ------------------------------------------------------------------
    # Alert storage / deduplication (alert_manager.py)
    # ------------------------------------------------------------------

    # Newest alerts are kept; older ones are evicted beyond this cap so an
    # alert flood cannot exhaust memory.
    alert_max_stored: int = 1000
    # Same (type, source, destination) re-alerts are suppressed for 60s --
    # unless severity escalates, which always gets through immediately.
    alert_cooldown_seconds: float = 60.0
    # Memory bound for the deduplication memory itself: expired entries are
    # pruned first, then the oldest, once this many keys are remembered.
    alert_max_dedup_entries: int = 4096


# The single production configuration.  CaptureManager builds its engine
# from this object; tests construct their own with dataclasses.replace().
DEFAULT_CONFIG = DetectionConfig()
