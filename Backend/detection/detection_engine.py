"""Rule-based threat-detection engine for the Network Packet Analyzer.

The engine sits *behind* the existing capture pipeline: Scapy (or dumpcap)
delivers each accepted packet to ``CaptureManager._handle_packet``, which
hands the very same packet object to :meth:`DetectionEngine.process`.

Design rules for this layer:

* **Never break capture.**  Detection is advisory.  Each rule runs inside
  its own ``try`` block, so a bug in one rule can never drop packets or stop
  the capture session -- the failure is logged and the packet continues its
  normal path.
* **Cheap, bounded work per packet.**  Rules only maintain counters and
  sliding windows in memory.  There is no disk or network I/O in the hot
  path, which is what "analyse in real time without blocking or dropping
  packets" requires in practice.
* **Stay separate from the analyzer.**  Rules read Scapy layers directly
  (``packet.haslayer(IP)`` etc.) instead of reusing analyzer modules, so
  detection can evolve -- for example with different thresholds -- without
  risking changes to the CLI analyzer's behaviour.
"""

from __future__ import annotations

import logging

from detection.alert_manager import AlertManager
from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.models import Alert, DetectionStatus, Severity, ThreatType
from detection.rules.arp_spoofing import ArpSpoofingRule
from detection.rules.port_scan import PortScanRule
from detection.rules.syn_flood import SynFloodRule
from detection.rules.traffic_spike import TrafficSpikeRule

logger = logging.getLogger(__name__)


class DetectionEngine:
    """Run every rule against each packet and store the resulting alerts.

    Parameters
    ----------
    config:
        Single source of thresholds/limits (see ``detection/config.py``).
        Used to build the default rules and the default alert manager.
        Ignored for any explicitly injected ``rules``/``alert_manager``.
    alert_manager:
        Storage/deduplication layer.  A fresh :class:`AlertManager` is
        created when none is supplied.  Injecting one makes unit tests easy:
        they can use a zero cooldown to observe every candidate alert.
    rules:
        Ordered rule instances.  Defaults to the four built-in rules.
        Injecting custom rules (with test-friendly thresholds) is the main
        reason tests do not need to send hundreds of packets.
    """

    def __init__(
        self,
        alert_manager: AlertManager | None = None,
        rules: list | None = None,
        *,
        config: DetectionConfig | None = None,
        ml_detector=None,
    ) -> None:
        self.config = config or DEFAULT_CONFIG
        if alert_manager is not None:
            self.alert_manager = alert_manager
        else:
            # Wire the manager's memory/cooldown limits from the same
            # config object as the rules, so there is exactly one place
            # to tune the whole engine.
            self.alert_manager = AlertManager(
                max_alerts=self.config.alert_max_stored,
                cooldown_seconds=self.config.alert_cooldown_seconds,
                max_dedup_entries=self.config.alert_max_dedup_entries,
            )
        self.rules = rules if rules is not None else self._default_rules(self.config)

        # Optional ML anomaly detector, constructed only when explicitly
        # injected or enabled in config.  Construction failures (missing
        # model/sklearn) must never break the rule engine -- they degrade
        # to "ML silent", logged once at startup.
        if ml_detector is not None:
            self.ml_detector = ml_detector
        elif self.config.ml_enabled:
            try:
                from detection.ml.detector import MLAnomalyDetector

                self.ml_detector = MLAnomalyDetector(self.config)
            except Exception:  # pragma: no cover - defensive by design
                logger.exception("ML detector unavailable; continuing with rules only")
                self.ml_detector = None
        else:
            self.ml_detector = None

    @staticmethod
    def _default_rules(config: DetectionConfig) -> list:
        """Build the production rule set from ``config`` thresholds."""

        return [
            PortScanRule(config=config),
            SynFloodRule(config=config),
            ArpSpoofingRule(config=config),
            TrafficSpikeRule(config=config),
        ]

    # ------------------------------------------------------------------
    # Hot path (called from the capture thread for every accepted packet)
    # ------------------------------------------------------------------

    def process(self, packet) -> list[Alert]:
        """Run all rules over ``packet`` and return newly emitted alerts.

        Alerts suppressed by the manager's deduplication are *not* included
        in the returned list, so callers can trust that every returned alert
        was actually stored.  Rule exceptions are logged and swallowed --
        detection must never interrupt packet handling.
        """

        emitted: list[Alert] = []
        for rule in self.rules:
            try:
                candidate = rule.check(packet)
            except Exception:  # pragma: no cover - defensive by design
                logger.exception(
                    "Detection rule %s failed; continuing capture",
                    type(rule).__name__,
                )
                continue

            if candidate is None:
                continue

            # Rules normally return one Alert or None.  The traffic-spike
            # rule returns a *list* because one packet can finish both a
            # global and a per-host second at once.  Normalise here so the
            # rest of the engine only ever deals with single alerts.
            candidates = candidate if isinstance(candidate, list) else [candidate]
            for item in candidates:
                stored = self.alert_manager.add(item)
                if stored is not None:
                    emitted.append(stored)

        # ML anomaly detector (optional, alongside -- never instead of --
        # the rules).  It aggregates by window internally, so most packets
        # return None instantly; prediction happens once per window.  Same
        # failure isolation as the rules: ML trouble must never stop capture.
        if self.ml_detector is not None:
            try:
                candidate = self.ml_detector.check(packet)
            except Exception:  # pragma: no cover - defensive by design
                logger.exception("ML anomaly detector failed; continuing capture")
                candidate = None
            if candidate is not None:
                candidates = candidate if isinstance(candidate, list) else [candidate]
                for item in candidates:
                    stored = self.alert_manager.add(item)
                    if stored is not None:
                        emitted.append(stored)

        return emitted

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------

    def reset(self) -> None:
        """Clear rule state *and* stored alerts (new capture session)."""

        for rule in self.rules:
            rule.reset()
        if self.ml_detector is not None:
            self.ml_detector.reset()
        self.alert_manager.clear()

    # ------------------------------------------------------------------
    # Queries (called from the API thread)
    # ------------------------------------------------------------------

    def get_alerts(
        self,
        limit: int = 100,
        severity: Severity | None = None,
        threat_type: ThreatType | None = None,
        status: DetectionStatus | None = None,
    ) -> list[Alert]:
        """Return stored alerts (newest first) via the alert manager."""

        return self.alert_manager.get_alerts(
            limit=limit,
            severity=severity,
            threat_type=threat_type,
            status=status,
        )

    def get_alert(self, alert_id: int) -> Alert | None:
        """Return one stored alert by id, or ``None`` if unknown."""

        return self.alert_manager.get_alert(alert_id)

    def clear_alerts(self) -> int:
        """Delete all stored alerts; returns how many were removed."""

        return self.alert_manager.clear()
