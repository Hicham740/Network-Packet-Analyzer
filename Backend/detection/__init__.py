"""Rule-based network threat detection for the Packet Analyzer.

Public entry points:

* :class:`DetectionEngine` -- runs all rules and stores alerts.
* :class:`AlertManager` -- bounded, deduplicating alert storage.
* :class:`Alert`, :class:`ThreatType`, :class:`Severity`,
  :class:`DetectionStatus` -- the shared alert data model.
* The four rule classes, for tests and threshold tuning.
"""

from detection.alert_manager import AlertManager
from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.detection_engine import DetectionEngine
from detection.models import (
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
)
from detection.rules import (
    ArpSpoofingRule,
    PortScanRule,
    SynFloodRule,
    TrafficSpikeRule,
)

__all__ = [
    "Alert",
    "AlertManager",
    "ArpSpoofingRule",
    "DEFAULT_CONFIG",
    "DetectionConfig",
    "DetectionEngine",
    "DetectionStatus",
    "PortScanRule",
    "Severity",
    "SynFloodRule",
    "ThreatType",
    "TrafficSpikeRule",
]
