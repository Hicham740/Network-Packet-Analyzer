"""Shared data model for detection alerts.

An *alert* is the structured result produced by a detection rule.  Keeping
the shape in one small module means every rule, the alert manager, the REST
API and (later) the frontend all agree on the same fields.

Cybersecurity note
------------------
A detection rule does not *prove* an attack happened.  It observes behaviour
that matches a known attack pattern and records how confident we are:

* ``suspicious`` -- behaviour is unusual and worth investigating, but a
  legitimate explanation may exist (a vulnerability scan by the IT team, a
  flash crowd of real users, ...).
* ``confirmed`` -- enough independent evidence accumulated that the pattern
  is very unlikely to be accidental.

This distinction matters operationally: suspicious alerts can be reviewed
during daytime, while confirmed alerts should page someone immediately.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ThreatType(str, Enum):
    """The kind of threat a rule detected.

    Values are stable strings so they can be stored in JSON and used as API
    query parameters without depending on Python ``Enum`` internals.
    """

    PORT_SCAN = "port_scan"
    SYN_FLOOD = "syn_flood"
    ARP_SPOOFING = "arp_spoofing"
    TRAFFIC_SPIKE = "traffic_spike"
    # Added by the ML extension: "traffic in this window did not look like
    # the learned normal".  Deliberately generic -- an anomaly is not
    # identified as any specific attack above.
    ML_ANOMALY = "ml_anomaly"
    # Supervised classifier verdict on a completed flow (predicted attack
    # category in the alert evidence; category lives in evidence, and the
    # threat_type stays generic so rule/IF/classifier alerts never blur).
    ML_CLASSIFICATION = "ml_classification"


class Severity(str, Enum):
    """How serious an alert is, from ``low`` to ``critical``.

    Severity is intentionally separate from ``DetectionStatus``: a rule can
    be *confirmed* about a low-severity event (for example a slow scan), or
    merely *suspicious* about something critical looking.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric ordering used for deduplication/escalation decisions.

        ``low`` is 0 and ``critical`` is 3, so ``a.rank > b.rank`` means
        "a is more severe than b".  We need this because plain string
        comparison would order alphabetically, which is meaningless here.
        """

        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class DetectionStatus(str, Enum):
    """How certain the engine is that the behaviour is malicious."""

    SUSPICIOUS = "suspicious"
    CONFIRMED = "confirmed"


@dataclass
class Alert:
    """One detection finding.

    ``id`` is assigned by :class:`~detection.alert_manager.AlertManager`
    when the alert is stored (rules create alerts with ``id=0``).  Sequential
    ids make alerts easy to reference from the API (``GET /api/alerts/7``).

    ``evidence`` holds the measurements behind the decision (for example how
    many distinct ports were probed).  Keeping the evidence with the alert is
    important for learning and auditing: you can see *why* the rule fired,
    not just that it fired.
    """

    id: int
    threat_type: ThreatType
    severity: Severity
    status: DetectionStatus
    source_ip: str | None
    destination_ip: str | None
    timestamp: float  # seconds since the Unix epoch, like packet.time
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable copy for the REST API.

        Enums are converted to their string values and the evidence dict is
        copied so callers cannot accidentally mutate the stored alert.
        """

        return {
            "id": self.id,
            "threat_type": self.threat_type.value,
            "severity": self.severity.value,
            "status": self.status.value,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "timestamp": self.timestamp,
            "description": self.description,
            "evidence": dict(self.evidence),
        }


def packet_timestamp(packet: Any) -> float:
    """Return a packet's capture time as a plain ``float``.

    Scapy stores ``packet.time`` as a decimal type.  Converting once, here,
    keeps all the sliding-window arithmetic in the rules simple and avoids
    surprises when a synthetic/test packet has no meaningful timestamp.
    """

    try:
        return float(packet.time)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return time.time()
