"""Tests for AlertManager, DetectionEngine orchestration, and the REST API.

The rule-level behaviour is covered in the per-rule test files.  Here we
verify the pieces that connect rules to the rest of the system:

* alert storage / lookup / clearing,
* deduplication with cooldown and severity escalation,
* a normal-traffic mix that the full engine must not flag,
* the ``/api/alerts`` endpoints (list, filters, get-by-id, clear, 404/400).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from detection.alert_manager import AlertManager  # noqa: E402
from detection.detection_engine import DetectionEngine  # noqa: E402
from detection.models import (  # noqa: E402
    Alert,
    DetectionStatus,
    Severity,
    ThreatType,
)
from detection.rules.port_scan import PortScanRule  # noqa: E402

from packet_builders import arp_packet, feed, tcp_packet, udp_packet  # noqa: E402


def make_alert(
    threat_type=ThreatType.PORT_SCAN,
    severity=Severity.MEDIUM,
    status=DetectionStatus.SUSPICIOUS,
    source_ip="10.0.0.1",
    destination_ip="10.0.0.2",
    timestamp=1000.0,
):
    return Alert(
        id=0,
        threat_type=threat_type,
        severity=severity,
        status=status,
        source_ip=source_ip,
        destination_ip=destination_ip,
        timestamp=timestamp,
        description="test alert",
        evidence={"test": True},
    )


# ---------------------------------------------------------------------------
# AlertManager
# ---------------------------------------------------------------------------


def test_alert_manager_assigns_sequential_ids_and_looks_up():
    manager = AlertManager()
    first = manager.add(make_alert(timestamp=1000.0))
    second = manager.add(
        make_alert(source_ip="10.0.0.9", timestamp=1001.0)
    )

    assert first.id == 1 and second.id == 2
    assert manager.get_alert(1) is first
    assert manager.get_alert(999) is None
    assert len(manager) == 2


def test_alert_manager_suppresses_duplicates_inside_cooldown():
    manager = AlertManager(cooldown_seconds=60.0)
    assert manager.add(make_alert(timestamp=1000.0)) is not None
    # Same key, same severity, 10s later: suppressed.
    assert manager.add(make_alert(timestamp=1010.0)) is None
    # After the cooldown expires the same incident may alert again.
    assert manager.add(make_alert(timestamp=1070.0)) is not None


def test_alert_manager_allows_severity_escalation_inside_cooldown():
    manager = AlertManager(cooldown_seconds=60.0)
    manager.add(make_alert(severity=Severity.MEDIUM, timestamp=1000.0))
    escalated = manager.add(
        make_alert(severity=Severity.HIGH, timestamp=1005.0)
    )
    assert escalated is not None
    assert escalated.severity == Severity.HIGH


def test_alert_manager_filters_and_clear():
    manager = AlertManager(cooldown_seconds=0)
    manager.add(make_alert(threat_type=ThreatType.PORT_SCAN, timestamp=1000.0))
    manager.add(
        make_alert(
            threat_type=ThreatType.ARP_SPOOFING,
            severity=Severity.HIGH,
            status=DetectionStatus.CONFIRMED,
            timestamp=1001.0,
        )
    )

    assert [a.threat_type for a in manager.get_alerts()] == [
        ThreatType.ARP_SPOOFING,  # newest first
        ThreatType.PORT_SCAN,
    ]
    assert len(manager.get_alerts(threat_type=ThreatType.PORT_SCAN)) == 1
    assert len(manager.get_alerts(severity=Severity.HIGH)) == 1
    assert len(manager.get_alerts(status=DetectionStatus.CONFIRMED)) == 1

    assert manager.clear() == 2
    assert len(manager) == 0
    assert manager.get_alerts() == []
    # Ids restart at 1 after a clear (session-local convention).
    assert manager.add(make_alert(timestamp=2000.0)).id == 1


def test_alert_manager_enforces_capacity_cap():
    """A flood of alerts must not grow storage without bound."""

    manager = AlertManager(max_alerts=3, cooldown_seconds=0)
    for i in range(5):
        manager.add(make_alert(source_ip=f"10.0.0.{i}", timestamp=float(i)))
    assert len(manager) == 3
    assert manager.get_alert(1) is None  # evicted oldest alerts
    assert manager.get_alert(5) is not None


# ---------------------------------------------------------------------------
# DetectionEngine orchestration
# ---------------------------------------------------------------------------


def test_engine_normal_traffic_mix_produces_no_alerts():
    """Realistic benign mix through the *default* engine: expect silence.

    This is the false-positive guard: a web flow with a completed handshake,
    a DNS query, one consistent ARP mapping and steady low-rate UDP traffic.
    """

    engine = DetectionEngine()
    packets = [
        tcp_packet(sport=51000, dport=443, flags="S", ts=1000.0),
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=51000, flags="SA", ts=1000.05),
        tcp_packet(sport=51000, dport=443, flags="A", ts=1000.1),
        tcp_packet(sport=51000, dport=443, flags="PA", ts=1000.2),
        udp_packet(sport=53000, dport=53, ts=1000.3),
        arp_packet(psrc="10.0.0.254", hwsrc="02:00:00:00:00:01", ts=1000.4),
        arp_packet(psrc="10.0.0.254", hwsrc="02:00:00:00:00:01", ts=1000.5),
    ]
    # A few low-rate seconds of background traffic for the spike baseline.
    packets += [udp_packet(ts=1001.0 + i * 0.5) for i in range(6)]

    assert feed(engine, packets) == []
    assert engine.get_alerts() == []


def test_engine_emits_once_per_incident_with_default_cooldown():
    """A scan crossing its threshold emits far fewer alerts than packets."""

    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=60.0),
        rules=[
            PortScanRule(
                window_seconds=10.0,
                suspicious_distinct_ports=5,
                confirmed_distinct_ports=10,
            )
        ],
    )
    packets = [tcp_packet(dport=1000 + i, ts=1000.0 + i * 0.1) for i in range(12)]
    emitted = feed(engine, packets)

    # 12 probes but only the threshold crossings (suspicious at 5 distinct
    # ports, confirmed escalation at 10) are stored.
    assert [a.severity for a in emitted] == [Severity.MEDIUM, Severity.HIGH]
    assert len(engine.get_alerts()) == 2


def test_engine_survives_a_broken_rule():
    """Detection must never take capture down: see DetectionEngine.process."""

    class BrokenRule:
        def check(self, packet):  # noqa: D102 - intentionally broken
            raise RuntimeError("boom")

        def reset(self):
            pass

    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        rules=[BrokenRule()],
    )
    # No exception escapes; the result is simply "no alerts".
    assert engine.process(tcp_packet()) == []


def test_engine_reset_clears_alerts_and_rule_state():
    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        rules=[
            PortScanRule(
                window_seconds=10.0,
                suspicious_distinct_ports=2,
                confirmed_distinct_ports=4,
            )
        ],
    )
    feed(engine, [tcp_packet(dport=1000 + i, ts=1000.0 + i) for i in range(2)])
    assert len(engine.get_alerts()) == 1

    engine.reset()
    assert engine.get_alerts() == []
    # Rule memory is gone too: two *new* ports are needed to alert again.
    assert feed(engine, [tcp_packet(dport=2000, ts=2000.0)]) == []


# ---------------------------------------------------------------------------
# REST API
# ---------------------------------------------------------------------------


@pytest.fixture()
def api_client():
    """TestClient with a clean alert store, restored empty afterwards."""

    from app import app
    from fastapi.testclient import TestClient
    from services.capture_manager import capture_manager

    capture_manager.clear_alerts()
    with TestClient(app) as client:
        yield client
    capture_manager.clear_alerts()


def seed_alerts() -> None:
    """Feed packets into the *real* capture manager's engine.

    This exercises the same path live capture uses (manager -> engine ->
    alert manager), minus the sniffer itself.
    """

    from services.capture_manager import capture_manager

    engine = capture_manager._detection_engine  # test-only access, on purpose
    # 30 distinct ports crosses both default thresholds (10 suspicious,
    # 25 confirmed), so the API tests can filter by status=confirmed.
    packets = [tcp_packet(dport=3000 + i, ts=1000.0 + i * 0.05) for i in range(30)]
    for packet in packets:
        engine.process(packet)


def test_alerts_api_list_get_and_clear(api_client):
    seed_alerts()

    listed = api_client.get("/api/alerts").json()
    assert listed["count"] >= 1
    first = listed["alerts"][0]
    assert first["threat_type"] == "port_scan"
    assert first["source_ip"] == "10.0.0.1"
    assert first["destination_ip"] == "10.0.0.2"
    assert first["evidence"]["distinct_ports"] >= 10

    fetched = api_client.get(f"/api/alerts/{first['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == first["id"]

    assert api_client.get("/api/alerts/99999").status_code == 404

    cleared = api_client.delete("/api/alerts").json()
    assert cleared["status"] == "cleared"
    assert cleared["cleared"] >= 1
    assert api_client.get("/api/alerts").json() == {"alerts": [], "count": 0}


def test_alerts_api_filters(api_client):
    seed_alerts()

    confirmed = api_client.get("/api/alerts?status=confirmed").json()
    assert confirmed["count"] >= 1
    assert all(a["status"] == "confirmed" for a in confirmed["alerts"])

    other_type = api_client.get("/api/alerts?threat_type=arp_spoofing").json()
    assert other_type["count"] == 0

    bad = api_client.get("/api/alerts?threat_type=nonsense")
    assert bad.status_code == 400
