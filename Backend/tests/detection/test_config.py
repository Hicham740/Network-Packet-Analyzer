"""Tests that detection thresholds really come from DetectionConfig.

These tests pin down the resolution order every rule promises:

    explicit constructor value  >  supplied config  >  production defaults

If that order ever flips, tuning ``config.py`` would silently stop working,
which is exactly the kind of bug these tests exist to catch.
"""

from dataclasses import replace

import pytest

from detection.config import DEFAULT_CONFIG, DetectionConfig
from detection.detection_engine import DetectionEngine
from detection.alert_manager import AlertManager
from detection.models import DetectionStatus, Severity
from detection.rules.port_scan import PortScanRule
from detection.rules.traffic_spike import TrafficSpikeRule

from packet_builders import feed, tcp_packet


def test_default_config_matches_documented_production_values():
    """Guard rails: changing a default here must be a conscious decision."""

    assert DEFAULT_CONFIG.port_scan_suspicious_ports == 10
    assert DEFAULT_CONFIG.port_scan_confirmed_ports == 25
    assert DEFAULT_CONFIG.syn_flood_confirmed_pending == 500
    assert DEFAULT_CONFIG.alert_cooldown_seconds == 60.0
    assert DEFAULT_CONFIG.traffic_spike_factor == 3.0


def test_rule_reads_thresholds_from_config():
    config = DetectionConfig(
        port_scan_suspicious_ports=3,
        port_scan_confirmed_ports=5,
    )
    rule = PortScanRule(config=config)
    assert rule.suspicious_distinct_ports == 3
    assert rule.confirmed_distinct_ports == 5


def test_explicit_parameter_overrides_config():
    config = DetectionConfig(port_scan_suspicious_ports=3)
    rule = PortScanRule(suspicious_distinct_ports=7, config=config)
    assert rule.suspicious_distinct_ports == 7


def test_invalid_threshold_order_is_rejected():
    bad = replace(DEFAULT_CONFIG, port_scan_suspicious_ports=30)  # > confirmed 25
    with pytest.raises(ValueError):
        PortScanRule(config=bad)


def test_engine_builds_rules_and_manager_from_one_config():
    """One config object must drive both the rules and alert storage."""

    config = replace(
        DEFAULT_CONFIG,
        port_scan_suspicious_ports=3,
        port_scan_confirmed_ports=5,
        alert_cooldown_seconds=0.0,  # no suppression: observe every crossing
    )
    engine = DetectionEngine(config=config)

    packets = [tcp_packet(dport=4000 + i, ts=1000.0 + i * 0.1) for i in range(5)]
    alerts = feed(engine, packets)

    assert alerts[0].status == DetectionStatus.SUSPICIOUS
    assert alerts[-1].status == DetectionStatus.CONFIRMED
    assert alerts[-1].severity == Severity.HIGH
    # The manager was built from the same config (cooldown 0 -> both stored).
    assert engine.alert_manager._cooldown_seconds == 0.0
    assert len(engine.get_alerts()) == len(alerts)


def test_injected_alert_manager_is_not_overwritten_by_config():
    manager = AlertManager(cooldown_seconds=123.0)
    engine = DetectionEngine(alert_manager=manager, rules=[])
    assert engine.alert_manager is manager
    assert engine.alert_manager._cooldown_seconds == 123.0


def test_traffic_spike_rule_reads_config():
    config = replace(
        DEFAULT_CONFIG,
        traffic_spike_factor=5.0,
        traffic_spike_min_pps=500,
        per_host_spike_min_pps=9,
    )
    rule = TrafficSpikeRule(config=config)
    assert rule.spike_factor == 5.0
    assert rule.min_spike_pps == 500
    assert rule.per_host_min_pps == 9
