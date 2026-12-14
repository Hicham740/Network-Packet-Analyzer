"""Tests for the traffic-spike rule (see detection/rules/traffic_spike.py).

Reminder about the bucket design: a second is only *evaluated* when the
first packet of the next second arrives, because only then is it complete.
The tests therefore always add one "closing" packet in a following second.
"""

from detection.models import DetectionStatus, Severity, ThreatType
from detection.rules.traffic_spike import TrafficSpikeRule

from packet_builders import feed, packets_in_second, udp_packet

EPOCH = 1_700_000_000


def make_rule() -> TrafficSpikeRule:
    return TrafficSpikeRule(
        baseline_window_seconds=60,
        min_baseline_seconds=5,
        spike_factor=3.0,
        min_spike_pps=10,
        confirmed_after_consecutive=3,
    )


def feed_seconds(rule, plan):
    """Feed ``plan`` = [(second_offset, packets_per_second), ...] and collect."""

    packets = []
    for offset, count in plan:
        packets.extend(packets_in_second(EPOCH + offset, count))
    return feed(rule, packets)


def test_steady_traffic_is_not_flagged():
    rule = make_rule()
    plan = [(sec, 2) for sec in range(15)]
    assert feed_seconds(rule, plan) == []


def test_no_alert_before_baseline_exists():
    """A huge first second is meaningless without history to compare with."""

    rule = make_rule()
    # First-ever second has 100 packets, then a closing packet.
    alerts = feed_seconds(rule, [(0, 100), (1, 1)])
    assert alerts == []


def test_single_spike_is_suspicious():
    rule = make_rule()
    plan = [(sec, 2) for sec in range(5)]  # baseline: 5 seconds at 2 pps
    plan += [(5, 20), (6, 1)]  # 20 pps spike, closed by one packet in sec 6
    alerts = feed_seconds(rule, plan)

    spikes = [a for a in alerts if a.threat_type == ThreatType.TRAFFIC_SPIKE]
    assert spikes, "expected a traffic-spike alert"
    alert = spikes[-1]
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.evidence["packets_per_second"] == 20
    assert alert.evidence["baseline_pps"] == 2
    # A spike describes the whole link, not one host.
    assert alert.source_ip is None and alert.destination_ip is None


def test_sustained_spike_becomes_confirmed():
    rule = make_rule()
    plan = [(sec, 2) for sec in range(5)]
    plan += [(5, 20), (6, 20), (7, 20), (8, 1)]  # three spiking seconds
    alerts = feed_seconds(rule, plan)

    confirmed = [a for a in alerts if a.status == DetectionStatus.CONFIRMED]
    assert confirmed, "three consecutive spike seconds should be confirmed"
    assert confirmed[-1].severity == Severity.HIGH
    assert confirmed[-1].evidence["consecutive_spikes"] == 3


def test_small_absolute_increase_is_not_a_spike():
    """2 -> 7 pps is 3.5x the baseline but below the absolute floor: silent."""

    rule = make_rule()
    plan = [(sec, 2) for sec in range(5)]
    plan += [(5, 7), (6, 1)]
    assert feed_seconds(rule, plan) == []


def test_reset_clears_history():
    rule = make_rule()
    feed_seconds(rule, [(sec, 2) for sec in range(5)] + [(5, 20), (6, 1)])
    rule.reset()
    # After reset there is no baseline again, so even a burst stays silent.
    assert feed_seconds(rule, [(100, 100), (101, 1)]) == []
