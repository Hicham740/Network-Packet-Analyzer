"""Tests for the ARP-spoofing rule (see detection/rules/arp_spoofing.py)."""

from detection.models import DetectionStatus, Severity, ThreatType
from detection.rules.arp_spoofing import ArpSpoofingRule

from packet_builders import arp_packet, feed, udp_packet

VICTIM_IP = "10.0.0.1"  # address the gateway normally owns
REAL_MAC = "aa:aa:aa:aa:aa:aa"
FAKE_MAC = "bb:bb:bb:bb:bb:bb"


def make_rule() -> ArpSpoofingRule:
    return ArpSpoofingRule(confirmed_conflicts=3)


def test_consistent_mappings_do_not_alert():
    rule = make_rule()
    packets = [arp_packet(psrc=VICTIM_IP, hwsrc=REAL_MAC, ts=1000.0 + i) for i in range(5)]
    assert feed(rule, packets) == []


def test_first_conflicting_mac_is_suspicious():
    rule = make_rule()
    feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=REAL_MAC, ts=1000.0)])

    alerts = feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=FAKE_MAC, ts=1001.0)])

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.threat_type == ThreatType.ARP_SPOOFING
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.source_ip == VICTIM_IP
    assert alert.evidence["known_mac"] == REAL_MAC
    assert alert.evidence["conflicting_mac"] == FAKE_MAC
    assert alert.evidence["conflict_count"] == 1


def test_repeated_conflicts_become_confirmed():
    rule = make_rule()
    feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=REAL_MAC, ts=1000.0)])

    alerts = feed(
        rule,
        [arp_packet(psrc=VICTIM_IP, hwsrc=FAKE_MAC, ts=1001.0 + i) for i in range(3)],
    )

    confirmed = [a for a in alerts if a.status == DetectionStatus.CONFIRMED]
    assert confirmed, "third consecutive conflict should be confirmed"
    assert confirmed[-1].severity == Severity.HIGH
    assert confirmed[-1].evidence["conflict_count"] == 3


def test_original_owner_claims_after_spoof_are_not_flagged():
    """The real owner re-announcing itself is the baseline, not a conflict.

    This pins down the design decision in the rule docstring: the first MAC
    stays trusted, so the victim's own later ARP replies (which match the
    baseline) must not produce alerts.
    """

    rule = make_rule()
    feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=REAL_MAC, ts=1000.0)])
    feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=FAKE_MAC, ts=1001.0)])  # 1 conflict
    assert feed(rule, [arp_packet(psrc=VICTIM_IP, hwsrc=REAL_MAC, ts=1002.0)]) == []


def test_different_ips_have_independent_baselines():
    rule = make_rule()
    packets = [
        arp_packet(psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa", ts=1000.0),
        arp_packet(psrc="10.0.0.2", hwsrc="bb:bb:bb:bb:bb:bb", ts=1000.1),
        arp_packet(psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa", ts=1000.2),
        arp_packet(psrc="10.0.0.2", hwsrc="bb:bb:bb:bb:bb:bb", ts=1000.3),
    ]
    assert feed(rule, packets) == []


def test_non_arp_packets_are_ignored():
    rule = make_rule()
    assert feed(rule, [udp_packet(ts=1000.0)]) == []
