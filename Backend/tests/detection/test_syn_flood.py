"""Tests for the SYN-flood rule (see detection/rules/syn_flood.py)."""

from detection.models import DetectionStatus, Severity, ThreatType
from detection.rules.syn_flood import SynFloodRule

from packet_builders import feed, tcp_packet

SUSPICIOUS = 5
CONFIRMED = 10


def make_rule() -> SynFloodRule:
    return SynFloodRule(
        window_seconds=10.0,
        suspicious_pending=SUSPICIOUS,
        confirmed_pending=CONFIRMED,
    )


def syn_packets(count: int, start: float = 1000.0, same_source: bool = True):
    """``count`` SYN-only packets to port 80 on the same victim service."""

    packets = []
    for i in range(count):
        src = "10.0.0.1" if same_source else f"10.1.0.{i + 1}"
        packets.append(
            tcp_packet(src=src, sport=40000 + i, dport=80, flags="S", ts=start + i * 0.05)
        )
    return packets


def test_completed_handshakes_do_not_alert():
    """Normal SYN -> SYN/ACK -> ACK flows must never look like a flood."""

    rule = make_rule()
    packets = []
    ts = 1000.0
    for flow in range(3):
        sport = 50000 + flow
        packets.append(tcp_packet(sport=sport, flags="S", ts=ts))
        packets.append(
            tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=80, dport=sport, flags="SA", ts=ts + 0.01)
        )
        packets.append(tcp_packet(sport=sport, flags="A", ts=ts + 0.02))
        ts += 1.0
    assert feed(rule, packets) == []


def test_completions_keep_pending_below_threshold():
    """Repeated connect/complete cycles reuse the backlog slots: no flood."""

    rule = make_rule()
    packets = []
    ts = 1000.0
    for cycle in range(4):
        packets.extend(syn_packets(SUSPICIOUS - 1, start=ts))
        # Complete every handshake from that cycle with a pure ACK.
        if cycle == 0:
            pass
        for i in range(SUSPICIOUS - 1):
            packets.append(
                tcp_packet(sport=40000 + i, flags="A", ts=ts + 0.3 + i * 0.01)
            )
        ts += 2.0
    assert feed(rule, packets) == []


def test_suspicious_syn_flood():
    rule = make_rule()
    alerts = feed(rule, syn_packets(SUSPICIOUS))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.threat_type == ThreatType.SYN_FLOOD
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.destination_ip == "10.0.0.2"
    assert alert.evidence["destination_port"] == 80
    assert alert.evidence["pending_handshakes"] == SUSPICIOUS


def test_confirmed_syn_flood_escalates():
    rule = make_rule()
    alerts = feed(rule, syn_packets(CONFIRMED))

    confirmed = [a for a in alerts if a.status == DetectionStatus.CONFIRMED]
    assert confirmed, "expected at least one confirmed alert"
    assert confirmed[-1].severity == Severity.HIGH
    assert confirmed[-1].evidence["pending_handshakes"] == CONFIRMED


def test_spoofed_sources_still_accumulate_on_the_victim_service():
    """Key property: aggregation is per destination service, not per source."""

    rule = make_rule()
    alerts = feed(rule, syn_packets(SUSPICIOUS, same_source=False))
    assert alerts, "spoofed-source flood should still be detected"
    # No single attacker exists, so the rule reports an unknown source.
    assert alerts[-1].source_ip is None


def test_syns_to_different_ports_do_not_combine():
    """Pending handshakes for port 80 must not trigger an alert about 443."""

    rule = make_rule()
    packets = []
    for i in range(SUSPICIOUS - 1):
        packets.append(tcp_packet(dport=80, sport=41000 + i, flags="S", ts=1000.0 + i * 0.05))
        packets.append(tcp_packet(dport=443, sport=42000 + i, flags="S", ts=1000.01 + i * 0.05))
    assert feed(rule, packets) == []
