"""Tests for the port-scan rule (see detection/rules/port_scan.py)."""

from detection.models import DetectionStatus, Severity, ThreatType
from detection.rules.port_scan import PortScanRule

from packet_builders import feed, tcp_packet, udp_packet

# Small thresholds keep the tests fast and readable; production defaults are
# larger because real networks are noisier than synthetic ones.
SUSPICIOUS = 5
CONFIRMED = 10


def make_rule() -> PortScanRule:
    return PortScanRule(
        window_seconds=10.0,
        suspicious_distinct_ports=SUSPICIOUS,
        confirmed_distinct_ports=CONFIRMED,
    )


def scan_packets(count: int, start: float = 1000.0, step: float = 0.1):
    """``count`` SYN probes to distinct ports on the same victim."""

    return [
        tcp_packet(dport=1000 + i, ts=start + i * step) for i in range(count)
    ]


def test_normal_traffic_to_few_ports_is_not_flagged():
    """A browser-like client hitting 3 ports repeatedly must stay silent."""

    rule = make_rule()
    packets = [
        tcp_packet(dport=port, ts=1000.0 + i)
        for i, port in enumerate([443, 443, 80, 53, 443])
    ]
    assert feed(rule, packets) == []


def test_few_distinct_ports_on_many_packets_is_not_a_scan():
    """Distinct ports matter, not volume: hammering one port is not a scan."""

    rule = make_rule()
    packets = [tcp_packet(dport=80, ts=1000.0 + i * 0.1) for i in range(30)]
    assert feed(rule, packets) == []


def test_suspicious_port_scan():
    rule = make_rule()
    alerts = feed(rule, scan_packets(SUSPICIOUS))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.threat_type == ThreatType.PORT_SCAN
    assert alert.status == DetectionStatus.SUSPICIOUS
    assert alert.severity == Severity.MEDIUM
    assert alert.source_ip == "10.0.0.1"
    assert alert.destination_ip == "10.0.0.2"
    assert alert.evidence["distinct_ports"] == SUSPICIOUS


def test_confirmed_port_scan_escalates():
    rule = make_rule()
    alerts = feed(rule, scan_packets(CONFIRMED))

    confirmed = [a for a in alerts if a.status == DetectionStatus.CONFIRMED]
    assert confirmed, "expected at least one confirmed alert"
    assert confirmed[-1].severity == Severity.HIGH
    assert confirmed[-1].evidence["distinct_ports"] == CONFIRMED


def test_old_probes_fall_out_of_the_window():
    """Slow probing spaced beyond the window must not accumulate."""

    rule = make_rule()
    # Four distinct ports just below the suspicious threshold...
    feed(rule, scan_packets(SUSPICIOUS - 1, start=1000.0))
    # ...then, 20 seconds later, more probes: only the recent ones count.
    later = scan_packets(2, start=1020.0)
    assert feed(rule, later) == []


def test_udp_probes_are_counted_too():
    rule = make_rule()
    packets = [udp_packet(dport=1000 + i, ts=1000.0 + i * 0.1) for i in range(SUSPICIOUS)]
    alerts = feed(rule, packets)
    assert alerts and alerts[-1].threat_type == ThreatType.PORT_SCAN


def test_scan_of_a_different_victim_is_tracked_separately():
    """Probes are keyed per (source, destination): two half-scans are not one."""

    rule = make_rule()
    packets = []
    ts = 1000.0
    for i in range(SUSPICIOUS - 1):
        packets.append(tcp_packet(dst="10.0.0.2", dport=2000 + i, ts=ts))
        packets.append(tcp_packet(dst="10.0.0.3", dport=2000 + i, ts=ts + 0.01))
        ts += 0.1
    assert feed(rule, packets) == []
