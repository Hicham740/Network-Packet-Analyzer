"""Long-running-capture tests: detection state must stay bounded.

Every rule keeps per-host/per-service memory.  The failure mode being
tested here is the slow leak: keys created during a week-long capture are
never removed, so resident memory grows until the analyzer is OOM-killed.

The tests assert on the (deliberately private) state containers because
"memory does not grow" can only be verified by measuring the container --
there is no more public observable for it.
"""

from detection.alert_manager import AlertManager
from detection.models import Severity, ThreatType
from detection.rules.arp_spoofing import ArpSpoofingRule
from detection.rules.port_scan import PortScanRule
from detection.rules.syn_flood import SynFloodRule
from detection.rules.traffic_spike import TrafficSpikeRule

from packet_builders import arp_packet, feed, tcp_packet, udp_packet


def test_port_scan_expires_silent_pairs():
    rule = PortScanRule(
        window_seconds=10.0,
        suspicious_distinct_ports=100,
        confirmed_distinct_ports=200,
        cleanup_interval_packets=5,
    )
    # One probe from an old pair at t=1000...
    feed(rule, [tcp_packet(src="10.9.9.9", dport=80, ts=1000.0)])
    # ...then enough later probes (new pair) to trigger several sweeps.
    later = [tcp_packet(src="10.0.0.5", dport=80, ts=2000.0 + i) for i in range(10)]
    feed(rule, later)

    assert ("10.9.9.9", "10.0.0.2") not in rule._probes


def test_port_scan_state_is_capped():
    rule = PortScanRule(
        suspicious_distinct_ports=1000,
        confirmed_distinct_ports=2000,
        max_tracked_pairs=5,
        cleanup_interval_packets=10_000,  # cap must work even without sweeps
    )
    packets = [
        tcp_packet(src=f"10.0.1.{i}", dport=80, ts=1000.0 + i * 0.01) for i in range(50)
    ]
    feed(rule, packets)
    assert len(rule._probes) <= 5


def test_syn_flood_expires_silent_services():
    rule = SynFloodRule(
        window_seconds=10.0,
        suspicious_pending=1000,
        confirmed_pending=2000,
        cleanup_interval_packets=5,
    )
    feed(rule, [tcp_packet(dst="10.9.9.9", dport=80, ts=1000.0)])
    later = [tcp_packet(dst="10.0.0.2", dport=80, sport=3000 + i, ts=2000.0 + i) for i in range(10)]
    feed(rule, later)

    assert ("10.9.9.9", 80) not in rule._pending


def test_syn_flood_state_is_capped():
    rule = SynFloodRule(
        suspicious_pending=1000,
        confirmed_pending=2000,
        max_tracked_services=3,
        cleanup_interval_packets=10_000,
    )
    packets = [
        tcp_packet(dst=f"10.0.2.{i}", dport=80, sport=4000 + i, ts=1000.0 + i * 0.01)
        for i in range(30)
    ]
    feed(rule, packets)
    assert len(rule._pending) <= 3


def test_arp_baselines_are_capped_and_relearned_after_eviction():
    rule = ArpSpoofingRule(confirmed_conflicts=3, max_tracked_ips=4)
    packets = [
        arp_packet(psrc=f"10.0.3.{i}", hwsrc="aa:aa:aa:aa:aa:aa", ts=1000.0 + i)
        for i in range(20)
    ]
    feed(rule, packets)
    assert len(rule._ip_to_mac) <= 4

    # The first IP was evicted, so a *different* MAC claiming it now simply
    # becomes the new baseline (no alert) -- the documented trade-off of
    # bounded memory.
    alerts = feed(
        rule,
        [arp_packet(psrc="10.0.3.0", hwsrc="bb:bb:bb:bb:bb:bb", ts=2000.0)],
    )
    assert alerts == []
    assert rule._ip_to_mac["10.0.3.0"] == "bb:bb:bb:bb:bb:bb"


def test_alert_dedup_memory_is_bounded():
    manager = AlertManager(cooldown_seconds=3600.0, max_dedup_entries=10)
    for i in range(50):
        manager.add(_alert(source_ip=f"10.0.4.{i}", timestamp=1000.0 + i))
    assert len(manager._last_emitted) <= 10


def _alert(source_ip, timestamp):
    from detection.models import Alert, DetectionStatus

    return Alert(
        id=0,
        threat_type=ThreatType.PORT_SCAN,
        severity=Severity.MEDIUM,
        status=DetectionStatus.SUSPICIOUS,
        source_ip=source_ip,
        destination_ip="10.0.0.2",
        timestamp=timestamp,
        description="bound test",
    )


def test_alert_dedup_prunes_expired_entries_first():
    """Expired dedup keys disappear before any live key is evicted."""

    manager = AlertManager(cooldown_seconds=10.0, max_dedup_entries=3)
    manager.add(_alert("10.0.5.1", 1000.0))
    manager.add(_alert("10.0.5.2", 1001.0))
    manager.add(_alert("10.0.5.3", 1002.0))
    # t=2000: the three entries above are long expired, so storing a fourth
    # distinct alert prunes them instead of evicting anything recent.
    manager.add(_alert("10.0.5.4", 2000.0))
    assert list(manager._last_emitted) == [("port_scan", "10.0.5.4", "10.0.0.2")]


def test_traffic_spike_host_state_is_capped_and_swept():
    rule = TrafficSpikeRule(
        min_baseline_seconds=1000,
        per_host_min_baseline_seconds=1000,
        max_tracked_hosts=4,
        cleanup_interval_packets=5,
    )
    # Ten different hosts appear once each: cap must hold.
    feed(rule, [udp_packet(src=f"10.0.6.{i}", ts=1000.0 + i) for i in range(10)])
    assert len(rule._hosts) <= 4

    # A host seen at t=1000, then traffic far in the future triggers the
    # idle sweep: only the recent host may remain tracked.
    rule2 = TrafficSpikeRule(
        min_baseline_seconds=1000,
        per_host_min_baseline_seconds=1000,
        baseline_window_seconds=60,
        cleanup_interval_packets=3,
    )
    feed(rule2, [udp_packet(src="10.9.9.1", ts=1000.0)])
    feed(rule2, [udp_packet(src="10.0.6.1", ts=5000.0 + i) for i in range(6)])
    assert "10.9.9.1" not in rule2._hosts
