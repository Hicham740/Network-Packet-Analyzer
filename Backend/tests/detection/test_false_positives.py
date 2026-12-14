"""False-positive scenario tests.

These tests encode everyday legitimate behaviour that a naive detector
would flag.  Each one pins a specific design decision documented in the
rule modules:

* port scan  -- only connection-initiating packets count as probes.
* SYN flood  -- retransmissions of one flow are one pending handshake.
* ARP spoof  -- a replaced device re-baselines after the old MAC goes
  silent; an actively answered-for IP never does.
* traffic    -- steady high volume is normal once it *is* the baseline;
  per-host spikes are attributed to the right source IP.
"""

from detection.detection_engine import DetectionEngine
from detection.alert_manager import AlertManager
from detection.models import DetectionStatus
from detection.rules.arp_spoofing import ArpSpoofingRule
from detection.rules.port_scan import PortScanRule
from detection.rules.syn_flood import SynFloodRule
from detection.rules.traffic_spike import TrafficSpikeRule

from packet_builders import arp_packet, feed, packets_in_second, tcp_packet, udp_packet

EPOCH = 1_700_000_000


# ---------------------------------------------------------------------------
# Port scan: replies and ongoing flows are not probes
# ---------------------------------------------------------------------------


def test_port_scan_ignores_non_initiating_tcp_packets():
    """30 ACK/data packets to 30 ports: a busy server, not a scanner."""

    rule = PortScanRule(suspicious_distinct_ports=5, confirmed_distinct_ports=10)
    packets = [
        # Server -> client replies travel to the client's ephemeral ports.
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=50000 + i, flags="PA", ts=1000.0 + i * 0.05)
        for i in range(30)
    ]
    assert feed(rule, packets) == []


def test_port_scan_still_catches_syn_sweep_after_fix():
    rule = PortScanRule(suspicious_distinct_ports=5, confirmed_distinct_ports=10)
    packets = [tcp_packet(dport=2000 + i, flags="S", ts=1000.0 + i * 0.05) for i in range(10)]
    alerts = feed(rule, packets)
    assert alerts and alerts[-1].status == DetectionStatus.CONFIRMED


# ---------------------------------------------------------------------------
# SYN flood: retransmissions are not new handshakes
# ---------------------------------------------------------------------------


def test_syn_retransmissions_do_not_inflate_pending():
    """Packet loss makes clients retry the *same* SYN; that is one flow."""

    rule = SynFloodRule(
        window_seconds=10.0, suspicious_pending=5, confirmed_pending=10
    )
    packets = [tcp_packet(sport=1234, flags="S", ts=1000.0 + i * 0.2) for i in range(20)]
    assert feed(rule, packets) == []
    # Internal check: exactly one pending handshake was recorded.
    assert len(rule._pending[("10.0.0.2", 80)]) == 1


def test_syn_retransmission_then_completion_is_clean():
    rule = SynFloodRule(
        window_seconds=10.0, suspicious_pending=5, confirmed_pending=10
    )
    packets = [tcp_packet(sport=1234, flags="S", ts=1000.0 + i * 0.2) for i in range(5)]
    packets.append(tcp_packet(sport=1234, flags="A", ts=1002.0))
    assert feed(rule, packets) == []


# ---------------------------------------------------------------------------
# ARP spoofing: legitimate device replacement vs. active spoofing
# ---------------------------------------------------------------------------


def test_legitimate_mac_change_rebaselines_after_quiet_period():
    """Old NIC dies, new NIC takes the IP: one suspicious alert, then calm."""

    rule = ArpSpoofingRule(
        confirmed_conflicts=3,
        conflict_window_seconds=300.0,
        rebaseline_quiet_seconds=10.0,
    )
    old_mac, new_mac = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"
    feed(rule, [arp_packet(psrc="10.0.0.1", hwsrc=old_mac, ts=1000.0)])

    # Replacement card announces itself: suspicious (correctly -- we cannot
    # yet know it is legitimate), but not confirmed on a single event.
    first = feed(rule, [arp_packet(psrc="10.0.0.1", hwsrc=new_mac, ts=1001.0)])
    assert len(first) == 1
    assert first[0].status == DetectionStatus.SUSPICIOUS

    # By t=1015 the old MAC has been silent 15s (> quiet period) and the new
    # MAC is a consistent claimant: re-baseline, no further alerts.
    assert feed(rule, [arp_packet(psrc="10.0.0.1", hwsrc=new_mac, ts=1015.0)]) == []
    assert feed(rule, [arp_packet(psrc="10.0.0.1", hwsrc=new_mac, ts=1016.0)]) == []
    assert rule._ip_to_mac["10.0.0.1"] == new_mac


def test_active_spoofing_never_rebaselines_while_owner_answers():
    """Victim keeps announcing itself -> conflicts escalate to confirmed."""

    rule = ArpSpoofingRule(
        confirmed_conflicts=3,
        conflict_window_seconds=300.0,
        rebaseline_quiet_seconds=10.0,
    )
    real_mac, fake_mac = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"
    packets = []
    ts = 1000.0
    packets.append(arp_packet(psrc="10.0.0.1", hwsrc=real_mac, ts=ts))
    for round_ in range(3):
        ts += 1.0
        packets.append(arp_packet(psrc="10.0.0.1", hwsrc=fake_mac, ts=ts))  # spoof
        ts += 1.0
        packets.append(arp_packet(psrc="10.0.0.1", hwsrc=real_mac, ts=ts))  # victim
    alerts = feed(rule, packets)

    assert alerts[-1].status == DetectionStatus.CONFIRMED
    assert rule._ip_to_mac["10.0.0.1"] == real_mac


# ---------------------------------------------------------------------------
# Traffic spikes: steady volume, one bad host, many hosts at once
# ---------------------------------------------------------------------------


def make_spike_rule(**overrides) -> TrafficSpikeRule:
    """Spike rule with test-scale global *and* per-host thresholds."""

    params = dict(
        baseline_window_seconds=60,
        min_baseline_seconds=5,
        spike_factor=3.0,
        min_spike_pps=10,
        confirmed_after_consecutive=3,
        per_host_min_baseline_seconds=5,
        per_host_min_pps=10,
        per_host_spike_factor=3.0,
        cleanup_interval_packets=10_000,
    )
    params.update(overrides)
    return TrafficSpikeRule(**params)


def _seconds_plan(rule, plan):
    """Feed [(offset, {src: count})] seconds; a closing packet ends each."""

    packets = []
    for offset, per_host in plan:
        for src, count in per_host.items():
            for i in range(count):
                packets.append(
                    udp_packet(src=src, ts=EPOCH + offset + i * 0.005)
                )
    return feed(rule, packets)


def test_steady_high_volume_is_not_a_spike():
    """200 pps sustained becomes the baseline; volume alone never alerts."""

    rule = make_spike_rule(min_spike_pps=50, per_host_min_pps=50)
    packets = []
    for sec in range(15):
        packets.extend(packets_in_second(EPOCH + sec, 200, src="10.0.0.7"))
    assert feed(rule, packets) == []


def test_one_host_spiking_is_attributed_to_that_host():
    rule = make_spike_rule(min_spike_pps=1000)  # global scope effectively off
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    plan = [(sec, {h: 2 for h in hosts}) for sec in range(5)]
    plan.append((5, {"10.0.0.1": 2, "10.0.0.2": 40, "10.0.0.3": 2}))
    plan.append((6, {"10.0.0.1": 1}))
    alerts = _seconds_plan(rule, plan)

    host_alerts = [a for a in alerts if a.evidence["scope"] == "host"]
    assert [a.source_ip for a in host_alerts] == ["10.0.0.2"]
    assert host_alerts[0].evidence["packets_per_second"] == 40


def test_multiple_hosts_spiking_together_all_reported():
    rule = make_spike_rule()
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    plan = [(sec, {h: 2 for h in hosts}) for sec in range(5)]
    plan.append((5, {h: 20 for h in hosts}))
    plan.append((6, {h: 1 for h in hosts}))  # closing packets
    alerts = _seconds_plan(rule, plan)

    host_sources = {a.source_ip for a in alerts if a.evidence["scope"] == "host"}
    assert host_sources == set(hosts)
    # The link as a whole spiked too (6 -> 60 pps): a global alert joins them.
    assert any(a.evidence["scope"] == "global" for a in alerts)


def test_engine_end_to_end_benign_high_volume():
    """Full engine over steady heavy traffic from two hosts: silence."""

    engine = DetectionEngine(
        alert_manager=AlertManager(cooldown_seconds=0),
        rules=[
            make_spike_rule(min_spike_pps=50, per_host_min_pps=50),
        ],
    )
    packets = []
    for sec in range(12):
        packets.extend(packets_in_second(EPOCH + sec, 100, src="10.0.0.1"))
        packets.extend(packets_in_second(EPOCH + sec, 100, src="10.0.0.2"))
    assert feed(engine, packets) == []
