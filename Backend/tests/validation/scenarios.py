"""Validation scenarios: labeled attack/benign packet sequences per rule.

This module is the single source of truth for measurement.  Every scenario
says what *should* happen in an ideal world (``ideal_positive``: an attack
scenario should alert, a benign one should not) and what the *current*
engine actually does (``characterized_positive`` -- a characterization test
pin).  The metrics script (run_metrics.py) scores ideal vs actual:
TP = attack detected, FN = attack missed, FP = benign flagged,
TN = benign correctly silent.

``criterion`` defines what counts as "detected" for that scenario:
``"any"`` = at least a suspicious alert, ``"confirmed"`` = at least one
confirmed alert.  Rules are always built with production-default
thresholds (DetectionConfig defaults), because the point is to measure the
engine as shipped, not a test-tuned version.

Timestamps are fully synthetic: Scapy packets get explicit ``.time``
values so windows/baselines are deterministic and reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from detection.rules.arp_spoofing import ArpSpoofingRule
from detection.rules.port_scan import PortScanRule
from detection.rules.syn_flood import SynFloodRule
from detection.rules.traffic_spike import TrafficSpikeRule

from packet_builders import arp_packet, packets_in_second, tcp_packet, udp_packet

EPOCH = 1_700_000_000
T0 = 1000.0


@dataclass
class Scenario:
    """One labeled validation case for one rule."""

    scenario_id: str
    rule: str  # port_scan | syn_flood | arp_spoofing | traffic_spike
    title: str
    kind: str  # "attack" (ideal: alert) | "benign" (ideal: silent)
    build: Callable[[], list]
    criterion: str = "any"  # "any" alert, or at least one "confirmed"
    # What SHOULD happen (attack=True).  Metrics are scored against this.
    ideal_positive: bool = True
    # What the current engine ACTUALLY does (characterization pin; the
    # per-rule tests assert this, so any behaviour change is deliberate).
    # For most scenarios this equals ideal_positive; where it differs, the
    # scenario documents a measured false positive/negative (see notes).
    characterized_positive: bool = True
    notes: str = ""

    @property
    def packets(self):
        return self.build()


def make_rule(rule_name: str):
    return {
        "port_scan": PortScanRule,
        "syn_flood": SynFloodRule,
        "arp_spoofing": ArpSpoofingRule,
        "traffic_spike": TrafficSpikeRule,
    }[rule_name]()


def run_scenario(scenario: Scenario) -> dict:
    """Feed a scenario's packets to a fresh production-default rule."""

    rule = make_rule(scenario.rule)
    alerts = []
    for packet in scenario.packets:
        result = rule.check(packet)
        if result is None:
            continue
        if isinstance(result, list):
            alerts.extend(result)
        else:
            alerts.append(result)

    if scenario.criterion == "confirmed":
        positive = any(a.status.value == "confirmed" for a in alerts)
    else:
        positive = len(alerts) > 0

    return {
        "id": scenario.scenario_id,
        "rule": scenario.rule,
        "kind": scenario.kind,
        "criterion": scenario.criterion,
        "ideal_positive": scenario.ideal_positive,
        "characterized_positive": scenario.characterized_positive,
        "positive": positive,
        "has_confirmed": any(a.status.value == "confirmed" for a in alerts),
        "alert_count": len(alerts),
        "alerts": [
            {
                "severity": a.severity.value,
                "status": a.status.value,
                "source_ip": a.source_ip,
                "evidence": a.evidence,
            }
            for a in alerts[:5]
        ],
    }


# ---------------------------------------------------------------------------
# Packet-sequence helpers
# ---------------------------------------------------------------------------


def handshake(src, dst, sport, dport, ts):
    """One complete TCP handshake: SYN, SYN/ACK, ACK."""

    return [
        tcp_packet(src=src, dst=dst, sport=sport, dport=dport, flags="S", ts=ts),
        tcp_packet(src=dst, dst=src, sport=dport, dport=sport, flags="SA", ts=ts + 0.01),
        tcp_packet(src=src, dst=dst, sport=sport, dport=dport, flags="A", ts=ts + 0.02),
    ]


def spike_packets(plan):
    """Expand [(second_offset, {src: count})] into timestamped UDP packets."""

    packets = []
    for offset, per_host in plan:
        for src, count in per_host.items():
            for i in range(count):
                packets.append(udp_packet(src=src, ts=EPOCH + offset + i * 0.001))
    return packets


# ---------------------------------------------------------------------------
# Port-scan scenarios (production: 10s window, 10 suspicious / 25 confirmed)
# ---------------------------------------------------------------------------


def _ps_browsing():
    # Normal browsing: many packets, but only 3 distinct ports on one server.
    packets = []
    ts = T0
    for port in [443, 443, 80, 443, 80]:
        packets.append(tcp_packet(dst="93.184.216.34", dport=port, flags="S", ts=ts))
        ts += 0.2
    packets.append(udp_packet(dst="8.8.8.8", dport=53, ts=ts))
    packets.append(udp_packet(dst="8.8.8.8", dport=53, ts=ts + 0.1))
    return packets


def _ps_several_services():
    # Connections to several different servers, one port each: per-(src,dst)
    # keying must keep these separate instead of aggregating them.
    return [
        tcp_packet(dst=f"203.0.113.{i}", dport=443, flags="S", ts=T0 + i * 0.1)
        for i in range(1, 6)
    ]


def _ps_same_port_repeated():
    # 60 retries to one port: volume is high, distinct ports is 1.
    return [tcp_packet(dport=80, flags="S", ts=T0 + i * 0.1) for i in range(60)]


def _ps_server_replies():
    # A busy server sending ACK/data to its clients' ephemeral ports.  Only
    # SYN packets count as probes, so this must stay silent.
    return [
        tcp_packet(src="10.0.0.2", dst="10.0.0.1", sport=443, dport=50000 + i, flags="PA", ts=T0 + i * 0.05)
        for i in range(30)
    ]


def _ps_many_short_connections_few_ports():
    # An afternoon of browsing compressed into a minute: 3 ports, cycling.
    packets, ts = [], T0
    for i in range(45):
        packets.append(tcp_packet(dport=[443, 80, 53][i % 3], flags="S", ts=ts))
        ts += 1.3
    return packets


def _ps_fast_scan():
    return [tcp_packet(dport=3000 + i, flags="S", ts=T0 + i * 0.05) for i in range(30)]


def _ps_threshold_scan():
    # Exactly at the suspicious boundary: 10 distinct ports inside 10s.
    return [tcp_packet(dport=4000 + i, flags="S", ts=T0 + i * 0.5) for i in range(10)]


def _ps_udp_scan():
    return [udp_packet(dport=5000 + i, ts=T0 + i * 0.1) for i in range(15)]


def _ps_scan_with_noise():
    packets = [tcp_packet(dport=6000 + i, flags="S", ts=T0 + i * 0.1) for i in range(12)]
    packets += [
        tcp_packet(dport=443, sport=51000 + i, flags="PA", ts=T0 + i * 0.05)
        for i in range(20)
    ]
    return sorted(packets, key=lambda p: float(p.time))


def _ps_slow_stealth_scan():
    # One probe every 2s: at most ~5 distinct ports inside any 10s window,
    # so the production window/threshold cannot see it.  A genuine evasion
    # limitation, measured as FN on purpose.
    return [tcp_packet(dport=7000 + i, flags="S", ts=T0 + i * 2.0) for i in range(15)]


# ---------------------------------------------------------------------------
# SYN-flood scenarios (production: 100 suspicious / 500 confirmed pending)
# ---------------------------------------------------------------------------


def _sf_normal_handshakes():
    packets = []
    for i in range(20):
        packets += handshake("10.0.0.1", "10.0.0.2", 40000 + i, 443, T0 + i * 0.5)
    return packets


def _sf_retransmissions():
    # One flow retrying its SYN (lost SYN/ACK): one pending entry, not 30.
    return [tcp_packet(sport=1234, flags="S", ts=T0 + i * 0.3) for i in range(30)]


def _sf_high_volume_legit():
    # 60 completed connections in 12 batches of 5 concurrent flows.
    packets, ts = [], T0
    sport = 41000
    for _batch in range(12):
        for _ in range(5):
            packets += handshake("10.0.0.1", "10.0.0.2", sport, 80, ts)
            sport += 1
        ts += 0.5
    return packets


def _sf_incomplete_below_threshold():
    # Heavy packet loss: 40 SYNs never answered -- annoying, not a flood.
    return [
        tcp_packet(src=f"10.1.0.{i}", sport=42000 + i, dport=80, flags="S", ts=T0 + i * 0.05)
        for i in range(40)
    ]


def _sf_flash_crowd():
    # 90 real users arriving at once, all completing their handshakes.
    packets, ts = [], T0
    sport = 43000
    for _batch in range(18):
        for _ in range(5):
            packets += handshake("10.0.0.1", "10.0.0.2", sport, 443, ts)
            sport += 1
        ts += 0.3
    return packets


def _sf_flood_150():
    return [
        tcp_packet(src=f"10.2.0.{i % 250}", sport=44000 + i, dport=80, flags="S", ts=T0 + i * 0.01)
        for i in range(150)
    ]


def _sf_flood_600():
    return [
        tcp_packet(src=f"10.3.{i // 250}.{i % 250}", sport=45000 + i, dport=443, flags="S", ts=T0 + i * 0.005)
        for i in range(600)
    ]


def _sf_flood_partial_completions():
    # 130 SYNs, 20 clients actually complete: ~110 pending stays -> alert.
    packets = [
        tcp_packet(sport=46000 + i, dport=80, flags="S", ts=T0 + i * 0.01)
        for i in range(130)
    ]
    packets += [
        tcp_packet(sport=46000 + i, dport=80, flags="A", ts=T0 + 1.5 + i * 0.01)
        for i in range(20)
    ]
    return packets


def _sf_low_and_slow():
    # 120 SYNs over 60s: each expires from the 10s window before the count
    # builds up.  Evasion limitation, measured as FN on purpose.
    return [
        tcp_packet(sport=47000 + i, dport=80, flags="S", ts=T0 + i * 0.5)
        for i in range(120)
    ]


# ---------------------------------------------------------------------------
# ARP scenarios (production: confirm at 3 conflicts/5min, re-baseline quiet 300s)
# ---------------------------------------------------------------------------

REAL_MAC = "aa:aa:aa:aa:aa:aa"
FAKE_MAC = "bb:bb:bb:bb:bb:bb"
GW_IP = "10.0.0.1"


def _arp_normal():
    packets = []
    for i in range(6):
        packets.append(arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, op=2, ts=T0 + i * 2))
    packets.append(arp_packet(psrc="10.0.0.9", hwsrc="cc:cc:cc:cc:cc:cc", op=1, pdst=GW_IP, ts=T0 + 1))
    return packets


def _arp_many_hosts():
    return [
        arp_packet(psrc=f"10.0.1.{i}", hwsrc=f"00:00:00:00:00:{i:02x}", ts=T0 + i)
        for i in range(1, 9)
    ]


def _arp_legitimate_mac_change():
    # NIC replaced: new MAC announces at +10s (one suspicious alert -- the
    # engine cannot know yet), then claims consistently; at +400s the old
    # MAC has been silent >300s, so it re-baselines and alerts stop.
    return [
        arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0),
        arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0 + 10),
        arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0 + 400),
        arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0 + 401),
    ]


def _arp_gateway_failover_flap():
    # VRRP-style: two MACs alternately claim the virtual IP.  Legitimate in
    # a redundant-gateway setup, but passively indistinguishable from a
    # spoof war; the engine confirms.  Real FP class, measured as-is.
    packets, ts = [], T0
    packets.append(arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=ts))
    for round_ in range(3):
        ts += 2
        packets.append(arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=ts))
        ts += 2
        packets.append(arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=ts))
    return packets


def _arp_single_conflict():
    return [
        arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0),
        arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0 + 5),
    ]


def _arp_repeated_conflicts_silent_owner():
    packets = [arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0)]
    packets += [arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0 + 1 + i) for i in range(4)]
    return packets


def _arp_active_spoof():
    packets = [arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0)]
    ts = T0
    for _ in range(3):
        ts += 1
        packets.append(arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=ts))
        ts += 1
        packets.append(arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=ts))
    return packets


def _arp_attacker_first():
    # Attacker claims the IP *before* the real owner is ever seen: the
    # attacker's MAC becomes the baseline and the victim's later claims are
    # the "conflicts".  An alert fires (detection works) but attribution is
    # inverted -- a documented first-seen limitation.
    return [
        arp_packet(psrc=GW_IP, hwsrc=FAKE_MAC, ts=T0),
        arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0 + 5),
        arp_packet(psrc=GW_IP, hwsrc=REAL_MAC, ts=T0 + 6),
    ]


# ---------------------------------------------------------------------------
# Traffic-spike scenarios (production: 60s median baseline, >=10s history,
# 3x factor, floors 50 pps global / 25 pps per-host, 3 to confirm)
# ---------------------------------------------------------------------------


def _ts_stable_low():
    return spike_packets([(sec, {"10.0.0.1": 5}) for sec in range(30)])


def _ts_stable_high():
    # 200 pps is a lot, but steady: after the baseline forms it is normal.
    packets = []
    for sec in range(20):
        packets.extend(packets_in_second(EPOCH + sec, 200, src="10.0.0.7"))
    return packets


def _ts_bursty_below_threshold():
    plan = [(sec, {"10.0.0.1": 20}) for sec in range(15)]
    plan += [(15, {"10.0.0.1": 45}), (16, {"10.0.0.1": 45})]
    plan += [(sec, {"10.0.0.1": 20}) for sec in range(17, 22)]
    plan += [(22, {"10.0.0.1": 45}), (23, {"10.0.0.1": 45}), (24, {"10.0.0.1": 1})]
    return spike_packets(plan)


def _ts_multi_host_steady():
    hosts = [f"10.0.0.{i}" for i in range(1, 6)]
    return spike_packets([(sec, {h: 20 for h in hosts}) for sec in range(20)])


def _ts_gradual_ramp():
    # Legitimate morning ramp: +8%/second for 30s (10 -> ~100 pps).  The
    # trailing median lags a ramp, so the tail end can cross 3x median --
    # characterized from the actual run (see VALIDATION_REPORT.md).
    packets = []
    count = 10.0
    for sec in range(30):
        packets.extend(packets_in_second(EPOCH + sec, round(count), src="10.0.0.3"))
        count *= 1.08
    packets.append(udp_packet(src="10.0.0.3", ts=EPOCH + 30))
    return packets


def _ts_sudden_global_spike():
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    plan = [(sec, {h: 3 for h in hosts}) for sec in range(15)]
    plan.append((15, {h: 40 for h in hosts}))
    plan.append((16, {hosts[0]: 1}))  # closing packet finishes second 15
    return spike_packets(plan)


def _ts_sustained_spike():
    plan = [(sec, {"10.0.0.1": 10}) for sec in range(15)]
    plan += [(15, {"10.0.0.1": 150}), (16, {"10.0.0.1": 150}), (17, {"10.0.0.1": 150})]
    plan.append((18, {"10.0.0.1": 1}))
    return spike_packets(plan)


def _ts_single_host_spike():
    plan = [(sec, {"10.0.0.1": 10, "10.0.0.2": 10, "10.0.0.9": 10}) for sec in range(15)]
    plan.append((15, {"10.0.0.1": 10, "10.0.0.2": 10, "10.0.0.9": 100}))
    plan.append((16, {"10.0.0.1": 1}))
    return spike_packets(plan)


def _ts_spike_then_silence():
    # Host spikes for exactly one second, then sends nothing; another
    # host's next-second packet must still close and judge its bucket.
    plan = [(sec, {"10.0.0.5": 5, "10.0.0.6": 5}) for sec in range(15)]
    plan.append((15, {"10.0.0.5": 80}))
    plan.append((16, {"10.0.0.6": 1}))
    return spike_packets(plan)


def _ts_slow_exfiltration():
    # Step from 5 to 14 pps: below both the 3x factor (15) and the per-host
    # 25 pps floor.  Sensitivity floor by design -> measured FN.
    plan = [(sec, {"10.0.0.8": 5}) for sec in range(15)]
    plan += [(sec, {"10.0.0.8": 14}) for sec in range(15, 35)]
    plan.append((35, {"10.0.0.8": 1}))
    return spike_packets(plan)


# ---------------------------------------------------------------------------
# Scenario registry
# ---------------------------------------------------------------------------

PORT_SCAN_SCENARIOS = [
    Scenario("PS-B1", "port_scan", "Normal browsing (3 ports, many packets)", "benign", _ps_browsing, ideal_positive=False, characterized_positive=False, notes="Volume is high but distinct ports is 3 < 10."),
    Scenario("PS-B2", "port_scan", "Several services on different servers", "benign", _ps_several_services, ideal_positive=False, characterized_positive=False, notes="One port per (src,dst) pair; pairs are tracked separately."),
    Scenario("PS-B3", "port_scan", "Repeated packets to the same port", "benign", _ps_same_port_repeated, ideal_positive=False, characterized_positive=False, notes="60 SYNs to port 80 = 1 distinct port."),
    Scenario("PS-B4", "port_scan", "Server replies to ephemeral ports", "benign", _ps_server_replies, ideal_positive=False, characterized_positive=False, notes="PA packets are not initiators and are not counted."),
    Scenario("PS-B5", "port_scan", "Many short connections, few ports, over a minute", "benign", _ps_many_short_connections_few_ports, ideal_positive=False, characterized_positive=False, notes="Cycling 443/80/53 never exceeds 3 distinct ports in-window."),
    Scenario("PS-A1", "port_scan", "Fast SYN scan, 30 ports in ~1.5s", "attack", _ps_fast_scan, characterized_positive=True, notes="Crosses suspicious (10) and confirmed (25)."),
    Scenario("PS-A2", "port_scan", "Threshold scan, exactly 10 ports", "attack", _ps_threshold_scan, characterized_positive=True, notes="Boundary case: suspicious alert expected."),
    Scenario("PS-A3", "port_scan", "UDP port scan, 15 ports", "attack", _ps_udp_scan, characterized_positive=True, notes="UDP probes count (no handshake exists)."),
    Scenario("PS-A4", "port_scan", "Scan mixed with normal data traffic", "attack", _ps_scan_with_noise, characterized_positive=True, notes="ACK/data noise must not mask the 12 SYN probes."),
    Scenario("PS-A5", "port_scan", "Slow stealth scan, 1 port / 2s for 30s", "attack", _ps_slow_stealth_scan, characterized_positive=False, notes="FN by design: ~5 distinct ports per 10s window < threshold. Window evasion trade-off."),
]

SYN_FLOOD_SCENARIOS = [
    Scenario("SF-B1", "syn_flood", "Normal TCP handshakes (20 flows)", "benign", _sf_normal_handshakes, ideal_positive=False, characterized_positive=False, notes="Every SYN completes; pending stays near zero."),
    Scenario("SF-B2", "syn_flood", "SYN retransmissions, one flow", "benign", _sf_retransmissions, ideal_positive=False, characterized_positive=False, notes="30 retries of one flow = 1 pending entry (flow-keyed)."),
    Scenario("SF-B3", "syn_flood", "High volume of legitimate connections", "benign", _sf_high_volume_legit, ideal_positive=False, characterized_positive=False, notes="60 completed flows; even concurrent batches stay far below 100 pending."),
    Scenario("SF-B4", "syn_flood", "Incomplete handshakes below threshold", "benign", _sf_incomplete_below_threshold, ideal_positive=False, characterized_positive=False, notes="40 unanswered SYNs = packet loss, not a flood (<100)."),
    Scenario("SF-B5", "syn_flood", "Flash crowd, 90 users completing handshakes", "benign", _sf_flash_crowd, ideal_positive=False, characterized_positive=False, notes="Completions drain pending as fast as SYNs arrive."),
    Scenario("SF-A1", "syn_flood", "SYN flood, 150 spoofed SYNs, no ACKs", "attack", _sf_flood_150, characterized_positive=True, notes="150 pending >= 100 suspicious."),
    Scenario("SF-A2", "syn_flood", "Large SYN flood, 600 SYNs", "attack", _sf_flood_600, criterion="confirmed", characterized_positive=True, notes="600 pending >= 500 confirmed."),
    Scenario("SF-A3", "syn_flood", "Flood with partial completions (130 SYN, 20 ACK)", "attack", _sf_flood_partial_completions, characterized_positive=True, notes="~110 pending remain -> suspicious."),
    Scenario("SF-A4", "syn_flood", "Low-and-slow flood, 120 SYNs over 60s", "attack", _sf_low_and_slow, characterized_positive=False, notes="FN: 10s expiry keeps pending ~20. Slow-eviction trade-off."),
]

ARP_SCENARIOS = [
    Scenario("ARP-B1", "arp_spoofing", "Normal ARP requests/replies", "benign", _arp_normal, ideal_positive=False, characterized_positive=False),
    Scenario("ARP-B2", "arp_spoofing", "Many hosts, distinct IP/MAC pairs", "benign", _arp_many_hosts, ideal_positive=False, characterized_positive=False),
    Scenario("ARP-B3", "arp_spoofing", "Legitimate MAC change (NIC replaced)", "benign", _arp_legitimate_mac_change, ideal_positive=False, characterized_positive=True, notes="Measured FP at suspicious level only: engine cannot yet know the change is legitimate; re-baselines after 300s of old-MAC silence, zero confirmed alerts. See report."),
    Scenario("ARP-B4", "arp_spoofing", "Gateway failover flap (two MACs alternate)", "benign", _arp_gateway_failover_flap, ideal_positive=False, characterized_positive=True, notes="Measured FP class: VRRP-style virtual-IP movement is passively indistinguishable from spoofing. See report."),
    Scenario("ARP-A1", "arp_spoofing", "Single conflicting claim", "attack", _arp_single_conflict, characterized_positive=True, notes="First conflict = suspicious by design."),
    Scenario("ARP-A2", "arp_spoofing", "Repeated conflicts, owner silent", "attack", _arp_repeated_conflicts_silent_owner, criterion="confirmed", characterized_positive=True),
    Scenario("ARP-A3", "arp_spoofing", "Active spoofing while victim answers", "attack", _arp_active_spoof, criterion="confirmed", characterized_positive=True, notes="Victim activity resets the re-baseline silence timer."),
    Scenario("ARP-A4", "arp_spoofing", "Attacker claims IP before owner is seen", "attack", _arp_attacker_first, characterized_positive=True, notes="Alert fires (TP for detection) but attribution is inverted: first-seen becomes baseline. Limitation."),
]

TRAFFIC_SPIKE_SCENARIOS = [
    Scenario("TS-B1", "traffic_spike", "Stable low traffic (5 pps)", "benign", _ts_stable_low, ideal_positive=False, characterized_positive=False),
    Scenario("TS-B2", "traffic_spike", "Stable high traffic (200 pps sustained)", "benign", _ts_stable_high, ideal_positive=False, characterized_positive=False, notes="Steady volume becomes the baseline; the rule detects change, not volume."),
    Scenario("TS-B3", "traffic_spike", "Bursty traffic below spike threshold", "benign", _ts_bursty_below_threshold, ideal_positive=False, characterized_positive=False, notes="45 pps bursts vs 3x20=60 threshold (and 50 floor): no alert."),
    Scenario("TS-B4", "traffic_spike", "Five hosts, steady aggregate (100 pps)", "benign", _ts_multi_host_steady, ideal_positive=False, characterized_positive=False),
    Scenario("TS-B5", "traffic_spike", "Gradual legitimate morning ramp (+8%/s)", "benign", _ts_gradual_ramp, ideal_positive=False, characterized_positive=True, notes="Measured FP at suspicious level only (4 rule-level alerts: global+host scopes, MEDIUM/suspicious, never confirmed): the trailing 60s median lags an exponential ramp and is crossed near its tail (86 pps vs 28 median) until the median catches up. Suspicious-only and self-limiting; no threshold change justified. See report."),
    Scenario("TS-A1", "traffic_spike", "Sudden global spike (3 hosts, 15s -> 120 pps)", "attack", _ts_sudden_global_spike, characterized_positive=True),
    Scenario("TS-A2", "traffic_spike", "Sustained spike, 150 pps x 3s", "attack", _ts_sustained_spike, criterion="confirmed", characterized_positive=True, notes="Three consecutive spiking seconds escalate to confirmed."),
    Scenario("TS-A3", "traffic_spike", "Single-host spike amid steady hosts", "attack", _ts_single_host_spike, characterized_positive=True, notes="Per-host scope: host 10.0.0.9 jumps 10 -> 100 pps."),
    Scenario("TS-A4", "traffic_spike", "One-second spike, then host silence", "attack", _ts_spike_then_silence, characterized_positive=True, notes="Another host's next-second packet closes the spiking host's bucket."),
    Scenario("TS-A5", "traffic_spike", "Slow exfiltration step (5 -> 14 pps)", "attack", _ts_slow_exfiltration, characterized_positive=False, notes="FN: below both 3x median (15) and the 25 pps per-host floor. Sensitivity-floor trade-off."),
]

ALL_SCENARIOS = (
    PORT_SCAN_SCENARIOS
    + SYN_FLOOD_SCENARIOS
    + ARP_SCENARIOS
    + TRAFFIC_SPIKE_SCENARIOS
)


def compute_metrics(scenario_ids=None):
    """Score characterized outcomes against ideal labels; return metrics.

    ``scenario_ids`` optionally restricts scoring to one rule's scenarios.
    Precision = TP/(TP+FP) (of all alerts raised, how many were real),
    Recall = TP/(TP+FN) (of all attacks, how many were caught),
    F1 = harmonic mean of the two.  Zero denominators yield 0.0.
    """

    scenarios = ALL_SCENARIOS
    rows = [run_scenario(s) for s in scenarios]
    if scenario_ids is not None:
        rows = [r for r in rows if r["rule"] == scenario_ids]

    tp = sum(1 for r in rows if r["ideal_positive"] and r["positive"])
    fn = sum(1 for r in rows if r["ideal_positive"] and not r["positive"])
    fp = sum(1 for r in rows if not r["ideal_positive"] and r["positive"])
    tn = sum(1 for r in rows if not r["ideal_positive"] and not r["positive"])

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "rows": rows,
    }
