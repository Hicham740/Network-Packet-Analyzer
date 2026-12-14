"""Engine-level benign-traffic validation (all rules, production defaults).

The per-rule files measure each detector in isolation.  These tests feed a
realistic *mixed* benign workload through the full DetectionEngine -- the
configuration the live backend actually runs -- and require complete
silence.  This is the false-positive smoke test for everyday traffic:
browsing, DNS, mail, a large steady download, consistent ARP, and normal
connection churn, all interleaved.
"""

from detection.detection_engine import DetectionEngine

from packet_builders import arp_packet, feed, tcp_packet, udp_packet
from scenarios import handshake

EPOCH = 1_700_000_000.0


def test_mixed_benign_workload_produces_no_alerts():
    engine = DetectionEngine()
    packets = []

    # Morning browsing: several complete handshakes to a few servers.
    for i, (dst, dport) in enumerate(
        [("93.184.216.34", 443), ("93.184.216.34", 443), ("93.184.216.34", 80),
         ("140.82.121.4", 443), ("140.82.121.4", 443)]
    ):
        packets += handshake("10.0.0.10", dst, 50000 + i, dport, EPOCH + i * 2)

    # DNS lookups (UDP/53) and one round of consistent ARP.
    for i in range(10):
        packets.append(udp_packet(src="10.0.0.10", dst="8.8.8.8", dport=53, ts=EPOCH + 1 + i))
    packets.append(arp_packet(psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa", op=2, ts=EPOCH + 3))
    packets.append(arp_packet(psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa", op=2, ts=EPOCH + 20))

    # A steady large download: server -> client data packets + client ACKs.
    # High volume, but steady -- and data packets are not port probes.
    for i in range(120):
        ts = EPOCH + 30 + i * 0.1
        packets.append(
            tcp_packet(src="93.184.216.34", dst="10.0.0.10", sport=443, dport=50000, flags="PA", ts=ts)
        )
        packets.append(
            tcp_packet(src="10.0.0.10", dst="93.184.216.34", sport=50000, dport=443, flags="A", ts=ts + 0.01)
        )

    # Normal connection churn afterwards (completing handshakes).
    for i in range(10):
        packets += handshake("10.0.0.10", "140.82.121.4", 51000 + i, 443, EPOCH + 45 + i)

    packets.sort(key=lambda p: float(p.time))
    assert feed(engine, packets) == []
    assert engine.get_alerts() == []


def test_benign_workload_with_packet_loss_stays_silent():
    """Lossy network: some SYNs retransmitted/unanswered, still no alerts.

    Counts stay far below every production threshold (few distinct ports,
    <100 pending, consistent ARP, low rate), which is the point: ordinary
    imperfection must not page anyone.
    """

    engine = DetectionEngine()
    packets = []
    ts = EPOCH
    for flow in range(8):
        sport = 52000 + flow
        # Two SYN attempts (first lost), then a completed handshake.
        packets.append(tcp_packet(sport=sport, dport=443, flags="S", ts=ts))
        packets.append(tcp_packet(sport=sport, dport=443, flags="S", ts=ts + 1))
        packets += handshake("10.0.0.10", "93.184.216.34", sport, 443, ts + 2)[1:]
        ts += 5
    packets.sort(key=lambda p: float(p.time))
    assert feed(engine, packets) == []
