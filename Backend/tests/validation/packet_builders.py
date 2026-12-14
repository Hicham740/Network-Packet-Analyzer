"""Shared helpers for detection tests: synthetic Scapy packets.

Unit tests must not need real capture privileges, so every packet here is
built in memory.  ``packet.time`` is set explicitly because the rules use
packet timestamps for their sliding windows -- without control over time we
could not test window expiry or per-second buckets deterministically.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Make ``import detection...`` work no matter where pytest is launched from.
BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from scapy.all import ARP, Ether, IP, TCP, UDP  # noqa: E402


def _stamp(packet, timestamp: float):
    """Set a packet's capture time and return it (Scapy allows assignment)."""

    packet.time = timestamp
    return packet


def tcp_packet(
    src="10.0.0.1",
    dst="10.0.0.2",
    sport=1234,
    dport=80,
    flags="S",
    ts=1_700_000_000.0,
):
    """Build one Ether/IP/TCP packet with the given flags and timestamp."""

    return _stamp(
        Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags),
        ts,
    )


def udp_packet(
    src="10.0.0.1",
    dst="10.0.0.2",
    sport=1234,
    dport=53,
    ts=1_700_000_000.0,
):
    """Build one Ether/IP/UDP packet (used as neutral background traffic)."""

    return _stamp(
        Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport),
        ts,
    )


def arp_packet(
    psrc="10.0.0.1",
    hwsrc="aa:aa:aa:aa:aa:aa",
    pdst="10.0.0.254",
    op=2,
    ts=1_700_000_000.0,
):
    """Build one ARP announcement claiming ``psrc`` lives at ``hwsrc``."""

    return _stamp(
        Ether(src=hwsrc)
        / ARP(op=op, psrc=psrc, pdst=pdst, hwsrc=hwsrc, hwdst="ff:ff:ff:ff:ff:ff"),
        ts,
    )


def feed(checkable, packets):
    """Run packets through a rule/engine; return alerts in emission order."""

    alerts = []
    for packet in packets:
        result = checkable.process(packet) if hasattr(checkable, "process") else checkable.check(packet)
        if result is None:
            continue
        if isinstance(result, list):
            alerts.extend(result)
        else:
            alerts.append(result)
    return alerts


def packets_in_second(second: int, count: int, **kwargs):
    """Return ``count`` UDP packets spread inside one epoch second."""

    base = float(second)
    return [udp_packet(ts=base + i * 0.01, **kwargs) for i in range(count)]
