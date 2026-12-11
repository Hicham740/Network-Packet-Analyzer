"""JSON-safe serialization helpers for captured Scapy packets.

The existing analyzer modules are reused unchanged.  This module only converts
their output (and a few packet-level values) into plain Python data so FastAPI
can serialise it without ever exposing raw Scapy objects.
"""

from __future__ import annotations

import math
import time
from decimal import Decimal
from numbers import Integral, Real
from typing import Any

from scapy.all import ARP, DNS, Ether, ICMP, IP, TCP, UDP

from analyzer.dissection import dissect_packet

SUPPORTED_PROTOCOLS = ("ALL", "TCP", "UDP", "ICMP", "ARP", "IP", "DNS")


def json_safe(value: Any) -> Any:
    """Recursively convert *value* into something ``json.dumps`` accepts."""

    if value is None or isinstance(value, (bool, str)):
        return value

    if isinstance(value, Integral):
        return int(value)

    if isinstance(value, Decimal):
        number = float(value)
        return number if math.isfinite(number) else str(value)

    if isinstance(value, Real):
        number = float(value)
        return number if math.isfinite(number) else str(value)

    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex()
        if any(ord(char) < 32 and char not in "\r\n\t" for char in text):
            return raw.hex()
        return text

    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}

    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(item) for item in value]

    # Scapy flag values and other int-like wrappers.
    try:
        return int(value)
    except (TypeError, ValueError):
        return str(value)


def derive_protocol(packet) -> str:
    """Return the display protocol for a packet.

    DNS is checked first so DNS-over-UDP packets are labelled ``DNS`` in the
    packet list.  Statistics still use the existing ``TrafficStatistics``
    behaviour, where DNS is counted as UDP.
    """

    if packet.haslayer(DNS):
        return "DNS"
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IP):
        return "IP"
    return "Other"


def _endpoints(packet) -> tuple[str, str, int | None, int | None]:
    if packet.haslayer(IP):
        layer = packet[IP]
        source, destination = layer.src, layer.dst
    elif packet.haslayer(ARP):
        layer = packet[ARP]
        source, destination = layer.psrc, layer.pdst
    elif packet.haslayer(Ether):
        layer = packet[Ether]
        source, destination = layer.src, layer.dst
    else:
        source, destination = "", ""

    source_port = destination_port = None
    if packet.haslayer(TCP):
        layer = packet[TCP]
        source_port, destination_port = layer.sport, layer.dport
    elif packet.haslayer(UDP):
        layer = packet[UDP]
        source_port, destination_port = layer.sport, layer.dport

    return str(source), str(destination), source_port, destination_port


def packet_summary(packet, number: int) -> dict[str, Any]:
    """Build the compact packet object used by REST and WebSocket clients."""

    timestamp = float(getattr(packet, "time", time.time()))
    source, destination, source_port, destination_port = _endpoints(packet)

    try:
        info = packet.summary()
    except Exception:  # pragma: no cover - defensive around malformed packets
        info = ""

    return json_safe(
        {
            "id": number,
            "number": number,
            "timestamp": timestamp,
            "time": timestamp,
            "protocol": derive_protocol(packet),
            "source": source,
            "destination": destination,
            "src_port": source_port,
            "dst_port": destination_port,
            "length": len(packet),
            "info": info,
        }
    )


def packet_payload(packet, max_bytes: int = 4096) -> dict[str, Any]:
    """Return a bounded hex/ASCII view of the raw packet bytes."""

    try:
        raw = bytes(packet)
    except Exception:  # pragma: no cover - defensive around malformed packets
        return {"hex": "", "ascii": "", "length": 0, "truncated": False}

    length = len(raw)
    sample = raw[:max_bytes]
    ascii_text = "".join(
        chr(byte) if 32 <= byte < 127 else "." for byte in sample
    )
    return {
        "hex": sample.hex(),
        "ascii": ascii_text,
        "length": length,
        "truncated": length > max_bytes,
    }


def packet_detail(packet, number: int) -> dict[str, Any]:
    """Build a detailed packet object by reusing ``dissect_packet``."""

    summary = packet_summary(packet, number)
    analysis_error = None

    try:
        layers = dissect_packet(packet)
    except Exception as exc:  # pragma: no cover - defensive around malformed packets
        layers = {}
        analysis_error = f"{type(exc).__name__}: {exc}"

    safe_layers = json_safe(layers) if layers else {}

    detail = {
        **summary,
        "layers": safe_layers,
        "ethernet": safe_layers.get("ethernet"),
        "ip": safe_layers.get("ip"),
        "tcp": safe_layers.get("tcp"),
        "udp": safe_layers.get("udp"),
        "icmp": safe_layers.get("icmp"),
        "dns": safe_layers.get("dns"),
        "payload": packet_payload(packet),
    }

    if analysis_error:
        detail["analysis_error"] = analysis_error

    return json_safe(detail)


def statistics_snapshot(statistics, duration: float) -> dict[str, Any]:
    """Serialise the existing ``TrafficStatistics`` object without changing it."""

    total_packets = int(statistics.total_packets)
    protocols = {name: int(count) for name, count in statistics.protocols.items()}
    percentages = {
        name: (count / total_packets * 100.0 if total_packets else 0.0)
        for name, count in protocols.items()
    }

    return {
        "total_packets": total_packets,
        "total_bytes": int(statistics.total_bytes),
        "protocols": protocols,
        "percentages": percentages,
        "duration": float(duration),
        "duration_seconds": float(duration),
    }
