"""API, WebSocket, and capture-manager tests.

Real packet capture needs ``CAP_NET_RAW``/root, so these tests replace the
Scapy ``AsyncSniffer`` with a small fake that emits synthetic packets through
the same callbacks the real sniffer uses.  The real capture path is exercised
separately (see README and the manual verification notes).
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    rdpcap,
)
from scapy.error import Scapy_Exception

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import app  # noqa: E402
import services.capture_manager as manager_module  # noqa: E402
from services.capture_manager import capture_manager  # noqa: E402


# ---------------------------------------------------------------------------
# Fake Scapy worker
# ---------------------------------------------------------------------------


class FakeAsyncSniffer:
    """Minimal stand-in for ``scapy.all.AsyncSniffer``."""

    packets = []
    emit_delay = 0.05
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.thread = None
        self.running = False
        self.exception = None
        self._stop = threading.Event()
        FakeAsyncSniffer.instances.append(self)

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            time.sleep(self.emit_delay)
            lfilter = self.kwargs.get("lfilter")
            prn = self.kwargs.get("prn")
            stop_filter = self.kwargs.get("stop_filter")

            auto_stopped = False
            for packet in list(FakeAsyncSniffer.packets):
                if self._stop.is_set():
                    break
                if lfilter is not None and not lfilter(packet):
                    continue
                if prn is not None:
                    prn(packet)
                if stop_filter is not None and stop_filter(packet):
                    auto_stopped = True
                    break

            # Stay alive until the session is stopped, like a real sniffer.
            # If stop_filter ended the loop, exit like Scapy does.
            if not auto_stopped and not self._stop.is_set():
                self._stop.wait(30)
        except Exception as exc:  # pragma: no cover - defensive
            self.exception = exc
        finally:
            self.running = False

    def stop(self, join=True):
        if not self.running:
            raise Scapy_Exception("Not running ! (check .running attr)")
        self._stop.set()
        if join and self.thread is not None:
            self.thread.join(2)

    def join(self, *args, **kwargs):
        if self.thread is not None:
            self.thread.join(*args, **kwargs)
        if self.exception is not None:
            raise self.exception


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def make_packets():
    return [
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=1234, dport=80, flags="S"),
        Ether()
        / IP(src="10.0.0.3", dst="8.8.8.8")
        / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com")),
        Ether()
        / IP(src="10.0.0.4", dst="10.0.0.5")
        / ICMP(type=8),
    ]


# One packet for every filter category used by the API.
FILTER_PACKETS = [
    Ether() / IP(src="10.0.1.1", dst="10.0.1.2") / TCP(sport=1000, dport=80),
    Ether() / IP(src="10.0.1.3", dst="10.0.1.4") / UDP(sport=2000, dport=53),
    Ether() / IP(src="10.0.1.5", dst="10.0.1.6") / ICMP(type=8),
    Ether() / ARP(psrc="10.0.1.7", pdst="10.0.1.8"),
    Ether() / IP(src="10.0.1.9", dst="10.0.1.10") / Raw(b"ip-only"),
    Ether()
    / IP(src="10.0.1.11", dst="10.0.1.12")
    / UDP(sport=3000, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="example.com")),
]


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        test_client.post("/api/capture/stop")
        test_client.post("/api/capture/clear")
        yield test_client
        test_client.post("/api/capture/stop")
        test_client.post("/api/capture/clear")


@pytest.fixture()
def fake_capture(monkeypatch):
    monkeypatch.setattr(manager_module, "AsyncSniffer", FakeAsyncSniffer)
    FakeAsyncSniffer.packets = make_packets()
    FakeAsyncSniffer.emit_delay = 0.05
    FakeAsyncSniffer.instances = []
    yield FakeAsyncSniffer
    FakeAsyncSniffer.packets = []
    FakeAsyncSniffer.emit_delay = 0.05
    FakeAsyncSniffer.instances = []


def wait_for_status(client, state, timeout=5.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = client.get("/api/capture/status").json()
        if last["state"] == state:
            return last
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for state {state!r}; last={last!r}")


def wait_for_packets(client, count, timeout=5.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = client.get("/api/capture/status").json()
        if last["total_packets"] >= count:
            return last
        time.sleep(0.05)
    raise AssertionError(
        f"Timed out waiting for {count} packets; last={last!r}"
    )


def receive_until(websocket, predicate, timeout=5.0):
    result = {}

    def reader():
        try:
            while True:
                message = websocket.receive_json()
                if predicate(message):
                    result["message"] = message
                    return
        except Exception as exc:  # pragma: no cover - surfaced below
            result["error"] = exc

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    thread.join(timeout)

    if "message" not in result:
        raise AssertionError(
            "Timed out waiting for WebSocket message; "
            f"last error={result.get('error')!r}"
        )
    return result["message"]


# ---------------------------------------------------------------------------
# Health and discovery
# ---------------------------------------------------------------------------


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "application": "Network Packet Analyzer",
    }


def test_interfaces(client):
    response = client.get("/api/interfaces")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data["interfaces"], list)
    assert isinstance(data["names"], list)
    assert "lo" in data["names"]
    assert any(item["name"] == "lo" for item in data["interfaces"])


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_invalid_interface_is_rejected(client, fake_capture):
    response = client.post(
        "/api/capture/start",
        json={"interface": "definitely-not-an-interface", "protocol": "ALL"},
    )
    assert response.status_code == 400
    assert "Unknown network interface" in response.json()["detail"]


def test_invalid_protocol_is_rejected(client, fake_capture):
    response = client.post(
        "/api/capture/start",
        json={"interface": "lo", "protocol": "SCTP"},
    )
    assert response.status_code == 400
    assert "Unsupported protocol" in response.json()["detail"]


def test_permission_denied_maps_to_403(client, monkeypatch):
    class DeniedSniffer(FakeAsyncSniffer):
        def start(self):
            self.exception = PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(manager_module, "AsyncSniffer", DeniedSniffer)

    response = client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
    )
    assert response.status_code == 403
    assert "permission denied" in response.json()["detail"].lower()

    status = client.get("/api/capture/status").json()
    assert status["state"] == "error"
    assert "permission denied" in status["error"].lower()


def test_invalid_packet_protocol_query_is_rejected(client):
    response = client.get("/api/packets", params={"protocol": "SCTP"})
    assert response.status_code == 400


def test_clear_while_capturing_is_rejected(client, fake_capture):
    client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})
    assert client.post("/api/capture/clear").status_code == 409
    client.post("/api/capture/stop")


# ---------------------------------------------------------------------------
# Capture lifecycle
# ---------------------------------------------------------------------------


def test_start_stop_and_single_session(client, fake_capture):
    response = client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
    )
    assert response.status_code == 200
    assert response.json()["status"] == "started"
    assert response.json()["state"] == "capturing"

    second = client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
    )
    assert second.status_code == 409

    status = wait_for_status(client, "capturing")
    assert status["interface"] == "lo"
    assert status["protocol"] == "ALL"

    wait_for_packets(client, 3)

    stopped = client.post("/api/capture/stop")
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"
    assert stopped.json()["total_packets"] == 3

    status = client.get("/api/capture/status").json()
    assert status["state"] == "stopped"
    assert status["total_packets"] == 3
    assert status["duration"] >= 0

    assert client.post("/api/capture/stop").status_code == 409


def test_packet_limit_stops_capture(client, fake_capture):
    response = client.post(
        "/api/capture/start",
        json={"interface": "lo", "protocol": "ALL", "packet_limit": 2},
    )
    assert response.status_code == 200

    status = wait_for_status(client, "stopped")
    assert status["total_packets"] == 2


def test_filter_change_while_capturing(client, fake_capture):
    fake_capture.emit_delay = 0.4
    response = client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
    )
    assert response.status_code == 200

    changed = client.post(
        "/api/capture/filter", json={"protocol": "DNS"}
    )
    assert changed.status_code == 200
    assert changed.json()["protocol"] == "DNS"

    wait_for_packets(client, 1)
    client.post("/api/capture/stop")

    data = client.get("/api/packets").json()
    assert data["total"] == 1
    assert data["packets"][0]["protocol"] == "DNS"


def test_filter_validation(client):
    assert (
        client.post("/api/capture/filter", json={"protocol": "DNS"}).status_code
        == 200
    )
    assert (
        client.post(
            "/api/capture/filter", json={"protocol": "NOT_A_PROTOCOL"}
        ).status_code
        == 400
    )


# ---------------------------------------------------------------------------
# Packets and statistics
# ---------------------------------------------------------------------------


def test_packets_details_and_statistics(client, fake_capture):
    client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})
    wait_for_packets(client, 3)
    client.post("/api/capture/stop")

    data = client.get("/api/packets").json()
    assert data["total"] == 3
    assert data["buffered"] == 3
    assert len(data["packets"]) == 3

    first = data["packets"][0]
    for key in (
        "id",
        "number",
        "timestamp",
        "protocol",
        "source",
        "destination",
        "length",
    ):
        assert key in first
    assert first["protocol"] == "TCP"
    assert first["source"] == "10.0.0.1"
    assert first["destination"] == "10.0.0.2"

    dns_only = client.get("/api/packets", params={"protocol": "DNS"}).json()
    assert dns_only["total"] == 3
    assert len(dns_only["packets"]) == 1
    assert dns_only["packets"][0]["protocol"] == "DNS"

    after = client.get("/api/packets", params={"after": 1}).json()
    assert len(after["packets"]) == 2
    assert after["packets"][0]["number"] == 2

    limited = client.get(
        "/api/packets", params={"limit": 1, "offset": 1}
    ).json()
    assert len(limited["packets"]) == 1
    assert limited["packets"][0]["number"] == 2

    detail = client.get("/api/packets/1").json()
    assert detail["number"] == 1
    assert detail["protocol"] == "TCP"
    assert detail["ethernet"]["source_mac"]
    assert detail["ip"]["source_ip"] == "10.0.0.1"
    assert detail["tcp"]["destination_port"] == 80
    assert detail["udp"] is None
    assert detail["icmp"] is None
    assert detail["dns"] is None
    assert detail["payload"]["hex"]
    assert detail["layers"]["tcp"]["source_port"] == 1234

    assert client.get("/api/packets/999").status_code == 404

    stats = client.get("/api/statistics").json()
    assert stats["total_packets"] == 3
    assert stats["total_bytes"] > 0
    assert stats["protocols"]["TCP"] == 1
    # Existing TrafficStatistics counts DNS as UDP; preserve that behaviour.
    assert stats["protocols"]["UDP"] == 1
    assert stats["protocols"]["ICMP"] == 1
    assert stats["percentages"]["TCP"] == pytest.approx(100 / 3)


def test_packet_buffer_cap_evicts_oldest(client, fake_capture, monkeypatch):
    """A long capture must not grow the in-memory packet buffer without bound."""

    monkeypatch.setattr(capture_manager, "_max_buffered", 2)
    client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
    )
    wait_for_packets(client, 3)
    client.post("/api/capture/stop")

    status = client.get("/api/capture/status").json()
    assert status["total_packets"] == 3
    assert status["buffered"] == 2
    assert status["dropped"] == 1

    data = client.get("/api/packets").json()
    assert data["total"] == 3
    assert data["buffered"] == 2
    assert data["dropped"] == 1
    # The two most recent packets survive, still carrying session numbers.
    assert [packet["number"] for packet in data["packets"]] == [2, 3]

    # Evicted packets are gone; retained ones keep working.
    assert client.get("/api/packets/1").status_code == 404
    detail = client.get("/api/packets/2").json()
    assert detail["number"] == 2
    assert detail["protocol"] == "DNS"

    # Session statistics still describe the whole capture, not the buffer.
    stats = client.get("/api/statistics").json()
    assert stats["total_packets"] == 3


def test_capture_protocol_filter(client, fake_capture):
    response = client.post(
        "/api/capture/start", json={"interface": "lo", "protocol": "DNS"}
    )
    assert response.status_code == 200

    wait_for_packets(client, 1)
    client.post("/api/capture/stop")

    data = client.get("/api/packets").json()
    assert data["total"] == 1
    assert data["packets"][0]["protocol"] == "DNS"

    stats = client.get("/api/statistics").json()
    assert stats["total_packets"] == 1
    assert stats["protocols"]["UDP"] == 1


@pytest.mark.parametrize(
    ("protocol", "expected"),
    [
        ("ALL", 6),
        ("TCP", 1),
        ("UDP", 2),  # plain UDP + DNS (DNS is carried over UDP)
        ("ICMP", 1),
        ("ARP", 1),
        ("IP", 5),  # everything except ARP
        ("DNS", 1),
    ],
)
def test_every_protocol_filter_and_statistics(
    client, fake_capture, protocol, expected
):
    fake_capture.packets = FILTER_PACKETS

    response = client.post(
        "/api/capture/start",
        json={"interface": "lo", "protocol": protocol},
    )
    assert response.status_code == 200

    wait_for_packets(client, expected)
    stopped = client.post("/api/capture/stop")
    assert stopped.status_code == 200
    assert stopped.json()["total_packets"] == expected

    data = client.get("/api/packets").json()
    assert data["total"] == expected
    assert len(data["packets"]) == expected

    stats = client.get("/api/statistics").json()
    assert stats["total_packets"] == expected

    if protocol == "ALL":
        # Unchanged TrafficStatistics behaviour.
        assert stats["protocols"] == {
            "TCP": 1,
            "UDP": 2,
            "ICMP": 1,
            "ARP": 1,
            "Other": 1,
        }

    if protocol == "DNS":
        # DNS keeps the existing UDP classification in statistics.
        assert stats["protocols"]["UDP"] == 1


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


def test_export_pcap(client, fake_capture, tmp_path):
    client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})
    wait_for_packets(client, 3)
    client.post("/api/capture/stop")

    response = client.get("/api/export/pcap")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(
        "application/vnd.tcpdump.pcap"
    )
    assert "attachment" in response.headers["content-disposition"]

    path = tmp_path / "export.pcap"
    path.write_bytes(response.content)
    packets = rdpcap(str(path))
    assert len(packets) == 3

    metadata = client.post("/api/export").json()
    assert metadata["packets"] == 3
    assert metadata["download_url"] == "/api/export/pcap"
    assert metadata["filename"].endswith(".pcap")


def test_export_empty_capture(client, tmp_path):
    client.post("/api/capture/clear")
    response = client.get("/api/export/pcap")
    assert response.status_code == 200
    assert len(response.content) >= 24

    path = tmp_path / "empty.pcap"
    path.write_bytes(response.content)
    assert len(rdpcap(str(path))) == 0


def test_export_cleans_temp_file_and_keeps_session(
    client, fake_capture, monkeypatch
):
    client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})
    wait_for_packets(client, 3)
    client.post("/api/capture/stop")

    created = {}
    real_mkstemp = tempfile.mkstemp

    def tracking_mkstemp(*args, **kwargs):
        descriptor, path = real_mkstemp(*args, **kwargs)
        created["path"] = path
        return descriptor, path

    monkeypatch.setattr(manager_module.tempfile, "mkstemp", tracking_mkstemp)

    response = client.get("/api/export/pcap")
    assert response.status_code == 200
    assert created["path"]
    assert not os.path.exists(created["path"])

    # Exporting must not clear the in-memory session.
    assert client.get("/api/packets").json()["total"] == 3


# ---------------------------------------------------------------------------
# WebSockets
# ---------------------------------------------------------------------------


def test_websocket_event_stream(client, fake_capture):
    fake_capture.emit_delay = 0.3

    with client.websocket_connect("/ws/capture") as websocket:
        init = websocket.receive_json()
        assert init["event"] == "init"
        assert "status" in init["data"]
        assert "stats" in init["data"]

        response = client.post(
            "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
        )
        assert response.status_code == 200

        packet = receive_until(
            websocket, lambda message: message.get("event") == "new_packet"
        )
        assert packet["data"]["number"] >= 1
        assert packet["data"]["protocol"] in {"TCP", "UDP", "DNS", "ICMP"}

        stats = receive_until(
            websocket,
            lambda message: message.get("event") == "statistics_update",
        )
        assert stats["data"]["total_packets"] >= 1

        client.post("/api/capture/stop")


def test_websocket_frontend_alias(client, fake_capture):
    fake_capture.emit_delay = 0.3

    with client.websocket_connect("/ws") as websocket:
        init = websocket.receive_json()
        assert init["type"] == "init"
        assert "status" in init
        assert "stats" in init
        assert "packets" in init
        assert "interfaces" in init

        client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})

        packet = receive_until(
            websocket, lambda message: message.get("type") == "packet"
        )
        assert packet["packet"]["id"] >= 1
        assert packet["packet"]["protocol"] in {"TCP", "UDP", "DNS", "ICMP"}

        client.post("/api/capture/stop")


def test_websocket_status_updates_on_start_and_stop(client, fake_capture):
    fake_capture.emit_delay = 0.3

    with client.websocket_connect("/ws/capture") as websocket:
        assert websocket.receive_json()["event"] == "init"

        client.post(
            "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
        )
        started = receive_until(
            websocket,
            lambda message: message.get("event") == "status_update"
            and message["data"].get("state") == "capturing",
        )
        assert started["data"]["status"] == "capturing"
        assert started["data"]["running"] is True

        client.post("/api/capture/stop")
        stopped = receive_until(
            websocket,
            lambda message: message.get("event") == "status_update"
            and message["data"].get("state") == "stopped",
        )
        assert stopped["data"]["status"] == "stopped"
        assert stopped["data"]["running"] is False


def test_multiple_websocket_clients(client, fake_capture):
    fake_capture.emit_delay = 0.3

    with client.websocket_connect("/ws/capture") as first:
        with client.websocket_connect("/ws/capture") as second:
            assert first.receive_json()["event"] == "init"
            assert second.receive_json()["event"] == "init"

            client.post(
                "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
            )

            first_packet = receive_until(
                first, lambda message: message.get("event") == "new_packet"
            )
            second_packet = receive_until(
                second, lambda message: message.get("event") == "new_packet"
            )

            assert first_packet["data"]["number"] == second_packet["data"]["number"]
            assert capture_manager.client_count() == 2

            client.post("/api/capture/stop")


def test_disconnect_does_not_interrupt_capture(client, fake_capture):
    fake_capture.emit_delay = 0.5

    with client.websocket_connect("/ws/capture") as websocket:
        websocket.receive_json()
        client.post("/api/capture/start", json={"interface": "lo", "protocol": "ALL"})

    # The client is gone; capture must keep running and collecting packets.
    wait_for_packets(client, 3)
    status = client.get("/api/capture/status").json()
    assert status["state"] == "capturing"

    client.post("/api/capture/stop")
    assert capture_manager.client_count() == 0
