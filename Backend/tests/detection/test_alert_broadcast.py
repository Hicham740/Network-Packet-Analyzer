"""Live alertbroadcast through both WebSocket endpoints.

Before this integration the detection engine's result was discarded in
``CaptureManager._handle_packet`` -- alerts existed only via REST polling.
These tests pin the new behaviour:

* a stored alert is pushed as ``{"type":"alert","alert":{...}}`` on the
  frontend-format socket (``/ws``),
* as ``{"event":"alert","data":{...}}`` on the documented socket
  (``/ws/capture``),
* existing packet/stats/status events keep flowing unchanged, and
* ``DELETE /api/alerts`` broadcasts ``alerts_cleared`` to other clients.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from scapy.error import Scapy_Exception  # noqa: E402

from app import app  # noqa: E402
import services.capture_manager as manager_module  # noqa: E402

from packet_builders import tcp_packet  # noqa: E402


class FakeAsyncSniffer:
    """Minimal Scapy worker: replay preset packets through the callbacks."""

    packets: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.thread = None
        self.running = False
        self.exception = None
        self._stop = threading.Event()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            prn = self.kwargs.get("prn")
            lfilter = self.kwargs.get("lfilter")
            for packet in list(FakeAsyncSniffer.packets):
                if self._stop.is_set():
                    break
                if lfilter is not None and not lfilter(packet):
                    continue
                if prn is not None:
                    prn(packet)
                time.sleep(0.01)
            if not self._stop.is_set():
                self._stop.wait(30)
        except Exception as exc:  # pragma: no cover - defensive
            self.exception = exc
        finally:
            self.running = False

    def stop(self, join=True):
        if not self.running:
            raise Scapy_Exception("Not running !")
        self._stop.set()
        if join and self.thread is not None:
            self.thread.join(2)


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(manager_module, "AsyncSniffer", FakeAsyncSniffer)
    # 30 SYN probes to distinct ports: crosses the default port-scan
    # suspicious (10) and confirmed (25) thresholds -> two alerts.
    FakeAsyncSniffer.packets = [
        tcp_packet(dport=2000 + i, flags="S", ts=1000.0 + i * 0.05) for i in range(30)
    ]
    with TestClient(app) as test_client:
        test_client.post("/api/capture/stop")
        test_client.post("/api/capture/clear")
        yield test_client
        test_client.post("/api/capture/stop")
        test_client.post("/api/capture/clear")
    FakeAsyncSniffer.packets = []


def drain_until(websocket, predicate, max_messages=120):
    """Receive JSON messages until ``predicate`` matches (or budget spent)."""

    seen = []
    for _ in range(max_messages):
        message = websocket.receive_json()
        seen.append(message)
        if predicate(message):
            return message, seen
    raise AssertionError(f"message never arrived; saw types: {[m.get('type', m.get('event')) for m in seen]}")


def test_alerts_broadcast_on_both_websocket_formats(client):
    with client.websocket_connect("/ws") as frontend_ws, \
            client.websocket_connect("/ws/capture") as event_ws:
        frontend_init = frontend_ws.receive_json()
        event_init = event_ws.receive_json()
        assert frontend_init["type"] == "init"
        assert event_init["event"] == "init"

        started = client.post(
            "/api/capture/start", json={"interface": "lo", "protocol": "ALL"}
        )
        assert started.status_code == 200, started.text

        # Frontend-format socket: {"type": "alert", "alert": {...}}
        alert_msg, seen = drain_until(
            frontend_ws, lambda m: m.get("type") == "alert"
        )
        kinds = {m.get("type") for m in seen}
        # Packet/stats events flow as before.  ("status" is enqueued after
        # the manager's startup grace period, by which time the fake
        # sniffer has already emitted the first alert -- so drain a little
        # further for it instead of requiring it before the alert.)
        assert {"packet", "stats"} <= kinds
        drain_until(frontend_ws, lambda m: m.get("type") == "status")
        alert = alert_msg["alert"]
        assert alert["threat_type"] == "port_scan"
        assert alert["severity"] == "medium"
        assert alert["status"] == "suspicious"
        assert alert["source_ip"] == "10.0.0.1"
        assert alert["evidence"]["distinct_ports"] >= 10

        # Documented socket: {"event": "alert", "data": {...}} (queued while
        # we drained the other socket).
        event_msg, _seen = drain_until(event_ws, lambda m: m.get("event") == "alert")
        assert event_msg["data"]["threat_type"] == "port_scan"
        assert event_msg["data"]["id"] == alert["id"]

        # Both alerts are also visible (and deduplicated to the same ids)
        # through the REST list the frontend polls.
        listed = client.get("/api/alerts").json()
        assert {a["id"] for a in listed["alerts"]} >= {alert["id"]}
        assert client.post("/api/capture/stop").status_code == 200

        # Clearing broadcasts to the still-connected frontend socket.
        cleared = client.delete("/api/alerts")
        assert cleared.status_code == 200
        cleared_msg, _ = drain_until(
            frontend_ws, lambda m: m.get("type") == "alerts_cleared"
        )
        assert cleared_msg["type"] == "alerts_cleared"
