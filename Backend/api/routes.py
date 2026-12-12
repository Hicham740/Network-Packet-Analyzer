"""REST and WebSocket routes for the packet analyzer backend."""

from __future__ import annotations

import os
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

from detection.models import DetectionStatus, Severity, ThreatType
from services.capture_manager import CaptureManagerError, capture_manager
from services.serialization import SUPPORTED_PROTOCOLS

router = APIRouter(prefix="/api")
ws_router = APIRouter()


class StartCaptureRequest(BaseModel):
    interface: str
    protocol: str = "ALL"
    packet_limit: int = 0
    limit: int = 0

    @property
    def effective_limit(self) -> int:
        return self.packet_limit or self.limit or 0


class FilterRequest(BaseModel):
    protocol: str


def _raise_http(exc: CaptureManagerError) -> None:
    raise HTTPException(status_code=exc.status_code, detail=exc.message)


def _remove_file(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Health / discovery
# ---------------------------------------------------------------------------


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "application": "Network Packet Analyzer"}


@router.get("/interfaces")
def interfaces() -> dict:
    return capture_manager.list_interfaces()


# ---------------------------------------------------------------------------
# Capture lifecycle
# ---------------------------------------------------------------------------


@router.post("/capture/start")
async def start_capture(payload: StartCaptureRequest) -> dict:
    try:
        status = await capture_manager.start_capture(
            interface=payload.interface,
            protocol=payload.protocol,
            packet_limit=payload.effective_limit,
        )
    except CaptureManagerError as exc:
        _raise_http(exc)

    return {
        "status": "started" if status["state"] == "capturing" else status["state"],
        "state": status["state"],
        "interface": status["interface"],
        "protocol": status["protocol"],
        "packet_limit": status["packet_limit"],
        "total_packets": status["total_packets"],
        "duration": status["duration"],
        "started_at": status["started_at"],
    }


@router.post("/capture/stop")
async def stop_capture() -> dict:
    try:
        status = await capture_manager.stop_capture()
    except CaptureManagerError as exc:
        _raise_http(exc)

    return {
        "status": status["state"],
        "state": status["state"],
        "interface": status["interface"],
        "protocol": status["protocol"],
        "total_packets": status["total_packets"],
        "duration": status["duration"],
        "stopped_at": status["stopped_at"],
        "error": status["error"],
    }


@router.get("/capture/status")
def capture_status() -> dict:
    return capture_manager.get_status()


@router.post("/capture/filter")
def set_capture_filter(payload: FilterRequest) -> dict:
    try:
        status = capture_manager.set_filter(payload.protocol)
    except CaptureManagerError as exc:
        _raise_http(exc)

    return {
        "status": "filter_updated",
        "state": status["state"],
        "interface": status["interface"],
        "protocol": status["protocol"],
        "total_packets": status["total_packets"],
        "duration": status["duration"],
    }


@router.post("/capture/clear")
def clear_capture() -> dict:
    try:
        status = capture_manager.clear_session()
    except CaptureManagerError as exc:
        _raise_http(exc)

    return {
        "status": "cleared",
        "state": status["state"],
        "interface": status["interface"],
        "protocol": status["protocol"],
        "total_packets": status["total_packets"],
        "duration": status["duration"],
    }


# ---------------------------------------------------------------------------
# Compatibility aliases used by the existing React client
# ---------------------------------------------------------------------------


@router.get("/status")
def status_alias() -> dict:
    return capture_manager.get_status()


# ---------------------------------------------------------------------------
# Packets and statistics
# ---------------------------------------------------------------------------


@router.get("/packets")
def list_packets(
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    protocol: str | None = Query(None),
    after: int | None = Query(None, ge=0),
) -> dict:
    selected = None
    if protocol:
        selected = protocol.strip().upper()
        if selected not in SUPPORTED_PROTOCOLS:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Unsupported protocol filter '{protocol}'. Supported "
                    "values: " + ", ".join(SUPPORTED_PROTOCOLS)
                ),
            )

    return capture_manager.get_packets(
        limit=limit, offset=offset, protocol=selected, after=after
    )


@router.get("/packets/{packet_id}")
def packet_details(packet_id: int) -> dict:
    try:
        return capture_manager.get_packet(packet_id)
    except CaptureManagerError as exc:
        _raise_http(exc)


@router.get("/statistics")
def statistics() -> dict:
    return capture_manager.get_statistics()


@router.get("/stats")
def statistics_alias() -> dict:
    return capture_manager.get_statistics()


# ---------------------------------------------------------------------------
# Threat-detection alerts
# ---------------------------------------------------------------------------


def _parse_alert_filter(value: str | None, enum_type, field_name: str):
    """Convert an optional query value to its enum member, or raise HTTP 400.

    Accepting the enum *values* ("port_scan", "high", ...) keeps the API
    friendly: ``GET /api/alerts?threat_type=port_scan&severity=high``.
    """

    if value is None:
        return None
    try:
        return enum_type(value.strip().lower())
    except ValueError:
        allowed = ", ".join(member.value for member in enum_type)
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported {field_name} '{value}'. Supported values: {allowed}",
        )


@router.get("/alerts")
def list_alerts(
    limit: int = Query(100, ge=1, le=1000),
    severity: str | None = Query(None),
    threat_type: str | None = Query(None),
    status: str | None = Query(None),
) -> dict:
    """Retrieve stored detection alerts, newest first.

    Optional filters narrow the list, e.g.
    ``/api/alerts?threat_type=arp_spoofing&status=confirmed``.
    """

    alerts = capture_manager.get_alerts(
        limit=limit,
        severity=_parse_alert_filter(severity, Severity, "severity"),
        threat_type=_parse_alert_filter(threat_type, ThreatType, "threat_type"),
        status=_parse_alert_filter(status, DetectionStatus, "status"),
    )
    return {"alerts": alerts, "count": len(alerts)}


@router.get("/ml/status")
def ml_status() -> dict:
    """Supervised classifier status: counts, categories, recent flows.

    Always 200: when the classifier is disabled or its artifacts are
    missing/incompatible, ``enabled``/``has_model``/``error`` say so and
    the counters are zero — the frontend renders that state honestly
    instead of the API failing.
    """

    return capture_manager.get_ml_status()


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict:
    """Retrieve one alert by its Alert Manager id (404 if unknown)."""

    try:
        return capture_manager.get_alert(alert_id)
    except CaptureManagerError as exc:
        _raise_http(exc)


@router.delete("/alerts")
def clear_alerts() -> dict:
    """Delete every stored alert (rule baselines are *not* reset)."""

    removed = capture_manager.clear_alerts()
    return {"status": "cleared", "cleared": removed}


# ---------------------------------------------------------------------------
# PCAP export
# ---------------------------------------------------------------------------


@router.get("/export/pcap")
def export_pcap() -> FileResponse:
    try:
        path, filename = capture_manager.export_to_temp_file()
    except Exception as exc:  # pragma: no cover - defensive
        raise HTTPException(
            status_code=500, detail="Unable to generate the PCAP export."
        ) from exc

    return FileResponse(
        path,
        media_type="application/vnd.tcpdump.pcap",
        filename=filename,
        background=BackgroundTask(_remove_file, path),
    )


@router.post("/export")
def export_alias() -> dict:
    packet_count, total_bytes = capture_manager.export_metadata()
    filename = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    return {
        "status": "exported",
        "filename": filename,
        "packets": packet_count,
        "bytes": total_bytes,
        "download_url": "/api/export/pcap",
    }


# ---------------------------------------------------------------------------
# WebSockets
# ---------------------------------------------------------------------------


async def _serve_websocket(websocket: WebSocket, message_format: str) -> None:
    await websocket.accept()
    capture_manager.register_client(websocket, message_format)

    try:
        await capture_manager.send_init(websocket, message_format)
        while True:
            # We only push data; receiving keeps the connection alive and lets
            # us notice disconnects promptly.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        capture_manager.unregister_client(websocket)


@ws_router.websocket("/ws/capture")
async def capture_websocket(websocket: WebSocket) -> None:
    """Live capture stream using the documented ``event`` envelope."""

    await _serve_websocket(websocket, "event")


@ws_router.websocket("/ws")
async def capture_websocket_alias(websocket: WebSocket) -> None:
    """Compatibility stream for the existing React client."""

    await _serve_websocket(websocket, "frontend")
