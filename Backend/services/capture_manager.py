"""Central capture-session manager.

There is exactly one ``CaptureManager`` instance for the whole backend.  Scapy
capture runs in the ``AsyncSniffer`` worker thread, while FastAPI reads state
through a ``threading.RLock``.  Events travel to WebSocket clients through an
``asyncio.Queue`` fed with ``loop.call_soon_threadsafe`` so the capture thread
never blocks on network or WebSocket work.
"""

from __future__ import annotations

import asyncio
import collections
import logging
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from typing import Any

from scapy.all import AsyncSniffer, Ether, conf, get_if_list
from scapy.utils import wrpcap

from analyzer.filter import filter_packet
from detection import DEFAULT_CONFIG, DetectionEngine
from detection.models import DetectionStatus, Severity, ThreatType
from statistics.traffic_stats import TrafficStatistics

from services.serialization import (
    SUPPORTED_PROTOCOLS,
    json_safe,
    packet_detail,
    packet_summary,
    statistics_snapshot,
)

logger = logging.getLogger(__name__)


# The API keeps the most recent packets in memory so the UI can page through
# them and export a PCAP.  A long capture must not grow without bound, so the
# retention buffers are capped: once the cap is reached the oldest packets are
# evicted and counted as dropped *from the buffer* (they still count towards
# the session totals and statistics).  Set NPA_MAX_BUFFERED_PACKETS to change
# the cap; values below 1 are ignored.
_DEFAULT_MAX_BUFFERED_PACKETS = 20_000


def _max_buffered_packets() -> int:
    raw = os.environ.get("NPA_MAX_BUFFERED_PACKETS", "").strip()
    if not raw:
        return _DEFAULT_MAX_BUFFERED_PACKETS
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "Ignoring invalid NPA_MAX_BUFFERED_PACKETS=%r", raw
        )
        return _DEFAULT_MAX_BUFFERED_PACKETS
    if value < 1:
        logger.warning(
            "Ignoring NPA_MAX_BUFFERED_PACKETS=%r (must be >= 1)", raw
        )
        return _DEFAULT_MAX_BUFFERED_PACKETS
    return value


class CaptureManagerError(Exception):
    """Error that maps cleanly onto an HTTP response."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _format_exception(exc: BaseException) -> str:
    if isinstance(exc, PermissionError) or "Operation not permitted" in str(exc):
        return (
            "Packet capture permission denied. Run the backend with CAP_NET_RAW "
            "or as root."
        )
    return f"{type(exc).__name__}: {exc}"


def _status_code_for_exception(exc: BaseException) -> int:
    if isinstance(exc, PermissionError) or "Operation not permitted" in str(exc):
        return 403
    if isinstance(exc, (ValueError, OSError)):
        return 400
    return 500


# Kept so ``_use_dumpcap`` can tell a real Scapy sniffer from a test fake that
# was monkeypatched onto the module attribute.
_SCAPY_ASYNC_SNIFFER = AsyncSniffer

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def _ml_config_from_env():
    """Detection config with optional ML env overrides (startup-time only).

    ``NPA_ML_ENABLED=1`` enables ML detection; ``NPA_ML_MODEL_PATH`` and
    ``NPA_ML_DATASET_PATH`` override the paths from detection/config.py.
    Without them the shipped defaults apply (ML disabled).  Reading env
    here -- once, at manager construction -- matches how the rest of the
    backend treats configuration (restart to change), and keeps the
    capture hot path free of environment lookups.
    """

    from dataclasses import replace

    enabled = os.environ.get("NPA_ML_ENABLED", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    has_path_override = any(
        os.environ.get(name)
        for name in (
            "NPA_ML_MODEL_PATH",
            "NPA_ML_FEATURE_CONFIG_PATH",
            "NPA_ML_PREPROCESSING_PATH",
            "NPA_ML_CLASSIFIER_MODEL_PATH",
            "NPA_ML_CLASSIFIER_PREPROCESSING_PATH",
            "NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH",
            "NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH",
        )
    )
    classifier_enabled = os.environ.get("NPA_ML_CLASSIFIER_ENABLED", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if not enabled and not classifier_enabled and not has_path_override:
        return DEFAULT_CONFIG
    return replace(
        DEFAULT_CONFIG,
        ml_enabled=enabled or DEFAULT_CONFIG.ml_enabled,
        ml_classifier_enabled=classifier_enabled
        or DEFAULT_CONFIG.ml_classifier_enabled,
        ml_model_path=os.environ.get("NPA_ML_MODEL_PATH") or DEFAULT_CONFIG.ml_model_path,
        ml_feature_config_path=os.environ.get("NPA_ML_FEATURE_CONFIG_PATH")
        or DEFAULT_CONFIG.ml_feature_config_path,
        ml_preprocessing_path=os.environ.get("NPA_ML_PREPROCESSING_PATH")
        or DEFAULT_CONFIG.ml_preprocessing_path,
        ml_classifier_model_path=os.environ.get("NPA_ML_CLASSIFIER_MODEL_PATH")
        or DEFAULT_CONFIG.ml_classifier_model_path,
        ml_classifier_preprocessing_path=os.environ.get(
            "NPA_ML_CLASSIFIER_PREPROCESSING_PATH"
        )
        or DEFAULT_CONFIG.ml_classifier_preprocessing_path,
        ml_classifier_feature_config_path=os.environ.get(
            "NPA_ML_CLASSIFIER_FEATURE_CONFIG_PATH"
        )
        or DEFAULT_CONFIG.ml_classifier_feature_config_path,
        ml_classifier_label_mapping_path=os.environ.get(
            "NPA_ML_CLASSIFIER_LABEL_MAPPING_PATH"
        )
        or DEFAULT_CONFIG.ml_classifier_label_mapping_path,
        ml_dataset_path=os.environ.get("NPA_ML_DATASET_PATH")
        or DEFAULT_CONFIG.ml_dataset_path,
    )


def _has_cap_net_raw() -> bool:
    """Best-effort check for ``CAP_NET_RAW`` in the current process."""

    if os.geteuid() == 0:
        return True
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    return bool(int(line.split()[1], 16) & (1 << 13))
    except (OSError, ValueError, IndexError):
        # Unknown platform: assume Scapy can try.
        return True
    return False


class DumpcapSniffer:
    """Capture engine that reads a live pcap stream from ``dumpcap``.

    ``dumpcap`` is commonly installed with ``cap_net_raw`` file capabilities
    (Wireshark package), so it can capture when the Python process itself
    cannot open raw sockets.  It exposes the small subset of the
    ``AsyncSniffer`` interface that :class:`CaptureManager` uses.
    """

    def __init__(self, interface: str, prn, lfilter=None, stop_filter=None):
        self.interface = interface
        self.prn = prn
        self.lfilter = lfilter
        self.stop_filter = stop_filter
        self.thread: threading.Thread | None = None
        self.exception: BaseException | None = None
        self._stop = threading.Event()
        self._process: subprocess.Popen | None = None
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=20)

    def start(self) -> None:
        self.thread = threading.Thread(
            target=self._run, name="npa-dumpcap", daemon=True
        )
        self.thread.start()

    def _run(self) -> None:
        stdbuf = shutil.which("stdbuf")
        command = ([stdbuf, "-o0"] if stdbuf else []) + [
            "dumpcap",
            "-i",
            self.interface,
            "-w",
            "-",
            "-q",
            "-F",
            "pcap",
        ]
        try:
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            stderr = self._process.stderr
            if stderr is not None:
                threading.Thread(
                    target=self._drain_stderr,
                    args=(stderr,),
                    name="npa-dumpcap-stderr",
                    daemon=True,
                ).start()
            self._consume(self._process.stdout)
        except Exception as exc:  # pragma: no cover - defensive
            if not self._stop.is_set():
                self.exception = exc
        finally:
            process = self._process
            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass
            if process is not None and not self._stop.is_set():
                try:
                    returncode = process.wait(timeout=1)
                except Exception:  # pragma: no cover - defensive
                    returncode = None
                if returncode not in (None, 0) and self.exception is None:
                    detail = next(
                        (line for line in reversed(self._stderr_tail) if line),
                        f"dumpcap exited with code {returncode}",
                    )
                    self.exception = RuntimeError(detail)

    def _drain_stderr(self, stream) -> None:
        try:
            for raw in iter(stream.readline, b""):
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    self._stderr_tail.append(line)
        except (OSError, ValueError):  # pragma: no cover - defensive
            pass

    @staticmethod
    def _read_exact(stream, size: int) -> bytes | None:
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = stream.read(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _consume(self, stream) -> None:
        header = self._read_exact(stream, 24)
        if header is None:
            if not self._stop.is_set():
                self.exception = RuntimeError("dumpcap produced no capture stream")
            return

        magic = _PCAP_MAGICS.get(header[:4])
        if magic is None:
            raise ValueError("dumpcap returned an unsupported capture format")
        endian, divisor = magic
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        layer = conf.l2types.num2layer.get(linktype, Ether)

        while not self._stop.is_set():
            record = self._read_exact(stream, 16)
            if record is None:
                break
            seconds, fraction, captured_len, _original_len = struct.unpack(
                endian + "IIII", record
            )
            data = self._read_exact(stream, captured_len)
            if data is None:
                break

            try:
                packet = layer(data)
                packet.time = seconds + (fraction / divisor)
            except Exception:  # pragma: no cover - skip malformed frames
                logger.exception("Unable to decode a dumpcap frame")
                continue

            if self.lfilter is not None and not self.lfilter(packet):
                continue
            if self.prn is not None:
                self.prn(packet)
            if self.stop_filter is not None and self.stop_filter(packet):
                break

    def stop(self, join: bool = True) -> None:
        self._stop.set()
        process = self._process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:  # pragma: no cover - defensive
                pass
        if join and self.thread is not None:
            self.thread.join(3)
        if process is not None and process.poll() is None:  # pragma: no cover
            try:
                process.kill()
            except OSError:
                pass

    def join(self, *args, **kwargs) -> None:
        if self.thread is not None:
            self.thread.join(*args, **kwargs)
        if self.exception is not None:
            raise self.exception


class CaptureManager:
    """Own the one active capture session and all captured packet state."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

        self._state = "idle"
        self._interface: str | None = None
        self._protocol = "ALL"
        self._packet_limit = 0

        self._max_buffered = _max_buffered_packets()
        self._packets: collections.deque[Any] = collections.deque(
            maxlen=self._max_buffered
        )
        self._summaries: collections.deque[dict[str, Any]] = (
            collections.deque(maxlen=self._max_buffered)
        )
        self._details: dict[int, dict[str, Any]] = {}
        # Monotonic counters for the current session: packets are numbered
        # 1.._total_packets even after older ones age out of the buffer.
        self._total_packets = 0
        self._statistics = TrafficStatistics()

        # Rule-based threat detection.  The engine only *observes* packets
        # that the capture pipeline already accepted; its state is reset at
        # the start of every session and when the session is cleared, so
        # alerts always belong to the current capture.  Thresholds come
        # from detection/config.py (DEFAULT_CONFIG) -- edit that file and
        # restart the backend to retune detection.
        #
        # ML is opt-in via environment so an operator can enable a trained
        # model without editing code:
        #   NPA_ML_ENABLED=1 NPA_ML_MODEL_PATH=/path/to/model.joblib
        # (values are read once at startup, like the config file itself).
        self._detection_engine = DetectionEngine(config=_ml_config_from_env())

        self._started_at: float | None = None
        self._stopped_at: float | None = None
        self._error: str | None = None
        self._sniffer: AsyncSniffer | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._events: asyncio.Queue | None = None
        self._broadcaster: asyncio.Task | None = None

        # WebSocket -> (message format, send lock)
        self._clients: dict[Any, tuple[str, asyncio.Lock]] = {}

        self._last_stats_emit = 0.0

    # ------------------------------------------------------------------
    # Event-loop plumbing
    # ------------------------------------------------------------------

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._events = asyncio.Queue()
        self._broadcaster = None

    def _enqueue(self, kind: str, payload: Any) -> None:
        loop = self._loop
        events = self._events
        if loop is None or events is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(events.put_nowait, (kind, payload))
        except RuntimeError:
            # The application is shutting down.
            pass

    def start_broadcaster(self) -> asyncio.Task:
        if self._events is None:
            self._events = asyncio.Queue()
        if self._broadcaster is None or self._broadcaster.done():
            self._broadcaster = asyncio.create_task(self._broadcast_loop())
        return self._broadcaster

    async def _broadcast_loop(self) -> None:
        assert self._events is not None
        while True:
            try:
                kind, payload = await asyncio.wait_for(
                    self._events.get(), timeout=0.5
                )
            except asyncio.TimeoutError:
                self.check_capture_alive()
                continue
            except asyncio.CancelledError:
                raise

            try:
                await self.broadcast(kind, payload)
            except asyncio.CancelledError:
                raise
            except Exception:  # pragma: no cover - defensive
                logger.exception("WebSocket broadcast failed")

            self.check_capture_alive()

    async def stop_broadcaster(self) -> None:
        task = self._broadcaster
        self._broadcaster = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def shutdown(self) -> None:
        if self._state == "capturing":
            try:
                await self.stop_capture()
            except Exception:  # pragma: no cover - shutdown must not raise
                logger.exception("Failed to stop capture during shutdown")
        await self.stop_broadcaster()
        self._clients.clear()

    # ------------------------------------------------------------------
    # Snapshots (call with the lock held)
    # ------------------------------------------------------------------

    def _duration_locked(self) -> float:
        if self._started_at is None:
            return 0.0
        end = self._stopped_at if self._stopped_at is not None else time.time()
        return max(0.0, end - self._started_at)

    def _reset_packet_buffers_locked(self) -> None:
        """Drop retained packets and restart packet numbering."""

        self._packets = collections.deque(maxlen=self._max_buffered)
        self._summaries = collections.deque(maxlen=self._max_buffered)
        self._details = {}
        self._total_packets = 0

    def _evict_cached_details_locked(self) -> None:
        """Forget cached details for packets that left the buffer."""

        if not self._details:
            return
        first_retained = self._total_packets - len(self._packets) + 1
        for packet_id in [
            packet_id
            for packet_id in self._details
            if packet_id < first_retained
        ]:
            del self._details[packet_id]

    def _status_locked(self) -> dict[str, Any]:
        state = self._state
        duration = self._duration_locked()
        total = self._total_packets
        return {
            # ``status`` is the required API field, ``state`` is used by the
            # existing React client.
            "status": state,
            "state": state,
            "interface": self._interface,
            "protocol": self._protocol,
            "packet_limit": self._packet_limit,
            "total_packets": total,
            "captured": total,
            "buffered": len(self._packets),
            "dropped": total - len(self._packets),
            "started_at": self._started_at,
            "stopped_at": self._stopped_at,
            "duration": duration,
            "duration_seconds": duration,
            "elapsed": duration,
            "running": state == "capturing",
            "error": self._error,
        }

    def _statistics_locked(self) -> dict[str, Any]:
        return statistics_snapshot(self._statistics, self._duration_locked())

    # ------------------------------------------------------------------
    # Read APIs
    # ------------------------------------------------------------------

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()

    def get_statistics(self) -> dict[str, Any]:
        with self._lock:
            return self._statistics_locked()

    # ------------------------------------------------------------------
    # Detection alerts (read APIs used by /api/alerts routes)
    # ------------------------------------------------------------------

    def get_alerts(
        self,
        limit: int = 100,
        severity: Severity | None = None,
        threat_type: ThreatType | None = None,
        status: DetectionStatus | None = None,
    ) -> list[dict[str, Any]]:
        """Return stored alerts as JSON-ready dicts, newest first."""

        with self._lock:
            alerts = self._detection_engine.get_alerts(
                limit=limit,
                severity=severity,
                threat_type=threat_type,
                status=status,
            )
            return [alert.to_dict() for alert in alerts]

    def get_alert(self, alert_id: int) -> dict[str, Any]:
        """Return one alert by id, or raise a 404-shaped manager error."""

        with self._lock:
            alert = self._detection_engine.get_alert(alert_id)
            if alert is None:
                raise CaptureManagerError(
                    f"Alert {alert_id} was not found.", status_code=404
                )
            return alert.to_dict()

    def get_ml_status(self) -> dict[str, Any]:
        """Supervised classifier status (counts + recent classifications)."""

        with self._lock:
            return self._detection_engine.ml_status()

    def clear_alerts(self) -> int:
        """Delete all stored alerts; returns how many were removed.

        Other connected clients are notified with an ``alerts_cleared``
        event so their alert lists empty too, instead of waiting for their
        next poll to notice the deletion.
        """

        with self._lock:
            removed = self._detection_engine.clear_alerts()
        if removed:
            self._enqueue("alerts_cleared", {})
        return removed

    def get_packets(
        self,
        limit: int = 500,
        offset: int = 0,
        protocol: str | None = None,
        after: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            items = list(self._summaries)

            if after is not None:
                items = [item for item in items if item["number"] > after]

            if protocol and protocol.upper() != "ALL":
                selected = protocol.upper()
                items = [
                    item for item in items if item["protocol"] == selected
                ]

            total = self._total_packets
            buffered = len(self._summaries)
            window = items[offset : offset + limit] if limit else items[offset:]

            return {
                "total": total,
                "buffered": buffered,
                # Packets evicted from the in-memory buffer once it reached
                # its cap -- not capture-level drops.
                "dropped": total - buffered,
                "packets": [dict(item) for item in window],
            }

    def get_packet(self, packet_id: int) -> dict[str, Any]:
        with self._lock:
            first_retained = self._total_packets - len(self._packets) + 1

            if packet_id < 1 or packet_id > self._total_packets:
                raise CaptureManagerError(
                    f"Packet {packet_id} was not found in the current session.",
                    status_code=404,
                )
            if packet_id < first_retained:
                raise CaptureManagerError(
                    f"Packet {packet_id} is no longer retained; only the most "
                    f"recent {len(self._packets)} packets are buffered.",
                    status_code=404,
                )

            cached = self._details.get(packet_id)
            if cached is None:
                cached = packet_detail(
                    self._packets[packet_id - first_retained], packet_id
                )
                self._details[packet_id] = cached
            return cached

    def list_interfaces(self) -> dict[str, Any]:
        names: list[str] = []
        try:
            names = list(get_if_list())
        except Exception:  # pragma: no cover - defensive
            logger.exception("Unable to enumerate interfaces with Scapy")

        if not names:
            try:
                names = list(conf.ifaces.keys())
            except Exception:  # pragma: no cover - defensive
                names = []

        result = []
        seen: set[str] = set()
        for name in names:
            if name in seen:
                continue
            seen.add(name)

            iface = None
            try:
                iface = conf.ifaces.get(name)
            except Exception:  # pragma: no cover - defensive
                iface = None

            description = name
            ip = None
            mac = None
            loopback = name == "lo"

            if iface is not None:
                description = getattr(iface, "description", None) or name
                ip = getattr(iface, "ip", None)
                mac = getattr(iface, "mac", None)
                flags = str(getattr(iface, "flags", ""))
                if "LOOPBACK" in flags:
                    loopback = True

            result.append(
                {
                    "name": name,
                    "description": description,
                    "ip": json_safe(ip),
                    "mac": json_safe(mac),
                    "loopback": bool(loopback),
                }
            )

        result.sort(key=lambda item: (item["loopback"], item["name"]))

        return {
            "interfaces": result,
            # Convenience list for clients that only need names.
            "names": [item["name"] for item in result],
        }

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_protocol(protocol: str | None) -> str:
        if protocol is None:
            raise CaptureManagerError(
                "Protocol is required. Supported values: "
                + ", ".join(SUPPORTED_PROTOCOLS),
                status_code=400,
            )
        selected = str(protocol).strip().upper()
        if selected not in SUPPORTED_PROTOCOLS:
            raise CaptureManagerError(
                f"Unsupported protocol '{protocol}'. Supported values: "
                + ", ".join(SUPPORTED_PROTOCOLS),
                status_code=400,
            )
        return selected

    @staticmethod
    def _validate_interface(interface: str | None) -> str:
        if interface is None or not str(interface).strip():
            raise CaptureManagerError(
                "A network interface is required.", status_code=400
            )

        name = str(interface).strip()
        available: set[str] = set()
        try:
            available.update(get_if_list())
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            available.update(conf.ifaces.keys())
        except Exception:  # pragma: no cover - defensive
            pass

        if name not in available:
            raise CaptureManagerError(
                f"Unknown network interface '{name}'.", status_code=400
            )
        return name

    # ------------------------------------------------------------------
    # Capture engine selection
    # ------------------------------------------------------------------

    @staticmethod
    def _use_dumpcap() -> bool:
        """Use ``dumpcap`` when this process cannot open raw sockets."""

        mode = os.environ.get("NPA_CAPTURE_ENGINE", "auto").strip().lower()
        if mode == "scapy":
            return False
        if mode == "dumpcap":
            return shutil.which("dumpcap") is not None
        # Tests and embedders replace ``AsyncSniffer`` with their own worker;
        # never bypass an explicit replacement.
        if AsyncSniffer is not _SCAPY_ASYNC_SNIFFER:
            return False
        if _has_cap_net_raw():
            return False
        return shutil.which("dumpcap") is not None

    def _build_sniffer(self, interface: str):
        if self._use_dumpcap():
            logger.info("Capturing on %s via dumpcap fallback", interface)
            return DumpcapSniffer(
                interface=interface,
                prn=self._handle_packet,
                lfilter=self._lfilter,
                stop_filter=self._stop_filter,
            )
        return AsyncSniffer(
            iface=interface,
            prn=self._handle_packet,
            store=False,
            lfilter=self._lfilter,
            stop_filter=self._stop_filter,
        )

    # ------------------------------------------------------------------
    # Capture lifecycle
    # ------------------------------------------------------------------

    async def start_capture(
        self,
        interface: str,
        protocol: str = "ALL",
        packet_limit: int = 0,
    ) -> dict[str, Any]:
        selected_protocol = self._validate_protocol(protocol)
        selected_interface = self._validate_interface(interface)

        try:
            limit = int(packet_limit or 0)
        except (TypeError, ValueError):
            raise CaptureManagerError(
                "packet_limit must be a non-negative integer.",
                status_code=400,
            )
        if limit < 0:
            raise CaptureManagerError(
                "packet_limit must be a non-negative integer.",
                status_code=400,
            )

        with self._lock:
            if self._state == "capturing":
                raise CaptureManagerError(
                    "A capture session is already running.", status_code=409
                )

            self._state = "capturing"
            self._interface = selected_interface
            self._protocol = selected_protocol
            self._packet_limit = limit
            self._reset_packet_buffers_locked()
            self._statistics = TrafficStatistics()
            # Fresh detection state per session: baselines learned from a
            # previous capture must not leak into this one.
            self._detection_engine.reset()
            self._started_at = time.time()
            self._stopped_at = None
            self._error = None
            self._last_stats_emit = 0.0
            self._sniffer = None

        try:
            sniffer = self._build_sniffer(selected_interface)
            with self._lock:
                self._sniffer = sniffer
            sniffer.start()
        except Exception as exc:
            with self._lock:
                self._state = "error"
                self._error = _format_exception(exc)
                self._stopped_at = time.time()
                self._sniffer = None
                status = self._status_locked()
                stats = self._statistics_locked()
            self._enqueue("status", status)
            self._enqueue("stats", stats)
            raise CaptureManagerError(
                status["error"], _status_code_for_exception(exc)
            ) from exc

        # Let the worker fail fast (permissions, invalid device, etc.) before
        # reporting a successful start.
        await asyncio.sleep(0.15)

        with self._lock:
            if self._state == "capturing" and sniffer.exception is not None:
                exc = sniffer.exception
                self._state = "error"
                self._error = _format_exception(exc)
                self._stopped_at = time.time()
                self._sniffer = None
                status = self._status_locked()
                stats = self._statistics_locked()
            else:
                status = self._status_locked()
                stats = self._statistics_locked()
                exc = None

        self._enqueue("status", status)
        self._enqueue("stats", stats)

        if status["state"] == "error":
            raise CaptureManagerError(
                status["error"], _status_code_for_exception(exc)
            )

        return status

    async def stop_capture(self) -> dict[str, Any]:
        with self._lock:
            if self._state != "capturing":
                raise CaptureManagerError(
                    "No active capture session to stop.", status_code=409
                )
            sniffer = self._sniffer

        stop_error: BaseException | None = None

        if (
            sniffer is not None
            and sniffer.thread is not None
            and sniffer.thread.is_alive()
        ):
            try:
                await asyncio.to_thread(sniffer.stop, True)
            except Exception as exc:
                # The worker may have stopped itself between the check and the
                # call (for example when packet_limit was reached).
                if "Not running" not in str(exc):
                    stop_error = exc

        if stop_error is None and sniffer is not None:
            stop_error = sniffer.exception

        with self._lock:
            if self._state == "capturing":
                self._state = "error" if stop_error is not None else "stopped"
                self._error = (
                    _format_exception(stop_error)
                    if stop_error is not None
                    else None
                )
                self._stopped_at = time.time()
                self._sniffer = None
            status = self._status_locked()
            stats = self._statistics_locked()

        self._enqueue("status", status)
        self._enqueue("stats", stats)
        return status

    def check_capture_alive(self) -> None:
        """Finalise a session whose worker thread ended on its own."""

        with self._lock:
            if self._state != "capturing":
                return

            sniffer = self._sniffer
            if sniffer is None:
                return

            thread = sniffer.thread
            if thread is None or thread.is_alive():
                return

            exc = sniffer.exception
            self._state = "error" if exc is not None else "stopped"
            self._error = _format_exception(exc) if exc is not None else None
            self._stopped_at = time.time()
            self._sniffer = None

            status = self._status_locked()
            stats = self._statistics_locked()

        self._enqueue("status", status)
        self._enqueue("stats", stats)

    def set_filter(self, protocol: str) -> dict[str, Any]:
        selected = self._validate_protocol(protocol)
        with self._lock:
            self._protocol = selected
            status = self._status_locked()
            stats = self._statistics_locked()

        self._enqueue("status", status)
        self._enqueue("stats", stats)
        return status

    def clear_session(self) -> dict[str, Any]:
        with self._lock:
            if self._state == "capturing":
                raise CaptureManagerError(
                    "Stop the active capture before clearing the session.",
                    status_code=409,
                )

            self._state = "idle"
            self._interface = None
            self._protocol = "ALL"
            self._packet_limit = 0
            self._reset_packet_buffers_locked()
            self._statistics = TrafficStatistics()
            # Clearing a session also clears its alerts and rule baselines.
            self._detection_engine.reset()
            self._started_at = None
            self._stopped_at = None
            self._error = None
            self._sniffer = None
            self._last_stats_emit = 0.0

            status = self._status_locked()
            stats = self._statistics_locked()

        self._enqueue("reset", {})
        self._enqueue("status", status)
        self._enqueue("stats", stats)
        return status

    # ------------------------------------------------------------------
    # Capture worker callbacks (run in the AsyncSniffer thread)
    # ------------------------------------------------------------------

    def _lfilter(self, packet) -> bool:
        with self._lock:
            if self._state != "capturing":
                return False
            protocol = self._protocol

        try:
            return filter_packet(packet, protocol)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Protocol filter failed")
            return False

    def _stop_filter(self, packet) -> bool:
        with self._lock:
            if self._state != "capturing":
                return True
            if self._packet_limit and self._total_packets >= self._packet_limit:
                return True
            return False

    def _handle_packet(self, packet) -> None:
        try:
            with self._lock:
                if self._state != "capturing":
                    return

                # ``lfilter`` already selected packets, but re-check in case the
                # filter changed between the two callbacks.
                if not filter_packet(packet, self._protocol):
                    return

                number = self._total_packets + 1
                summary = packet_summary(packet, number)
                self._statistics.update(packet)
                # Threat detection observes the same accepted packet.  It
                # runs after statistics so a slow/buggy rule can never lose
                # a packet from the normal pipeline, and DetectionEngine
                # isolates rule failures anyway (see detection_engine.py).
                # The returned list contains only alerts that passed
                # deduplication and were actually stored.
                new_alerts = self._detection_engine.process(packet)
                self._total_packets = number
                self._packets.append(packet)
                self._summaries.append(summary)
                # deque(maxlen=...) evicted the oldest entries if the buffer
                # was full; drop their cached details too.
                self._evict_cached_details_locked()

                now = time.monotonic()
                emit_stats = (
                    now - self._last_stats_emit >= 0.5
                    or number == 1
                )
                if emit_stats:
                    self._last_stats_emit = now
                    stats = self._statistics_locked()
                else:
                    stats = None

            self._enqueue("packet", summary)
            if stats is not None:
                self._enqueue("stats", stats)
            # Broadcast newly emitted alerts right after the packet that
            # triggered them, using the same queue/thread-safe path as
            # packet events -- the capture thread never touches sockets.
            for alert in new_alerts:
                self._enqueue("alert", alert.to_dict())
            # Supervised-classifier events (benign and malicious): the ML
            # dashboard consumes these live; malicious ones are *also*
            # alerts above.  Drained from the engine (single-threaded here
            # under the capture lock, so ordering is by flow completion).
            for event in self._detection_engine.pop_ml_events():
                self._enqueue("ml_classification", event)
        except Exception:  # pragma: no cover - never let capture die
            logger.exception("Failed to process a captured packet")

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def get_raw_packets(self) -> list[Any]:
        with self._lock:
            return list(self._packets)

    def export_metadata(self) -> tuple[int, int]:
        with self._lock:
            packets = list(self._packets)
        return len(packets), sum(len(packet) for packet in packets)

    def export_to_temp_file(self) -> tuple[str, str]:
        """Write the current session to a temporary PCAP and return its path."""

        packets = self.get_raw_packets()
        filename = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"

        descriptor, path = tempfile.mkstemp(prefix="npa_", suffix=".pcap")
        os.close(descriptor)
        try:
            # ``analyzer/export.py`` uses the same Scapy ``wrpcap`` primitive;
            # the API writes to a temporary file so no server path is exposed.
            wrpcap(path, packets)
        except Exception:
            try:
                os.remove(path)
            except OSError:
                pass
            raise

        return path, filename

    # ------------------------------------------------------------------
    # WebSocket clients
    # ------------------------------------------------------------------

    def register_client(self, websocket, message_format: str) -> None:
        self._clients[websocket] = (message_format, asyncio.Lock())

    def unregister_client(self, websocket) -> None:
        self._clients.pop(websocket, None)

    def client_count(self) -> int:
        return len(self._clients)

    def init_message(self, message_format: str) -> dict[str, Any]:
        # NOTE: alerts are deliberately not part of this snapshot.  The
        # frontend loads them with GET /api/alerts at boot (and poll), and
        # receives new ones live via "alert" events -- keeping the init
        # payload focused on the packet session it has always described.
        with self._lock:
            status = self._status_locked()
            stats = self._statistics_locked()

        packets = self.get_packets(limit=500, offset=0)
        interfaces = self.list_interfaces()["interfaces"]

        if message_format == "event":
            return {
                "event": "init",
                "data": {
                    "status": status,
                    "stats": stats,
                    "packets": packets,
                    "interfaces": interfaces,
                },
            }

        return {
            "type": "init",
            "status": status,
            "stats": stats,
            "packets": packets,
            "interfaces": interfaces,
        }

    async def send_init(self, websocket, message_format: str) -> None:
        """Send the initial snapshot without racing a broadcast."""

        entry = self._clients.get(websocket)
        message = self.init_message(message_format)
        if entry is None:
            await websocket.send_json(message)
            return

        lock = entry[1]
        async with lock:
            await websocket.send_json(message)

    @staticmethod
    def _format_message(
        message_format: str, kind: str, payload: Any
    ) -> dict[str, Any]:
        if message_format == "event":
            mapping = {
                "packet": "new_packet",
                "stats": "statistics_update",
                "status": "status_update",
                "reset": "session_reset",
                "alert": "alert",
                "alerts_cleared": "alerts_cleared",
                "ml_classification": "ml_classification",
            }
            return {"event": mapping.get(kind, kind), "data": payload}

        mapping = {
            "packet": "packet",
            "stats": "stats",
            "status": "status",
            "reset": "reset",
            "alert": "alert",
            "alerts_cleared": "alerts_cleared",
            "ml_classification": "ml_classification",
        }
        message_type = mapping.get(kind, kind)

        if kind == "packet":
            return {"type": message_type, "packet": payload}
        if kind == "alert":
            # Mirrors the packet shape: {"type":"alert","alert":{...}}.
            return {"type": message_type, "alert": payload}
        if kind == "ml_classification":
            return {"type": message_type, "classification": payload}
        if kind == "stats":
            return {"type": message_type, "stats": payload}
        if kind == "status":
            return {"type": message_type, "status": payload}
        if kind == "reset":
            return {"type": message_type}
        return {"type": message_type, "data": payload}

    async def broadcast(self, kind: str, payload: Any) -> None:
        clients = list(self._clients.items())
        if not clients:
            return

        async def send(websocket, message_format, lock):
            try:
                message = self._format_message(message_format, kind, payload)
                async with lock:
                    await asyncio.wait_for(
                        websocket.send_json(message), timeout=2.0
                    )
            except Exception:
                # A dead or slow client must never stop capture.
                self.unregister_client(websocket)

        await asyncio.gather(
            *(
                send(websocket, message_format, lock)
                for websocket, (message_format, lock) in clients
            ),
            return_exceptions=True,
        )


# The single capture manager used by the FastAPI application.
capture_manager = CaptureManager()
