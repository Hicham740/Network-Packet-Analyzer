"""Bounded, thread-safe storage for detection alerts.

The capture thread *adds* alerts while the FastAPI thread simultaneously
*reads* them for ``GET /api/alerts``.  A single ``threading.RLock`` makes
those two sides safe without involving asyncio primitives, which would be
wrong to use from the sniffer thread.

Two protections live here, before any alert reaches the API:

1. **Bounded size.**  During a real flood an attacker could otherwise force
   the analyzer to collect alerts forever and exhaust memory.  We keep only
   the newest ``max_alerts`` alerts (oldest are discarded), which is the
   right trade-off for a live monitoring tool: recent alerts matter most.
2. **Deduplication with a cooldown.**  A port scan produces one candidate
   alert for *every* probed packet after the threshold is crossed.  Storing
   all of them would bury the operator.  Instead, the same
   ``(threat_type, source_ip, destination_ip)`` key is suppressed for
   ``cooldown_seconds`` -- *unless* the new alert is more severe, in which
   case it is an escalation and is always delivered immediately.
"""

from __future__ import annotations

import collections
import threading

from detection.models import Alert, DetectionStatus, Severity, ThreatType

# A deduplication key identifies "the same incident" from the operator's
# point of view: same kind of threat, same victim, same suspected attacker.
_DedupKey = tuple[ThreatType, str | None, str | None]


class AlertManager:
    """Store alerts, apply deduplication, and answer API queries.

    Parameters
    ----------
    max_alerts:
        Maximum alerts retained.  Older alerts beyond this cap are dropped.
    cooldown_seconds:
        Minimum seconds between two alerts with the same key and equal or
        lower severity.  ``0`` disables suppression (useful in tests).
    max_dedup_entries:
        Memory bound for the deduplication memory itself.  ``_last_emitted``
        would otherwise grow by one entry for every distinct
        (type, source, destination) pair ever seen -- on a long capture with
        Internet-wide traffic that is unbounded.  Expired entries (older
        than the cooldown) are pruned first, then the oldest entries, so the
        bound never changes behaviour for recent incidents.
    """

    def __init__(
        self,
        max_alerts: int = 1000,
        cooldown_seconds: float = 60.0,
        max_dedup_entries: int = 4096,
    ) -> None:
        if max_alerts < 1:
            raise ValueError("max_alerts must be at least 1")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        if max_dedup_entries < 1:
            raise ValueError("max_dedup_entries must be at least 1")

        self._max_alerts = max_alerts
        self._cooldown_seconds = cooldown_seconds
        self._max_dedup_entries = max_dedup_entries
        self._lock = threading.RLock()
        # deque gives O(1) eviction of the oldest alert once the cap is hit.
        self._alerts: collections.deque[Alert] = collections.deque(maxlen=max_alerts)
        self._by_id: dict[int, Alert] = {}
        # (key) -> (timestamp, severity rank) of the last *emitted* alert.
        self._last_emitted: dict[_DedupKey, tuple[float, int]] = {}
        self._next_id = 1

    # ------------------------------------------------------------------
    # Writing (capture thread)
    # ------------------------------------------------------------------

    def add(self, alert: Alert) -> Alert | None:
        """Store ``alert`` unless it is a duplicate inside the cooldown.

        Returns the stored alert (with its freshly assigned ``id``), or
        ``None`` when the alert was suppressed as a duplicate.  Returning
        ``None`` instead of raising keeps the capture path simple: a
        suppressed duplicate is normal operation, not an error.
        """

        key: _DedupKey = (alert.threat_type, alert.source_ip, alert.destination_ip)

        with self._lock:
            last = self._last_emitted.get(key)
            if last is not None and self._cooldown_seconds > 0:
                last_timestamp, last_rank = last
                inside_cooldown = (
                    alert.timestamp - last_timestamp < self._cooldown_seconds
                )
                # Escalations always pass: an incident that just became
                # "confirmed" is new information even inside the cooldown.
                if inside_cooldown and alert.severity.rank <= last_rank:
                    return None

            alert.id = self._next_id
            self._next_id += 1

            # deque(maxlen=...) silently evicts the leftmost (oldest) item;
            # keep the id index in sync with whatever it evicted.
            if len(self._alerts) == self._max_alerts:
                evicted = self._alerts[0]
                self._by_id.pop(evicted.id, None)

            self._alerts.append(alert)
            self._by_id[alert.id] = alert
            self._last_emitted[key] = (alert.timestamp, alert.severity.rank)
            self._bound_dedup_memory(alert.timestamp)
            return alert

    def _bound_dedup_memory(self, now: float) -> None:
        """Keep ``_last_emitted`` bounded without changing recent behaviour.

        Called (with the lock held) after inserting a new dedup entry.
        Entries older than the cooldown no longer suppress anything, so they
        are removed first.  Only if still over the cap do we evict the
        oldest entries -- those belong to incidents quiet for the longest
        time, whose suppression value is lowest anyway.
        """

        if len(self._last_emitted) <= self._max_dedup_entries:
            return

        cutoff = now - self._cooldown_seconds
        expired = [
            key for key, (ts, _rank) in self._last_emitted.items() if ts < cutoff
        ]
        for key in expired:
            del self._last_emitted[key]

        while len(self._last_emitted) > self._max_dedup_entries:
            oldest_key = min(self._last_emitted, key=lambda k: self._last_emitted[k][0])
            del self._last_emitted[oldest_key]

    # ------------------------------------------------------------------
    # Reading (API thread)
    # ------------------------------------------------------------------

    def get_alerts(
        self,
        limit: int = 100,
        severity: Severity | None = None,
        threat_type: ThreatType | None = None,
        status: DetectionStatus | None = None,
    ) -> list[Alert]:
        """Return matching alerts, newest first, capped at ``limit``.

        Newest-first matches how an operator triages incidents: the most
        recent suspicious activity is at the top of the list.
        """

        with self._lock:
            result = [
                alert
                for alert in reversed(self._alerts)  # newest first
                if (severity is None or alert.severity == severity)
                and (threat_type is None or alert.threat_type == threat_type)
                and (status is None or alert.status == status)
            ]
            return result[:limit] if limit > 0 else result

    def get_alert(self, alert_id: int) -> Alert | None:
        """Return one alert by id, or ``None`` if it does not exist."""

        with self._lock:
            return self._by_id.get(alert_id)

    def clear(self) -> int:
        """Remove every stored alert and all deduplication memory.

        Returns how many alerts were removed so the API can report it.
        Ids restart at 1 afterwards, which keeps ids predictable within one
        capture session -- the same convention the packet numbering uses.
        """

        with self._lock:
            removed = len(self._alerts)
            self._alerts.clear()
            self._by_id.clear()
            self._last_emitted.clear()
            self._next_id = 1
            return removed

    def __len__(self) -> int:
        with self._lock:
            return len(self._alerts)
