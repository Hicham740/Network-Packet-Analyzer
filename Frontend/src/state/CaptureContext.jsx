import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  api,
  normaliseSocketMessage,
  websocketUrl,
} from "../services/api";
import { TRACKED_PROTOCOLS } from "../utils/format";

const MAX_BUFFER = 5000;
// Alerts are capped at 1000 by the backend store as well; mirroring that
// cap here keeps browser memory bounded on very noisy captures.
const MAX_ALERTS = 1000;
const STORAGE_KEYS = {
  interface: "npa.interface",
  protocol: "npa.protocol",
  limit: "npa.packetLimit",
};

const emptyProtocols = () =>
  Object.fromEntries(TRACKED_PROTOCOLS.map((name) => [name, 0]));

const emptyStats = () => ({
  totalPackets: 0,
  totalBytes: 0,
  duration: 0,
  protocols: emptyProtocols(),
  series: [],
});

const emptyStatus = () => ({
  state: "idle",
  interface: null,
  protocol: "ALL",
  packetLimit: 0,
  captured: 0,
  startedAt: null,
  elapsed: 0,
  error: null,
});

function readStored(key, fallback) {
  try {
    const value = window.localStorage.getItem(key);
    return value ?? fallback;
  } catch {
    return fallback;
  }
}

function writeStored(key, value) {
  try {
    window.localStorage.setItem(key, String(value));
  } catch {
    /* storage can be unavailable in private mode */
  }
}

function startedAtMs(value) {
  if (!value) return null;
  if (typeof value === "number") {
    return value > 1e12 ? value : value * 1000;
  }
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

function mergeSeriesPoint(points, next, elapsedHint) {
  const deltaPackets = next.totalPackets - (points.__totalPackets ?? 0);
  const deltaBytes = next.totalBytes - (points.__totalBytes ?? 0);
  if (deltaPackets <= 0) return points;

  const last = points[points.length - 1];
  const t = Math.floor(
    next.duration || elapsedHint || (last ? last.t + 1 : 0),
  );

  if (last && last.t === t) {
    last.packets += deltaPackets;
    last.bytes += Math.max(0, deltaBytes);
  } else {
    points.push({
      t,
      packets: deltaPackets,
      bytes: Math.max(0, deltaBytes),
    });
  }
  return points.slice(-120);
}

const CaptureContext = createContext(null);

export function CaptureProvider({ children }) {
  const [mode, setMode] = useState("connecting");
  const [connection, setConnection] = useState("connecting");
  const [loading, setLoading] = useState(true);
  const [backendError, setBackendError] = useState(null);
  const [retryToken, setRetryToken] = useState(0);

  const [interfaces, setInterfaces] = useState([]);
  const [interfacesLoading, setInterfacesLoading] = useState(true);
  const [interfacesError, setInterfacesError] = useState(null);

  const [status, setStatus] = useState(emptyStatus);
  const [stats, setStats] = useState(emptyStats);
  const [series, setSeries] = useState([]);
  const [packets, setPackets] = useState([]);
  const [totalCaptured, setTotalCaptured] = useState(0);
  const [buffered, setBuffered] = useState(0);

  const [selectedInterface, setSelectedInterfaceState] = useState(() =>
    readStored(STORAGE_KEYS.interface, ""),
  );
  const [selectedProtocol, setSelectedProtocolState] = useState(() => {
    const stored = String(readStored(STORAGE_KEYS.protocol, "ALL")).toUpperCase();
    return ["ALL", ...TRACKED_PROTOCOLS].includes(stored) ? stored : "ALL";
  });
  const [packetLimit, setPacketLimitState] = useState(() => {
    const stored = Number(readStored(STORAGE_KEYS.limit, 0));
    return Number.isFinite(stored) && stored >= 0 ? stored : 0;
  });

  const [selectedPacketId, setSelectedPacketId] = useState(null);
  const [details, setDetails] = useState({});
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState(null);

  // Threat-detection alerts (newest first).  Loaded via REST at boot and by
  // polling, merged live from WebSocket "alert" events.
  const [alerts, setAlerts] = useState([]);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [alertsError, setAlertsError] = useState(null);
  const [clearingAlerts, setClearingAlerts] = useState(false);

  // Supervised ML classifier: status snapshot (from /api/ml/status) plus
  // the recent classifications feed (REST recent[] + live WS events).
  // Kept separate from `alerts`: most classified flows are benign and are
  // never stored as alerts, but the ML page still shows them live.
  const [mlStatus, setMlStatus] = useState(null);
  const [mlClassifications, setMlClassifications] = useState([]);
  const [mlLoading, setMlLoading] = useState(true);
  const [mlError, setMlError] = useState(null);

  const [actionError, setActionError] = useState(null);
  const [actionNotice, setActionNotice] = useState(null);

  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState(null);
  const [exportError, setExportError] = useState(null);

  const [nowTick, setNowTick] = useState(Date.now());

  const packetsRef = useRef([]);
  const alertsRef = useRef([]);
  const mlClassificationsRef = useRef([]);
  const lastIdRef = useRef(0);
  const totalCapturedRef = useRef(0);
  const statsRef = useRef(emptyStats());
  const seriesRef = useRef([]);
  const statusRef = useRef(emptyStatus());
  const modeRef = useRef("connecting");
  const detailRequestRef = useRef(0);

  const isCapturing = status.state === "capturing";

  const elapsedSeconds = useMemo(() => {
    if (!isCapturing) return Number(status.elapsed) || 0;
    const start = startedAtMs(status.startedAt);
    if (!start) return Number(status.elapsed) || 0;
    return Math.max(0, (nowTick - start) / 1000);
  }, [isCapturing, nowTick, status.elapsed, status.startedAt]);

  const applyStatus = useCallback((next) => {
    if (!next) return;
    statusRef.current = next;
    setStatus(next);
    if (next.buffered !== undefined) setBuffered(next.buffered);
  }, []);

  const applyStats = useCallback((next, elapsedHint) => {
    if (!next) return;
    const previous = statsRef.current;
    statsRef.current = next;
    setStats(next);

    // ``totalPackets`` is the whole-session count; the server keeps only the
    // most recent frames in its buffer, so never derive ``buffered`` from it.
    // Authoritative buffer sizes arrive in status and packet-list metadata.

    if (next.totalPackets < previous.totalPackets && !next.series?.length) {
      seriesRef.current = [];
      setSeries([]);
      return;
    }

    if (next.series?.length) {
      seriesRef.current = next.series.slice(-120).map((point) => ({ ...point }));
    } else {
      const points = seriesRef.current.map((point) => ({ ...point }));
      points.__totalPackets = previous.totalPackets;
      points.__totalBytes = previous.totalBytes;
      seriesRef.current = mergeSeriesPoint(points, next, elapsedHint);
      for (const point of seriesRef.current) {
        delete point.__totalPackets;
        delete point.__totalBytes;
      }
    }

    totalCapturedRef.current = Math.max(
      totalCapturedRef.current,
      next.totalPackets,
    );
    setTotalCaptured((current) => Math.max(current, next.totalPackets));
    setSeries(seriesRef.current);
  }, []);

  const setCapturedTotal = useCallback((value) => {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return;
    totalCapturedRef.current = Math.max(totalCapturedRef.current, numeric);
    setTotalCaptured((current) => Math.max(current, numeric));
  }, []);

  const resetSession = useCallback(
    (nextStatus = emptyStatus()) => {
      packetsRef.current = [];
      alertsRef.current = [];
      mlClassificationsRef.current = [];
      lastIdRef.current = 0;
      totalCapturedRef.current = 0;
      statsRef.current = emptyStats();
      seriesRef.current = [];
      detailRequestRef.current += 1;

      setPackets([]);
      setAlerts([]);
      setMlClassifications([]);
      setTotalCaptured(0);
      setBuffered(0);
      setStats(emptyStats());
      setSeries([]);
      setSelectedPacketId(null);
      setDetails({});
      setDetailLoading(false);
      setDetailError(null);
      applyStatus(nextStatus);
    },
    [applyStatus],
  );

  const applyPackets = useCallback((payload) => {
    if (!payload) return;

    const list = Array.isArray(payload) ? payload : payload.packets || [];
    const meta = Array.isArray(payload) ? null : payload;

    if (meta) {
      if (meta.total !== undefined) setCapturedTotal(meta.total);
      if (meta.buffered !== undefined) setBuffered(meta.buffered);
    }

    if (!list.length) return;

    const seen = new Set(packetsRef.current.map((packet) => String(packet.id)));
    const fresh = list
      .map((packet) => packet)
      .filter((packet) => packet && !seen.has(String(packet.id)));

    if (!fresh.length) return;

    let next = packetsRef.current.concat(fresh);
    if (next.length > MAX_BUFFER) next = next.slice(-MAX_BUFFER);
    packetsRef.current = next;
    setPackets(next);

    const last = fresh[fresh.length - 1];
    const lastId = Number(last?.id ?? last?.number);
    if (Number.isFinite(lastId)) {
      lastIdRef.current = Math.max(lastIdRef.current, lastId);
    }
    if (!meta?.total) {
      setCapturedTotal(
        Math.max(
          totalCapturedRef.current,
          ...fresh.map((packet) => Number(packet.number) || 0),
        ),
      );
    }
  }, [setCapturedTotal]);

  /* ---------------------------------------------------------------- */
  /* Threat-detection alerts                                           */
  /* ---------------------------------------------------------------- */

  // Merge alerts into the store, newest first, deduplicated by id.
  // Deduplication matters because the same alert can arrive twice: once as
  // a live WebSocket push and once in the next REST poll (or only in the
  // poll, if the socket was down).  Alert ids are sequential on the
  // backend, so sorting by descending id == chronological newest-first.
  //
  // `replace: true` is used for authoritative REST fetches (boot/poll):
  // the fetched list is the backend's full current store, so alerts that
  // were cleared elsewhere disappear instead of lingering forever.
  const applyAlerts = useCallback((incoming, { replace = false } = {}) => {
    const list = Array.isArray(incoming) ? incoming : incoming?.alerts || [];
    const byId = new Map();

    if (!replace) {
      for (const existing of alertsRef.current) byId.set(String(existing.id), existing);
    }
    for (const alert of list) {
      if (alert) byId.set(String(alert.id), alert);
    }

    const next = [...byId.values()]
      .sort((a, b) => Number(b.id) - Number(a.id))
      .slice(0, MAX_ALERTS);
    alertsRef.current = next;
    setAlerts(next);
  }, []);

  // Load the backend's current alert store.  Failures are reported through
  // alertsError (page-level strip) rather than failing the whole app boot:
  // capture itself must keep working when only this endpoint is broken.
  const fetchAlerts = useCallback(
    async (params = {}) => {
      setAlertsLoading(true);
      try {
        const result = await api.getAlerts({ limit: MAX_ALERTS, ...params });
        applyAlerts(result.alerts, { replace: true });
        setAlertsError(null);
        return true;
      } catch (error) {
        setAlertsError(error?.message || "Unable to load alerts.");
        return false;
      } finally {
        setAlertsLoading(false);
      }
    },
    [applyAlerts],
  );

  // Merge classifications, newest first, deduplicated by flow id.  The
  // same flow verdict can arrive via WebSocket and again in the next
  // /api/ml/status poll, so dedup is essential (same pattern as alerts).
  const applyMlClassifications = useCallback((incoming) => {
    const list = Array.isArray(incoming) ? incoming : incoming?.recent || incoming?.classifications || [];
    if (!list.length) return;
    const keyOf = (c) =>
      c.flowId !== null && c.flowId !== undefined
        ? `flow-${c.flowId}`
        : `${c.sourceIp}:${c.sourcePort}->${c.destinationIp}:${c.destinationPort}@${c.timestamp}`;
    const byKey = new Map(mlClassificationsRef.current.map((c) => [keyOf(c), c]));
    for (const item of list) {
      if (item) byKey.set(keyOf(item), item);
    }
    const next = [...byKey.values()]
      .sort((a, b) => (b.timestamp - a.timestamp) || ((Number(b.flowId) || 0) - (Number(a.flowId) || 0)))
      .slice(0, 200);
    mlClassificationsRef.current = next;
    setMlClassifications(next);
  }, []);

  // Authoritative ML status refresh: replaces the feed with the backend's
  // recent window (WS pushes merge back in afterwards by flow id).
  const fetchMlStatus = useCallback(async () => {
    setMlLoading(true);
    try {
      const status = await api.getMlStatus();
      setMlStatus(status);
      if (status.recent?.length) {
        mlClassificationsRef.current = [];
        applyMlClassifications(status.recent);
      }
      setMlError(null);
      return true;
    } catch (error) {
      setMlError(error?.message || "Unable to load ML status.");
      return false;
    } finally {
      setMlLoading(false);
    }
  }, [applyMlClassifications]);

  const clearAlerts = useCallback(async () => {
    setClearingAlerts(true);
    setActionError(null);
    try {
      await api.clearAlerts();
      alertsRef.current = [];
      setAlerts([]);
      setAlertsError(null);
      setActionNotice("All detection alerts cleared.");
      return true;
    } catch (error) {
      setActionError(error?.message || "Unable to clear alerts.");
      return false;
    } finally {
      setClearingAlerts(false);
    }
  }, []);

  const handleServerMessage = useCallback(
    (raw) => {
      const message = normaliseSocketMessage(raw);
      if (!message) return;

      if (message.type === "reset") {
        resetSession(emptyStatus());
        return;
      }

      if (message.type === "error") {
        setActionError(message.message);
        return;
      }

      // Live detection alert: merge (dedup by id handles the REST poll
      // delivering the same alert a moment later).
      if (message.type === "alert" && message.alert) {
        applyAlerts([message.alert]);
        return;
      }

      // Alerts were cleared via the API (possibly by another client).
      if (message.type === "alerts_cleared") {
        alertsRef.current = [];
        setAlerts([]);
        return;
      }

      // Live supervised-classifier verdict for a completed flow.
      if (message.type === "ml_classification" && message.classification) {
        applyMlClassifications([message.classification]);
        return;
      }

      if (
        message.type === "init" &&
        message.stats &&
        message.stats.totalPackets < totalCapturedRef.current
      ) {
        resetSession(message.status || emptyStatus());
      }

      if (message.interfaces?.length) {
        setInterfaces(message.interfaces);
      }
      if (message.status) applyStatus(message.status);
      if (message.stats) {
        applyStats(message.stats, message.status?.elapsed ?? statusRef.current.elapsed);
      }
      if (message.packets) applyPackets(message.packets);
      if (message.alerts) applyAlerts(message.alerts.alerts);
    },
    [applyAlerts, applyMlClassifications, applyPackets, applyStats, applyStatus, resetSession],
  );

  /* ---------------------------------------------------------------- */
  /* Initial contact with the backend                                  */
  /* ---------------------------------------------------------------- */

  useEffect(() => {
    let cancelled = false;

    const boot = async () => {
      setLoading(true);
      setMode("connecting");
      modeRef.current = "connecting";
      setConnection("connecting");
      setBackendError(null);
      setActionError(null);

      try {
        const statusResult = await api.getStatus();
        if (cancelled) return;

        setMode("live");
        modeRef.current = "live";
        setConnection("polling");
        applyStatus(statusResult);

        const [interfaceResult, statsResult, packetResult, alertResult, mlResult] =
          await Promise.allSettled([
            api.getInterfaces(),
            api.getStats(),
            api.getPackets({ limit: 500 }),
            api.getAlerts({ limit: MAX_ALERTS }),
            api.getMlStatus(),
          ]);

        if (cancelled) return;

        if (interfaceResult.status === "fulfilled") {
          setInterfaces(interfaceResult.value);
          setInterfacesError(null);
        } else {
          setInterfacesError(interfaceResult.reason?.message || "Unable to list interfaces.");
        }

        if (statsResult.status === "fulfilled") {
          applyStats(statsResult.value, statusResult.elapsed);
        }

        if (packetResult.status === "fulfilled") {
          const result = packetResult.value;
          setBuffered(result.buffered);
          setCapturedTotal(Math.max(result.total, result.packets.length));
          applyPackets(result);
        }

        // Alerts load alongside everything else, but a failure here only
        // sets the alerts-page error -- boot itself already succeeded.
        if (alertResult.status === "fulfilled") {
          applyAlerts(alertResult.value.alerts, { replace: true });
          setAlertsError(null);
        } else {
          setAlertsError(
            alertResult.reason?.message || "Unable to load alerts.",
          );
        }
        setAlertsLoading(false);

        // ML classifier status/recent flows load non-fatally, like alerts.
        if (mlResult.status === "fulfilled") {
          setMlStatus(mlResult.value);
          if (mlResult.value.recent?.length) {
            applyMlClassifications(mlResult.value.recent);
          }
          setMlError(null);
        } else {
          setMlError(mlResult.reason?.message || "Unable to load ML status.");
        }
        setMlLoading(false);

        setInterfacesLoading(false);
        setLoading(false);
      } catch (error) {
        if (cancelled) return;

        modeRef.current = "offline";
        setMode("offline");
        setConnection("offline");
        const reason = String(error?.message || "");
        setBackendError(
          /not found|404|failed to fetch|networkerror/i.test(reason)
            ? "no capture API detected at /api"
            : reason || "Capture service is unreachable.",
        );
        setInterfaces([]);
        setInterfacesError(null);
        setInterfacesLoading(false);
        setAlerts([]);
        alertsRef.current = [];
        setAlertsError(reason || "Capture service is unreachable.");
        setAlertsLoading(false);
        setMlStatus(null);
        mlClassificationsRef.current = [];
        setMlClassifications([]);
        setMlError(reason || "Capture service is unreachable.");
        setMlLoading(false);
        setLoading(false);
      }
    };

    boot();

    return () => {
      cancelled = true;
    };
  }, [
    applyAlerts,
    applyMlClassifications,
    applyPackets,
    applyStats,
    applyStatus,
    retryToken,
    setCapturedTotal,
  ]);

  /* ---------------------------------------------------------------- */
  /* WebSocket + REST polling fallback                                 */
  /* ---------------------------------------------------------------- */

  useEffect(() => {
    if (mode !== "live") return undefined;

    let closed = false;
    let socket = null;
    let retryTimer = null;
    let pollBusy = false;

    const poll = async () => {
      if (closed || pollBusy) return;
      pollBusy = true;
      try {
        const [nextStatus, nextStats] = await Promise.all([
          api.getStatus(),
          api.getStats(),
        ]);

        if (closed) return;

        if (nextStats.totalPackets < totalCapturedRef.current) {
          resetSession(nextStatus);
          const fresh = await api.getPackets({ limit: 500 });
          if (closed) return;
          applyPackets(fresh);
          applyStats(nextStats, nextStatus.elapsed);
        } else {
          applyStatus(nextStatus);
          applyStats(nextStats, nextStatus.elapsed);
          if (nextStats.totalPackets > totalCapturedRef.current) {
            const fresh = await api.getPackets({
              after: lastIdRef.current,
              limit: 500,
            });
            if (closed) return;
            applyPackets(fresh);
          }
        }

        // Alerts REST fallback: every poll replaces the list with the
        // backend's authoritative store.  This covers alerts that arrived
        // while the WebSocket was down, and propagates deletions (clear)
        // made by other clients.  Failures here are non-fatal: the packet
        // pipeline above already succeeded, and WS pushes keep working.
        try {
          const alertResult = await api.getAlerts({ limit: MAX_ALERTS });
          if (closed) return;
          applyAlerts(alertResult.alerts, { replace: true });
          setAlertsError(null);
        } catch (error) {
          if (!closed) {
            setAlertsError(error?.message || "Unable to load alerts.");
          }
        }

        // ML status REST fallback (same pattern): authoritative totals +
        // recent window replace/merge-by-flow-id, non-fatally.
        try {
          const mlResult = await api.getMlStatus();
          if (closed) return;
          setMlStatus(mlResult);
          if (mlResult.recent?.length) {
            mlClassificationsRef.current = [];
            applyMlClassifications(mlResult.recent);
          }
          setMlError(null);
        } catch (error) {
          if (!closed) {
            setMlError(error?.message || "Unable to load ML status.");
          }
        }

        setConnection((current) =>
          current === "live" ? current : "polling",
        );
      } catch {
        if (!closed) setConnection("offline");
      } finally {
        pollBusy = false;
      }
    };

    const connect = () => {
      if (closed) return;
      try {
        socket = new WebSocket(websocketUrl());
      } catch {
        setConnection("polling");
        return;
      }

      socket.onopen = () => {
        if (!closed) setConnection("live");
      };

      socket.onmessage = (event) => {
        try {
          handleServerMessage(JSON.parse(event.data));
        } catch {
          /* ignore malformed frames */
        }
      };

      socket.onerror = () => {
        try {
          socket?.close();
        } catch {
          /* noop */
        }
      };

      socket.onclose = () => {
        socket = null;
        if (closed) return;
        setConnection("polling");
        retryTimer = setTimeout(connect, 3000);
      };
    };

    connect();
    const pollTimer = setInterval(poll, 4000);
    const initialPoll = setTimeout(poll, 1200);

    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      clearInterval(pollTimer);
      clearTimeout(initialPoll);
      if (socket) {
        try {
          socket.close();
        } catch {
          /* noop */
        }
      }
    };
  }, [applyAlerts, applyMlClassifications, applyPackets, applyStats, applyStatus, handleServerMessage, mode, resetSession]);

  /* ---------------------------------------------------------------- */
  /* Clock + interface selection                                       */
  /* ---------------------------------------------------------------- */

  useEffect(() => {
    if (!isCapturing) return undefined;
    const timer = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [isCapturing]);

  useEffect(() => {
    if (!interfaces.length) return;
    setSelectedInterfaceState((current) => {
      if (current && interfaces.some((item) => item.name === current)) {
        return current;
      }
      const fromStatus = statusRef.current.interface;
      const preferred =
        (fromStatus && interfaces.find((item) => item.name === fromStatus)?.name) ||
        interfaces.find((item) => !item.loopback)?.name ||
        interfaces[0].name;
      writeStored(STORAGE_KEYS.interface, preferred);
      return preferred;
    });
  }, [interfaces]);

  useEffect(() => {
    if (!actionNotice) return undefined;
    const timer = setTimeout(() => setActionNotice(null), 5000);
    return () => clearTimeout(timer);
  }, [actionNotice]);

  /* ---------------------------------------------------------------- */
  /* Actions                                                           */
  /* ---------------------------------------------------------------- */

  const setSelectedInterface = useCallback((name) => {
    setSelectedInterfaceState(name);
    writeStored(STORAGE_KEYS.interface, name);
  }, []);

  const setSelectedProtocol = useCallback((protocol) => {
    const next = String(protocol || "ALL").toUpperCase();
    setSelectedProtocolState(next);
    writeStored(STORAGE_KEYS.protocol, next);
  }, []);

  const setPacketLimit = useCallback((value) => {
    const numeric = Math.max(0, Number(value) || 0);
    setPacketLimitState(numeric);
    writeStored(STORAGE_KEYS.limit, numeric);
  }, []);

  const startCapture = useCallback(
    async (overrides = {}) => {
      const iface = overrides.interface ?? selectedInterface;
      const protocol = (overrides.protocol ?? selectedProtocol).toUpperCase();
      const limit = Number(overrides.packetLimit ?? packetLimit) || 0;

      if (!iface) {
        setActionError("Select a network interface before starting capture.");
        return false;
      }

      if (statusRef.current.state === "capturing") {
        setActionError("A capture session is already running.");
        return false;
      }

      setActionError(null);
      setActionNotice(null);

      if (modeRef.current !== "live") {
        setActionError("Capture service is unavailable. Start the backend and retry.");
        return false;
      }

      try {
        let nextStatus = await api.startCapture({
          interface: iface,
          protocol,
          packetLimit: limit,
        });
        if (nextStatus.state !== "capturing") {
          nextStatus = {
            ...nextStatus,
            state: "capturing",
            interface: iface,
            protocol,
            packetLimit: limit,
            startedAt: nextStatus.startedAt || Date.now() / 1000,
          };
        }
        resetSession(nextStatus);
        const statsResult = await api.getStats().catch(() => null);
        if (statsResult) applyStats(statsResult, 0);

        setSelectedInterface(iface);
        setSelectedProtocol(protocol);
        setPacketLimit(limit);
        setActionNotice(`Capture started on ${iface}.`);
        return true;
      } catch (error) {
        setActionError(error?.message || "Unable to start capture.");
        return false;
      }
    },
    [
      applyStats,
      packetLimit,
      resetSession,
      selectedInterface,
      selectedProtocol,
      setPacketLimit,
      setSelectedInterface,
      setSelectedProtocol,
    ],
  );

  const stopCapture = useCallback(async () => {
    setActionError(null);
    try {
      const stoppedStatus = await api.stopCapture();
      // The stop response omits ``started_at``; keep the known start time so
      // the session metadata stays populated until the next status poll.
      const nextStatus = {
        ...stoppedStatus,
        startedAt: stoppedStatus.startedAt ?? statusRef.current.startedAt,
      };
      applyStatus(nextStatus);
      const statsResult = await api.getStats().catch(() => null);
      if (statsResult) applyStats(statsResult, nextStatus.elapsed);
      setActionNotice("Capture stopped. Captured packets remain available.");
      return true;
    } catch (error) {
      setActionError(error?.message || "Unable to stop capture.");
      return false;
    }
  }, [applyStats, applyStatus]);

  const setCaptureFilter = useCallback(
    async (protocol) => {
      const next = String(protocol || "ALL").toUpperCase();
      setSelectedProtocol(next);
      setActionError(null);

      const capturing = statusRef.current.state === "capturing";

      try {
        if (capturing) {
          await api.setFilter(next);
          const nextStatus = {
            ...statusRef.current,
            protocol: next,
          };
          applyStatus(nextStatus);
          setActionNotice(`Capture filter applied: ${next}.`);
        }
      } catch (error) {
        setActionError(error?.message || "Unable to change the capture filter.");
      }
    },
    [applyStatus, setSelectedProtocol],
  );

  const clearCapture = useCallback(async () => {
    setActionError(null);
    try {
      // The backend refuses to clear an active session (409). Stop it first so
      // the Settings "Clear capture session" flow works while capturing.
      if (statusRef.current.state === "capturing") {
        await api.stopCapture();
      }
      await api.clearCapture();
      resetSession(emptyStatus());
      setActionNotice("Capture session cleared.");
      return true;
    } catch (error) {
      setActionError(error?.message || "Unable to clear the capture session.");
      return false;
    }
  }, [resetSession]);

  const refreshInterfaces = useCallback(async () => {
    setInterfacesLoading(true);
    setInterfacesError(null);
    try {
      setInterfaces(await api.getInterfaces());
    } catch (error) {
      setInterfacesError(error?.message || "Unable to list network interfaces.");
    } finally {
      setInterfacesLoading(false);
    }
  }, []);

  const selectPacket = useCallback(
    async (id) => {
      if (id === null || id === undefined) {
        setSelectedPacketId(null);
        setDetailLoading(false);
        setDetailError(null);
        return;
      }

      const key = String(id);
      setSelectedPacketId(id);
      setDetailError(null);

      if (details[key]) {
        setDetailLoading(false);
        return;
      }

      const requestId = detailRequestRef.current + 1;
      detailRequestRef.current = requestId;
      setDetailLoading(true);

      try {
        const detail = await api.getPacket(id);
        if (detailRequestRef.current === requestId) {
          setDetails((current) => ({ ...current, [key]: detail }));
        }
      } catch (error) {
        if (detailRequestRef.current === requestId) {
          setDetailError(error?.message || "Unable to load packet details.");
        }
      } finally {
        if (detailRequestRef.current === requestId) {
          setDetailLoading(false);
        }
      }
    },
    [details],
  );

  const exportCapture = useCallback(async () => {
    setExporting(true);
    setExportError(null);
    try {
      const result = await api.exportPcap();
      setLastExport(result);
      return result;
    } catch (error) {
      setExportError(error?.message || "Unable to export captured packets.");
      return null;
    } finally {
      setExporting(false);
    }
  }, []);

  const resetExport = useCallback(() => {
    setExportError(null);
    setLastExport(null);
  }, []);

  const retryBackend = useCallback(() => {
    setRetryToken((value) => value + 1);
  }, []);

  const selectedPacket = packets.find(
    (packet) => String(packet.id) === String(selectedPacketId),
  );
  const selectedDetail =
    selectedPacketId !== null
      ? details[String(selectedPacketId)] || null
      : null;

  const value = useMemo(
    () => ({
      mode,
      connection,
      loading,
      backendError,
      retryBackend,

      interfaces,
      interfacesLoading,
      interfacesError,
      refreshInterfaces,

      status,
      stats,
      series,
      packets,
      totalCaptured,
      buffered,
      elapsedSeconds,
      isCapturing,

      selectedInterface,
      setSelectedInterface,
      selectedProtocol,
      setSelectedProtocol,
      packetLimit,
      setPacketLimit,

      startCapture,
      stopCapture,
      setCaptureFilter,
      clearCapture,

      alerts,
      alertsLoading,
      alertsError,
      clearingAlerts,
      fetchAlerts,
      clearAlerts,

      mlStatus,
      mlClassifications,
      mlLoading,
      mlError,
      fetchMlStatus,

      selectedPacketId,
      selectedPacket,
      selectedDetail,
      selectPacket,
      detailLoading,
      detailError,

      exporting,
      lastExport,
      exportError,
      exportCapture,
      resetExport,

      actionError,
      actionNotice,
      dismissActionError: () => setActionError(null),
      dismissNotice: () => setActionNotice(null),
    }),
    [
      actionError,
      actionNotice,
      alerts,
      alertsError,
      alertsLoading,
      backendError,
      buffered,
      clearAlerts,
      fetchAlerts,
      clearingAlerts,
      mlStatus,
      mlClassifications,
      mlLoading,
      mlError,
      fetchMlStatus,
      clearCapture,
      connection,
      detailError,
      detailLoading,
      elapsedSeconds,
      exportCapture,
      exportError,
      exporting,
      interfaces,
      interfacesError,
      interfacesLoading,
      isCapturing,
      lastExport,
      loading,
      mode,
      packetLimit,
      packets,
      refreshInterfaces,
      resetExport,
      retryBackend,
      selectPacket,
      selectedDetail,
      selectedInterface,
      selectedPacketId,
      selectedPacket,
      selectedProtocol,
      series,
      setCaptureFilter,
      setPacketLimit,
      setSelectedInterface,
      setSelectedProtocol,
      startCapture,
      stats,
      status,
      stopCapture,
      totalCaptured,
    ],
  );

  return <CaptureContext.Provider value={value}>{children}</CaptureContext.Provider>;
}

export function useCapture() {
  const context = useContext(CaptureContext);
  if (!context) throw new Error("useCapture must be used inside CaptureProvider");
  return context;
}
