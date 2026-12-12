import {
  TRACKED_PROTOCOLS,
  formatEpoch,
  formatNumber,
  protocolTotal,
} from "../utils/format";

const API_BASE = (import.meta.env.VITE_API_BASE || "/api").replace(/\/+$/, "");

/* ------------------------------------------------------------------ */
/* Normalisers                                                         */
/* ------------------------------------------------------------------ */

const asNumber = (value, fallback = 0) => {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
};

// Backend sends "Other" while every other protocol is uppercase. Canonicalise
// case-insensitively to the TRACKED_PROTOCOLS spelling so lookups such as
// protocols["Other"] (donut, stats cards) do not silently drop those packets.
const CANONICAL_PROTOCOLS = Object.fromEntries(
  TRACKED_PROTOCOLS.map((name) => [name.toUpperCase(), name]),
);
function canonicalProtocol(name) {
  const upper = String(name || "").toUpperCase();
  return CANONICAL_PROTOCOLS[upper] || upper;
}

function normaliseStatus(raw = {}) {
  const state = String(raw.state || raw.status || "idle").toLowerCase();
  const valid = ["idle", "capturing", "stopped", "error"];
  return {
    state: valid.includes(state) ? state : "idle",
    interface: raw.interface ?? raw.iface ?? raw.selected_interface ?? null,
    protocol: String(raw.protocol || raw.filter || "ALL").toUpperCase(),
    packetLimit: asNumber(raw.packet_limit ?? raw.limit, 0),
    captured: asNumber(raw.captured ?? raw.packet_count ?? raw.total_packets, 0),
    buffered: asNumber(raw.buffered ?? raw.total_packets, 0),
    startedAt: raw.started_at ?? raw.start_time ?? null,
    elapsed: asNumber(raw.elapsed ?? raw.duration_seconds ?? raw.elapsed_seconds, 0),
    error: raw.error ?? raw.error_message ?? null,
  };
}

function normaliseProtocolMap(rawProtocols) {
  const result = Object.fromEntries(TRACKED_PROTOCOLS.map((name) => [name, 0]));
  if (Array.isArray(rawProtocols)) {
    for (const entry of rawProtocols) {
      const name = canonicalProtocol(entry.protocol ?? entry.name ?? "");
      if (!name) continue;
      result[name] = asNumber(entry.count ?? entry.packets ?? entry.value, 0);
    }
  } else if (rawProtocols && typeof rawProtocols === "object") {
    for (const [name, count] of Object.entries(rawProtocols)) {
      result[canonicalProtocol(name)] = asNumber(count, 0);
    }
  }

  return result;
}

function normaliseSeries(rawSeries) {
  if (!Array.isArray(rawSeries)) return null;
  return rawSeries.map((point, index) => ({
    t: asNumber(point.t ?? point.time ?? point.second ?? point.elapsed, index),
    packets: asNumber(point.packets ?? point.count ?? point.value, 0),
    bytes: asNumber(point.bytes ?? point.data ?? point.size, 0),
  }));
}

function normaliseStats(raw = {}) {
  const protocols = normaliseProtocolMap(raw.protocols);
  const totalPackets = asNumber(
    raw.total_packets ?? raw.totalPackets ?? raw.packets,
    protocolTotal(protocols),
  );

  return {
    totalPackets,
    totalBytes: asNumber(raw.total_bytes ?? raw.totalBytes ?? raw.bytes, 0),
    duration: asNumber(
      raw.duration_seconds ?? raw.duration ?? raw.elapsed_seconds ?? raw.elapsed,
      0,
    ),
    protocols,
    series: normaliseSeries(
      raw.series ?? raw.timeline ?? raw.traffic_series ?? raw.traffic,
    ),
  };
}

function normaliseInterface(raw = {}) {
  const name = raw.name ?? raw.interface ?? raw.iface ?? raw.device;
  return {
    name,
    description:
      raw.description ?? raw.desc ?? raw.friendly_name ?? raw.label ?? name,
    ip: raw.ip ?? raw.ipv4 ?? raw.address ?? null,
    mac: raw.mac ?? raw.mac_address ?? null,
    loopback: Boolean(raw.loopback ?? name === "lo"),
  };
}

function normaliseInterfaceList(raw) {
  const list = Array.isArray(raw) ? raw : raw?.interfaces;
  if (!Array.isArray(list)) return [];
  return list
    .map(normaliseInterface)
    .filter((item) => item.name)
    .sort((a, b) => {
      if (a.loopback !== b.loopback) return a.loopback ? 1 : -1;
      return String(a.name).localeCompare(String(b.name));
    });
}

function normalisePacket(raw = {}) {
  const id = raw.id ?? raw.packet_id ?? raw.number ?? raw.no;
  const time = asNumber(raw.time ?? raw.timestamp ?? raw.captured_at, 0);
  const source = raw.source ?? raw.src ?? raw.src_ip ?? raw.ip?.source_ip ?? "";
  const destination =
    raw.destination ?? raw.dst ?? raw.dst_ip ?? raw.ip?.destination_ip ?? "";

  return {
    id: id ?? `${time}-${Math.random().toString(16).slice(2)}`,
    number: asNumber(raw.number ?? raw.no ?? id, 0),
    time,
    timeLabel: time
      ? formatEpoch(time)
      : String(raw.time_label ?? raw.time_str ?? "--:--:--"),
    protocol: canonicalProtocol(raw.protocol ?? raw.proto ?? "Other"),
    source: String(source || "—"),
    destination: String(destination || "—"),
    srcPort: raw.src_port ?? raw.source_port ?? null,
    dstPort: raw.dst_port ?? raw.destination_port ?? null,
    length: asNumber(raw.length ?? raw.size ?? raw.frame_length, 0),
    info: raw.info ?? raw.summary ?? raw.description ?? "",
  };
}

function normalisePacketList(raw) {
  const list = Array.isArray(raw) ? raw : raw?.packets;
  const packets = Array.isArray(list) ? list.map(normalisePacket) : [];
  const meta = Array.isArray(raw) ? {} : raw || {};
  return {
    packets,
    total: asNumber(meta.total ?? meta.total_packets, packets.length),
    buffered: asNumber(meta.buffered ?? meta.available, packets.length),
    dropped: asNumber(meta.dropped, 0),
  };
}

function hexFromBytes(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function normalisePayload(rawPayload, fallbackLength = 0) {
  if (rawPayload === null || rawPayload === undefined) return null;

  let hex = "";
  let ascii = "";
  let length = asNumber(rawPayload.length, fallbackLength);

  if (typeof rawPayload === "string") {
    const cleaned = rawPayload.replace(/[^0-9a-f]/gi, "");
    if (cleaned.length >= 2 && cleaned.length % 2 === 0) {
      hex = cleaned.toLowerCase();
    } else {
      hex = hexFromBytes(new TextEncoder().encode(rawPayload));
    }
  } else if (Array.isArray(rawPayload)) {
    hex = hexFromBytes(rawPayload.map((byte) => Number(byte) & 0xff));
  } else if (typeof rawPayload === "object") {
    hex = String(rawPayload.hex ?? rawPayload.raw ?? "").replace(/[^0-9a-f]/gi, "").toLowerCase();
    ascii = String(rawPayload.ascii ?? rawPayload.text ?? "");
    length = asNumber(rawPayload.length ?? rawPayload.size, length);
  }

  if (hex.length % 2 === 1) hex = hex.slice(0, -1);
  const byteLength = hex.length / 2;

  if (!ascii) {
    const bytes =
      hex.match(/.{1,2}/g)?.map((pair) => parseInt(pair, 16)) || [];
    ascii = bytes
      .map((byte) => (byte >= 32 && byte < 127 ? String.fromCharCode(byte) : "."))
      .join("");
  }

  return {
    hex,
    ascii,
    length: length || byteLength,
  };
}

function normaliseDetail(raw = {}) {
  const wrapped = raw.packet && typeof raw.packet === "object" ? raw.packet : null;
  const summary = normalisePacket(wrapped || raw.summary || raw);
  const layers =
    raw.layers ??
    raw.details ??
    raw.headers ??
    raw.packet_details ??
    raw.packet?.layers ??
    {};

  const payload = normalisePayload(
    raw.payload ?? raw.data ?? raw.packet?.payload,
    summary.length,
  );

  return { ...summary, layers: layers || {}, payload };
}

/* ------------------------------------------------------------------ */
/* Alert normalisers                                                   */
/* ------------------------------------------------------------------ */

// The backend Alert shape (see Backend/detection/models.py):
//   { id, threat_type, severity, status, source_ip, destination_ip,
//     timestamp, description, evidence }
// We translate snake_case to the camelCase the components use, and pin
// severity/status to their known vocabularies so an unexpected backend
// value renders as the safest default instead of breaking a colour lookup.
const ALERT_SEVERITIES = ["low", "medium", "high", "critical"];
const ALERT_STATUSES = ["suspicious", "confirmed"];

function normaliseAlert(raw = {}) {
  const severity = String(raw.severity || "low").toLowerCase();
  const status = String(raw.status || "suspicious").toLowerCase();

  return {
    id: asNumber(raw.id, 0),
    threatType: String(raw.threat_type ?? raw.threatType ?? "unknown"),
    severity: ALERT_SEVERITIES.includes(severity) ? severity : "low",
    status: ALERT_STATUSES.includes(status) ? status : "suspicious",
    // IPs can legitimately be null (e.g. global traffic-spike alerts have
    // no single source) -- keep null so the UI can show "—" deliberately.
    sourceIp: raw.source_ip ?? raw.sourceIp ?? null,
    destinationIp: raw.destination_ip ?? raw.destinationIp ?? null,
    // Epoch seconds (float), same convention as packet timestamps.
    timestamp: asNumber(raw.timestamp ?? raw.time, 0),
    description: String(raw.description || ""),
    // Evidence: rule-specific measurements (counts, MACs, ports...).  Kept
    // as-is; the detail panel formats whatever types it contains.
    evidence:
      raw.evidence && typeof raw.evidence === "object" ? raw.evidence : {},
  };
}

function normaliseAlertList(raw) {
  const list = Array.isArray(raw) ? raw : raw?.alerts;
  const alerts = Array.isArray(list) ? list.map(normaliseAlert) : [];
  return {
    alerts,
    count: asNumber(Array.isArray(raw) ? alerts.length : raw?.count, alerts.length),
  };
}

/* ------------------------------------------------------------------ */
/* Supervised ML classification normalisers                            */
/* ------------------------------------------------------------------ */

// One completed-flow verdict from the classifier (see
// Backend/detection/ml/classifier.py): every flow is classified, benign
// included.  `verdict` is benign | malicious | uncertain -- "uncertain"
// means the model's confidence was below the configured gate, and the UI
// must show it as uncertain, never as a forced category guess.
function normaliseMlClassification(raw = {}) {
  const verdictRaw = String(raw.verdict || "").toLowerCase();
  const verdict = ["benign", "malicious", "uncertain"].includes(verdictRaw)
    ? verdictRaw
    : raw.predicted_category && String(raw.predicted_category).toLowerCase() === "benign"
      ? "benign"
      : "uncertain";
  const confidence = asNumber(raw.confidence, 0);
  const probs =
    raw.top_probabilities && typeof raw.top_probabilities === "object"
      ? Object.fromEntries(
          Object.entries(raw.top_probabilities).map(([k, v]) => [k, asNumber(v, 0)]),
        )
      : {};
  return {
    // Backend flow sequence within the session; unique per flow, used for
    // dedup between WebSocket pushes and /api/ml/status polls.
    flowId: raw.flow_id ?? raw.flowId ?? null,
    timestamp: asNumber(raw.timestamp ?? raw.time, 0),
    predictedCategory: String(raw.predicted_category ?? raw.predictedCategory ?? "unknown"),
    verdict,
    confidence,
    sourceIp: raw.source_ip ?? raw.sourceIp ?? null,
    sourcePort: raw.source_port ?? raw.sourcePort ?? null,
    destinationIp: raw.destination_ip ?? raw.destinationIp ?? null,
    destinationPort: raw.destination_port ?? raw.destinationPort ?? null,
    protocol: String(raw.protocol ?? "—"),
    topProbabilities: probs,
    inferenceMs: asNumber(raw.inference_ms ?? raw.inferenceMs, 0),
    modelVersion: raw.model_version ?? raw.modelVersion ?? null,
  };
}

function normaliseMlStatus(raw = {}) {
  const recent = Array.isArray(raw.recent) ? raw.recent.map(normaliseMlClassification) : [];
  const byCategory =
    raw.by_category && typeof raw.by_category === "object"
      ? Object.fromEntries(
          Object.entries(raw.by_category).map(([k, v]) => [k, asNumber(v, 0)]),
        )
      : {};
  return {
    enabled: Boolean(raw.enabled),
    hasModel: Boolean(raw.has_model ?? raw.hasModel),
    error: raw.error ?? null,
    modelVersion: raw.model_version ?? raw.modelVersion ?? null,
    labels: Array.isArray(raw.labels) ? raw.labels.map(String) : [],
    totalClassified: asNumber(raw.total_classified ?? raw.totalClassified, recent.length),
    benign: asNumber(raw.benign, 0),
    malicious: asNumber(raw.malicious, 0),
    uncertain: asNumber(raw.uncertain, 0),
    byCategory,
    avgInferenceMs: asNumber(raw.avg_inference_ms ?? raw.avgInferenceMs, 0),
    recent,
  };
}

/* ------------------------------------------------------------------ */
/* HTTP helpers                                                        */
/* ------------------------------------------------------------------ */

async function request(path, options = {}) {
  const { method = "GET", body, signal } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);

  if (signal) {
    signal.addEventListener("abort", () => controller.abort(), { once: true });
  }

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = `Request failed (${response.status})`;
      try {
        const data = await response.json();
        detail = data.detail || data.error || data.message || detail;
        if (typeof detail === "object") detail = JSON.stringify(detail);
      } catch {
        /* use default message */
      }
      throw new Error(detail);
    }

    if (response.status === 204) return null;
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

export function resolveFileUrl(url) {
  const target = url || "/api/export/pcap";

  if (/^https?:\/\//i.test(target)) return target;

  const configuredBase = import.meta.env.VITE_API_BASE;
  if (target.startsWith("/")) {
    // The backend returns an absolute path (``/api/export/pcap``). When the
    // API base is an absolute URL, keep the request on the backend origin
    // instead of the frontend origin.
    if (configuredBase && /^https?:\/\//i.test(configuredBase)) {
      return `${new URL(configuredBase).origin}${target}`;
    }
    return target;
  }

  return `${API_BASE}/${target.replace(/^\/?/, "")}`;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

export const api = {
  async getInterfaces(signal) {
    return normaliseInterfaceList(await request("/interfaces", { signal }));
  },

  async getStatus(signal) {
    return normaliseStatus(await request("/status", { signal }));
  },

  async getStats(signal) {
    return normaliseStats(await request("/stats", { signal }));
  },

  async getPackets(params = {}, signal) {
    const query = new URLSearchParams();
    if (params.after !== undefined) query.set("after", params.after);
    if (params.offset !== undefined) query.set("offset", params.offset);
    query.set("limit", params.limit ?? 500);
    if (params.protocol && params.protocol !== "ALL") {
      query.set("protocol", params.protocol);
    }
    const suffix = query.toString() ? `?${query.toString()}` : "";
    return normalisePacketList(await request(`/packets${suffix}`, { signal }));
  },

  async getPacket(id, signal) {
    return normaliseDetail(
      await request(`/packets/${encodeURIComponent(id)}`, { signal }),
    );
  },

  async startCapture(payload) {
    const raw = await request("/capture/start", {
      method: "POST",
      body: {
        interface: payload.interface,
        protocol: payload.protocol || "ALL",
        packet_limit: payload.packetLimit ?? 0,
        limit: payload.packetLimit ?? 0,
      },
    });
    return raw?.status ? normaliseStatus(raw.status) : normaliseStatus(raw);
  },

  async stopCapture() {
    const raw = await request("/capture/stop", { method: "POST" });
    return raw?.status ? normaliseStatus(raw.status) : normaliseStatus(raw);
  },

  async setFilter(protocol) {
    const raw = await request("/capture/filter", {
      method: "POST",
      body: { protocol },
    });
    return raw?.status ? normaliseStatus(raw.status) : raw;
  },

  async clearCapture() {
    return request("/capture/clear", { method: "POST" });
  },

  /* Threat-detection alerts ---------------------------------------- */
  // The backend also accepts ?severity=&threat_type=&status= filters.
  // The Threat Detection page currently fetches the (capped) full list
  // and filters locally, so its summary cards stay correct while the
  // user changes dropdowns; passing filters here switches to server-side
  // filtering without any other code change.
  async getAlerts(params = {}, signal) {
    const query = new URLSearchParams();
    query.set("limit", params.limit ?? 1000);
    if (params.severity && params.severity !== "ALL") {
      query.set("severity", params.severity);
    }
    if (params.threatType && params.threatType !== "ALL") {
      query.set("threat_type", params.threatType);
    }
    if (params.status && params.status !== "ALL") {
      query.set("status", params.status);
    }
    return normaliseAlertList(await request(`/alerts?${query}`, { signal }));
  },

  async getAlert(id, signal) {
    return normaliseAlert(
      await request(`/alerts/${encodeURIComponent(id)}`, { signal }),
    );
  },

  async clearAlerts() {
    return request("/alerts", { method: "DELETE" });
  },

  /* Supervised ML classifier status (counts + recent classifications) */
  async getMlStatus(signal) {
    return normaliseMlStatus(await request("/ml/status", { signal }));
  },

  async exportPcap() {
    const raw = await request("/export", { method: "POST" });
    const filename = raw?.filename || raw?.file || "capture.pcap";
    return {
      filename,
      packets: asNumber(raw?.packets ?? raw?.packet_count, 0),
      bytes: asNumber(raw?.bytes ?? raw?.size, 0),
      downloadUrl: resolveFileUrl(raw?.download_url ?? raw?.url, filename),
    };
  },

  async getSessionInfo() {
    const [status, stats] = await Promise.all([this.getStatus(), this.getStats()]);
    return { status, stats };
  },
};

export function normaliseSocketMessage(raw) {
  if (!raw || typeof raw !== "object") return null;

  if (raw.type === "init") {
    return {
      type: "init",
      status: raw.status ? normaliseStatus(raw.status) : null,
      stats: raw.stats ? normaliseStats(raw.stats) : null,
      packets: raw.packets ? normalisePacketList(raw.packets) : null,
      interfaces: raw.interfaces ? normaliseInterfaceList(raw.interfaces) : null,
      // Alerts are not in the backend init snapshot today (they load via
      // REST at boot), but tolerate them if that ever changes.
      alerts: raw.alerts ? normaliseAlertList(raw.alerts) : null,
    };
  }

  if (raw.type === "update") {
    return {
      type: "update",
      status: raw.status ? normaliseStatus(raw.status) : null,
      stats: raw.stats ? normaliseStats(raw.stats) : null,
      packets: raw.packets ? normalisePacketList(raw.packets) : null,
    };
  }

  if (raw.type === "packet" && raw.packet) {
    // A single live packet carries no session totals. Keep the metadata
    // undefined so the context does not overwrite the server buffer count
    // with ``1`` on every frame.
    return {
      type: "update",
      packets: { packets: [normalisePacket(raw.packet)] },
    };
  }

  if (raw.type === "stats" && raw.stats) {
    return { type: "update", stats: normaliseStats(raw.stats) };
  }

  // Live threat-detection alerts.  The backend broadcasts
  //   /ws:         {"type":"alert","alert":{...}}
  //   /ws/capture: {"event":"alert","data":{...}}
  // This client uses /ws; the event shape is accepted too so the
  // normaliser stays correct if the endpoint ever changes.
  const alertPayload =
    raw.type === "alert"
      ? raw.alert ?? raw.data
      : raw.event === "alert"
        ? raw.data
        : null;
  if (alertPayload) {
    return { type: "alert", alert: normaliseAlert(alertPayload) };
  }

  // Another client (or an API call) cleared all alerts.
  if (raw.type === "alerts_cleared" || raw.event === "alerts_cleared") {
    return { type: "alerts_cleared" };
  }

  // Supervised-classifier verdict for one completed flow (benign flows
  // included).  /ws: {"type":"ml_classification","classification":{...}}
  // /ws/capture: {"event":"ml_classification","data":{...}}
  const classificationPayload =
    raw.type === "ml_classification"
      ? raw.classification ?? raw.data
      : raw.event === "ml_classification"
        ? raw.data
        : null;
  if (classificationPayload) {
    return {
      type: "ml_classification",
      classification: normaliseMlClassification(classificationPayload),
    };
  }

  if (raw.type === "status" && raw.status) {
    return { type: "update", status: normaliseStatus(raw.status) };
  }

  if (raw.type === "reset" || raw.type === "cleared") {
    return { type: "reset" };
  }

  if (raw.type === "error") {
    return { type: "error", message: raw.message || raw.error || "Backend error" };
  }

  // Tolerate servers that send a bare packet object.
  if (raw.id !== undefined || raw.protocol !== undefined) {
    return { type: "update", packets: normalisePacketList([raw]) };
  }

  return null;
}

export function websocketUrl() {
  const configured = import.meta.env.VITE_WS_URL;
  if (configured) return configured;

  const apiBase = import.meta.env.VITE_API_BASE;
  if (apiBase && /^https?:\/\//i.test(apiBase)) {
    const url = new URL(apiBase);
    return `${url.protocol === "https:" ? "wss:" : "ws:"}//${url.host}/ws`;
  }

  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/ws`;
}

export function describeBackend() {
  return API_BASE;
}

export { formatNumber };
