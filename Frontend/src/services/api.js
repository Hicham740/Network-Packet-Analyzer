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

function normaliseStatus(raw = {}) {
  const state = String(raw.state || raw.status || "idle").toLowerCase();
  const valid = ["idle", "capturing", "stopped", "error"];
  return {
    state: valid.includes(state) ? state : "idle",
    interface: raw.interface ?? raw.iface ?? raw.selected_interface ?? null,
    protocol: String(raw.protocol || raw.filter || "ALL").toUpperCase(),
    packetLimit: asNumber(raw.packet_limit ?? raw.limit, 0),
    captured: asNumber(raw.captured ?? raw.packet_count ?? raw.total_packets, 0),
    startedAt: raw.started_at ?? raw.start_time ?? null,
    elapsed: asNumber(raw.elapsed ?? raw.duration_seconds ?? raw.elapsed_seconds, 0),
    error: raw.error ?? raw.error_message ?? null,
  };
}

function normaliseProtocolMap(rawProtocols) {
  const result = Object.fromEntries(TRACKED_PROTOCOLS.map((name) => [name, 0]));

  if (Array.isArray(rawProtocols)) {
    for (const entry of rawProtocols) {
      const name = String(entry.protocol ?? entry.name ?? "").toUpperCase();
      if (!name) continue;
      result[name] = asNumber(entry.count ?? entry.packets ?? entry.value, 0);
    }
  } else if (rawProtocols && typeof rawProtocols === "object") {
    for (const [name, count] of Object.entries(rawProtocols)) {
      result[String(name).toUpperCase()] = asNumber(count, 0);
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
    protocol: String(raw.protocol ?? raw.proto ?? "Other").toUpperCase(),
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

export function resolveFileUrl(url, filename) {
  if (url) {
    if (/^https?:\/\//i.test(url) || url.startsWith("/")) return url;
    return `${API_BASE}/${url.replace(/^\/?/, "")}`;
  }
  return `${API_BASE}/export/download/${encodeURIComponent(filename || "capture.pcap")}`;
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
    return { type: "update", packets: normalisePacketList([raw.packet]) };
  }

  if (raw.type === "stats" && raw.stats) {
    return { type: "update", stats: normaliseStats(raw.stats) };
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
