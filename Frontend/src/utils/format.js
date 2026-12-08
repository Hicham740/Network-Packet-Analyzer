export const TRACKED_PROTOCOLS = ["TCP", "UDP", "ICMP", "DNS", "ARP", "Other"];

export const PROTOCOL_COLORS = {
  TCP: "#4f9cf9",
  UDP: "#a580f5",
  ICMP: "#45c48a",
  DNS: "#e3a24a",
  ARP: "#e06bb3",
  Other: "#7f90a6",
  IP: "#3ac7d6",
  IPv6: "#3ac7d6",
  Ethernet: "#d9a03c",
};

export function protocolColor(protocol) {
  return PROTOCOL_COLORS[protocol] || PROTOCOL_COLORS.Other;
}

export function formatBytes(value) {
  const bytes = Number(value) || 0;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function splitBytes(value) {
  const formatted = formatBytes(value);
  const [amount, unit] = formatted.split(" ");
  return { amount, unit };
}

export function formatDuration(totalSeconds) {
  const seconds = Math.max(0, Math.floor(Number(totalSeconds) || 0));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
}

export function formatClock(date = new Date()) {
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatEpoch(epochSeconds) {
  if (!epochSeconds) return "--:--:--";
  let date;
  if (typeof epochSeconds === "number" || /^\d+(\.\d+)?$/.test(String(epochSeconds))) {
    let numeric = Number(epochSeconds);
    if (numeric > 1e12) numeric /= 1000;
    date = new Date(numeric * 1000);
  } else {
    date = new Date(epochSeconds);
  }
  if (Number.isNaN(date.getTime())) return "--:--:--";
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    fractionalSecondDigits: 3,
    hour12: false,
  });
}

export function formatDateTime(epochSeconds) {
  if (!epochSeconds) return "--";
  const date = new Date(Number(epochSeconds) * 1000);
  if (Number.isNaN(date.getTime())) return "--";
  return date.toLocaleString([], {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatNumber(value) {
  return new Intl.NumberFormat("en-US").format(Number(value) || 0);
}

export function shortTimeLabel(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function prettyField(field) {
  return String(field)
    .replace(/_/g, " ")
    .replace(/\b(ip|mac|ttl|dns)\b/gi, (match) => match.toUpperCase())
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

export function protocolFromInfo(info = "") {
  const text = String(info);
  if (/\bARP\b/i.test(text)) return "ARP";
  if (/\bDNS\b/i.test(text)) return "DNS";
  if (/\bICMP\b/i.test(text)) return "ICMP";
  if (/\bTCP\b/i.test(text)) return "TCP";
  if (/\bUDP\b/i.test(text)) return "UDP";
  return "Other";
}

export function lookupRecordType(type) {
  const types = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    65: "HTTPS",
  };
  return types[Number(type)] || String(type ?? "?");
}

export function protocolTotal(protocols = {}) {
  return Object.values(protocols || {}).reduce(
    (sum, count) => sum + (Number(count) || 0),
    0,
  );
}

export function activeProtocolList(protocols = {}) {
  return TRACKED_PROTOCOLS.filter((name) => Number(protocols?.[name]) > 0);
}
