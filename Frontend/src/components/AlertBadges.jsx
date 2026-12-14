import { protocolColor } from "../utils/format";

/*
 * Small badges for detection alerts, following the same visual pattern as
 * StatusBadge/ProtocolTag (coloured dot + uppercase mono label, tinted
 * background).  Colours encode severity at a glance, per the design spec:
 *   critical = red, high = orange, medium = yellow, low = neutral grey.
 */

const SEVERITY_COLORS = {
  critical: "#e5534b",
  high: "#e8913a",
  medium: "#e3c84a",
  low: "#8193a9",
};

const STATUS_COLORS = {
  // "confirmed" is the strong verdict, so it shares the alert-red family;
  // "suspicious" stays amber to signal "investigate, don't panic yet".
  confirmed: "#e5534b",
  suspicious: "#d9a03c",
};

function Badge({ label, color, title }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-[0.1em]"
      style={{
        color,
        borderColor: `${color}66`,
        background: `${color}14`,
        borderRadius: 2,
      }}
      title={title || label}
    >
      <span
        className="h-1.5 w-1.5 shrink-0 rounded-full"
        style={{ backgroundColor: color }}
      />
      {label}
    </span>
  );
}

export function SeverityBadge({ severity }) {
  const value = String(severity || "low").toLowerCase();
  return (
    <Badge
      label={value}
      color={SEVERITY_COLORS[value] || SEVERITY_COLORS.low}
      title={`Severity: ${value}`}
    />
  );
}

export function AlertStatusBadge({ status }) {
  const value = String(status || "suspicious").toLowerCase();
  return (
    <Badge
      label={value}
      color={STATUS_COLORS[value] || STATUS_COLORS.suspicious}
      title={`Detection status: ${value}`}
    />
  );
}

/* Human-readable names for the backend's threat_type values. */
const THREAT_TYPE_LABELS = {
  port_scan: "Port scan",
  syn_flood: "SYN flood",
  arp_spoofing: "ARP spoofing",
  traffic_spike: "Traffic spike",
  ml_anomaly: "ML anomaly",
  ml_classification: "Supervised classification",
};

export function threatTypeLabel(threatType) {
  return (
    THREAT_TYPE_LABELS[threatType] ||
    String(threatType || "unknown").replace(/_/g, " ")
  );
}

export function threatTypeColor(threatType) {
  // Reuse the protocol palette where a natural match exists (ARP pink,
  // UDP purple for spikes is arbitrary) -- the dot is decorative; the text
  // label carries the meaning.
  const known = {
    port_scan: "#4f9cf9",
    syn_flood: "#e06bb3",
    arp_spoofing: "#e06bb3",
    traffic_spike: "#d9a03c",
    ml_anomaly: "#a580f5",
    ml_classification: "#3ac7d6",
  };
  return known[threatType] || protocolColor(threatType);
}
