import { useCapture } from "../state/CaptureContext";

const STATUS_MAP = {
  idle: { label: "IDLE", color: "#8193a9" },
  capturing: { label: "CAPTURING", color: "#2fbf71" },
  stopped: { label: "STOPPED", color: "#d9a03c" },
  error: { label: "ERROR", color: "#e5534b" },
};

export default function StatusBadge({ state, small = false, className = "" }) {
  const entry = STATUS_MAP[state] || STATUS_MAP.idle;
  return (
    <span
      className={`inline-flex items-center gap-1.5 border font-mono font-semibold uppercase tracking-[0.12em] ${small ? "px-1.5 py-0.5 text-[9px]" : "px-2 py-1 text-[9px]"} ${className}`}
      style={{
        color: entry.color,
        borderColor: `${entry.color}66`,
        background: `${entry.color}12`,
        borderRadius: 2,
      }}
    >
      <span
        className="status-dot"
        style={{ backgroundColor: entry.color }}
      />
      {entry.label}
    </span>
  );
}

export function ConnectionIndicator({ compact = false }) {
  const { connection } = useCapture();

  let color = "#8193a9";
  let label = "CONNECTING";

  if (connection === "live") {
    color = "#2fbf71";
    label = "LIVE";
  } else if (connection === "polling") {
    color = "#d9a03c";
    label = "POLLING";
  } else if (connection === "offline") {
    color = "#e5534b";
    label = "OFFLINE";
  }

  return (
    <span
      className="inline-flex items-center gap-1.5 font-mono text-[9px] font-semibold tracking-[0.14em]"
      style={{ color }}
      title={`Capture service: ${label.toLowerCase()}`}
    >
      <span className="status-dot" style={{ backgroundColor: color }} />
      {!compact && label}
    </span>
  );
}
