import { useCapture } from "../state/CaptureContext";
import {
  formatDuration,
  formatEpoch,
  formatNumber,
  splitBytes,
  TRACKED_PROTOCOLS,
} from "../utils/format";
import {
  ActivityIcon,
  ClockIcon,
  DatabaseIcon,
  PacketIcon,
} from "./Icons";

function StatCard({ label, value, unit, hint, icon: Icon, color }) {
  return (
    <div className="panel relative min-w-0 px-3 py-2.5">
      <div className="flex items-start justify-between gap-2">
        <span className="text-[9px] font-semibold uppercase tracking-[0.16em] text-dim">
          {label}
        </span>
        <Icon size={13} style={{ color }} className="mt-[1px] shrink-0 opacity-80" />
      </div>
      <div className="mt-1.5 flex min-w-0 items-baseline gap-1.5">
        <span
          className="truncate font-mono text-[25px] font-semibold leading-none tabular-nums text-txt"
          title={String(value)}
        >
          {value}
        </span>
        {unit && (
          <span className="shrink-0 font-mono text-[9px] uppercase tracking-[0.1em] text-dim">
            {unit}
          </span>
        )}
      </div>
      <div className="mt-2 truncate font-mono text-[9px] text-dim" title={hint}>
        {hint}
      </div>
    </div>
  );
}

export default function StatisticsCards() {
  const { stats, status, elapsedSeconds, isCapturing } = useCapture();
  const bytes = splitBytes(stats.totalBytes);
  const activeProtocols = TRACKED_PROTOCOLS.filter(
    (name) => Number(stats.protocols?.[name]) > 0,
  ).length;

  return (
    <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      <StatCard
        label="Total packets"
        value={formatNumber(stats.totalPackets)}
        unit="pkts"
        hint={`${activeProtocols} protocol families observed`}
        icon={PacketIcon}
        color="#4f9cf9"
      />
      <StatCard
        label="Total data"
        value={bytes.amount}
        unit={bytes.unit}
        hint="frame bytes captured this session"
        icon={DatabaseIcon}
        color="#3ac7d6"
      />
      <StatCard
        label="Protocols"
        value={String(activeProtocols).padStart(2, "0")}
        unit={`/ ${TRACKED_PROTOCOLS.length}`}
        hint={
          activeProtocols
            ? Object.entries(stats.protocols || {})
                .filter(([, count]) => count > 0)
                .map(([name]) => name)
                .join(" · ")
            : "no traffic dissected yet"
        }
        icon={ActivityIcon}
        color="#9d7bff"
      />
      <StatCard
        label="Capture duration"
        value={formatDuration(elapsedSeconds)}
        unit="hh:mm:ss"
        hint={
          isCapturing
            ? `started ${formatEpoch(
                typeof status.startedAt === "number"
                  ? status.startedAt > 1e12
                    ? status.startedAt / 1000
                    : status.startedAt
                  : status.startedAt,
              )}`
            : status.state === "stopped"
              ? "session finished — buffer retained"
              : "session not running"
        }
        icon={ClockIcon}
        color="#d9a03c"
      />
    </div>
  );
}
