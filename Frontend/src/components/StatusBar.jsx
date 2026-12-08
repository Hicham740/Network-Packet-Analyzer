import { useCapture } from "../state/CaptureContext";
import {
  formatBytes,
  formatDuration,
  formatNumber,
} from "../utils/format";
import { ConnectionIndicator } from "./StatusBadge";

export default function StatusBar() {
  const {
    connection,
    status,
    stats,
    elapsedSeconds,
    selectedInterface,
    selectedProtocol,
  } = useCapture();

  const backendLabel =
    connection === "live"
      ? "API CONNECTED"
      : connection === "polling"
        ? "API POLLING"
        : connection === "offline"
          ? "API OFFLINE"
          : "CONNECTING";

  return (
    <footer className="flex h-[26px] shrink-0 items-center justify-between gap-3 border-t border-edge bg-sidebar px-3 font-mono text-[9px] uppercase tracking-[0.08em] text-dim">
      <div className="flex min-w-0 items-center gap-3">
        <span className="text-muted">NPA/1.0</span>
        <span className="hidden h-3 w-px bg-edge sm:block" />
        <span className="hidden sm:inline">
          state: <span className="text-muted">{status.state}</span>
        </span>
        <span className="hidden md:inline">
          iface: <span className="text-muted">{selectedInterface || "—"}</span>
        </span>
        <span className="hidden lg:inline">
          filter: <span className="text-muted">{selectedProtocol}</span>
        </span>
      </div>
      <div className="flex shrink-0 items-center gap-3">
        <span className="hidden sm:inline">
          pkts:{" "}
          <span className="tabular-nums text-muted">
            {formatNumber(stats.totalPackets)}
          </span>
        </span>
        <span className="hidden md:inline">
          data:{" "}
          <span className="text-muted">{formatBytes(stats.totalBytes)}</span>
        </span>
        <span className="hidden lg:inline">
          t:{" "}
          <span className="tabular-nums text-muted">
            {formatDuration(elapsedSeconds)}
          </span>
        </span>
        <span className="hidden h-3 w-px bg-edge lg:block" />
        <span className="flex items-center gap-1.5">
          <ConnectionIndicator compact />
          <span className={connection === "offline" ? "text-red" : "text-muted"}>
            {backendLabel}
          </span>
        </span>
      </div>
    </footer>
  );
}
