import { useLocation } from "react-router-dom";
import { useClock } from "../hooks/useClock";
import { useCapture } from "../state/CaptureContext";
import { MenuIcon } from "./Icons";
import StatusBadge, { ConnectionIndicator } from "./StatusBadge";

const TITLES = {
  "/": "Dashboard",
  "/statistics": "Statistics",
  "/threat-detection": "Threat Detection",
  "/settings": "Capture Settings",
  "/export": "Export",
  "/about": "About",
};

export default function TopBar({ onToggleSidebar }) {
  const location = useLocation();
  const clock = useClock();
  const { status, isCapturing } = useCapture();
  const title = TITLES[location.pathname] || "Dashboard";

  return (
    <header className="flex h-[52px] shrink-0 items-center justify-between gap-3 border-b border-edge bg-sidebar px-3">
      <div className="flex min-w-0 items-center gap-2.5">
        <button
          type="button"
          onClick={onToggleSidebar}
          className="flex h-7 w-7 items-center justify-center rounded-[5px] border border-edge2 text-muted hover:border-edge3 hover:text-txt"
          title="Toggle sidebar"
          aria-label="Toggle sidebar"
        >
          <MenuIcon size={14} />
        </button>
        <div className="flex min-w-0 items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0 bg-accent" />
          <span className="truncate font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-txt">
            {title}
          </span>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-3">
        <span className="hidden font-mono text-[9px] uppercase tracking-[0.1em] text-dim lg:inline">
          {isCapturing ? "session active" : "session idle"}
        </span>
        <StatusBadge state={status.state} small />
        <span className="hidden h-4 w-px bg-edge md:block" />
        <ConnectionIndicator compact />
        <span className="hidden h-4 w-px bg-edge sm:block" />
        <span className="hidden font-mono text-[10px] tabular-nums text-muted sm:inline">
          {clock}
        </span>
      </div>
    </header>
  );
}
