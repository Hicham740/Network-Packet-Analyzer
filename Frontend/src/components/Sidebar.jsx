import { NavLink } from "react-router-dom";
import {
  ActivityIcon,
  DashboardIcon,
  ExportIcon,
  InfoIcon,
  SettingsIcon,
  ShieldIcon,
  StatisticsIcon,
} from "./Icons";
import { ConnectionIndicator } from "./StatusBadge";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: DashboardIcon, end: true },
  { to: "/statistics", label: "Statistics", icon: StatisticsIcon },
  { to: "/threat-detection", label: "Threat Detection", icon: ShieldIcon },
  { to: "/settings", label: "Capture Settings", icon: SettingsIcon },
  { to: "/export", label: "Export", icon: ExportIcon },
  { to: "/about", label: "About", icon: InfoIcon },
];

export default function Sidebar({ collapsed }) {
  return (
    <aside
      className={`flex h-full shrink-0 flex-col border-r border-edge bg-sidebar ${
        collapsed ? "w-[58px]" : "w-[218px]"
      }`}
    >
      <div className="flex h-[52px] shrink-0 items-center gap-2.5 border-b border-edge px-3">
        <img
          src="/logo.svg"
          alt="Network Packet Analyzer"
          className="h-8 w-8 shrink-0"
        />
        {!collapsed && (
          <div className="min-w-0 leading-tight">
            <div className="truncate font-mono text-[11px] font-semibold uppercase tracking-[0.12em] text-txt">
              Network
            </div>
            <div className="truncate font-mono text-[11px] font-semibold uppercase tracking-[0.12em] text-txt">
              Packet Analyzer
            </div>
          </div>
        )}
      </div>

      <div className={`px-3 pb-1 pt-3 ${collapsed ? "text-center" : ""}`}>
        {!collapsed ? (
          <span className="text-[8px] font-semibold uppercase tracking-[0.2em] text-dim">
            Workspace
          </span>
        ) : (
          <span className="mx-auto block h-px w-4 bg-edge2" />
        )}
      </div>

      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-1.5" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              title={collapsed ? item.label : undefined}
              className={({ isActive }) =>
                `nav-item ${isActive ? "nav-item-active" : ""} ${
                  collapsed ? "justify-center" : ""
                }`
              }
            >
              <Icon size={15} className="shrink-0" />
              {!collapsed && <span className="truncate">{item.label}</span>}
            </NavLink>
          );
        })}
      </nav>

      <div className="shrink-0 border-t border-edge px-3 py-3">
        <div className={`flex items-center gap-2 ${collapsed ? "justify-center" : ""}`}>
          <ActivityIcon size={14} className="text-dim" />
          {!collapsed && (
            <span className="font-mono text-[8px] uppercase tracking-[0.18em] text-dim">
              Capture service
            </span>
          )}
        </div>
        <div className={`mt-1.5 ${collapsed ? "flex justify-center" : ""}`}>
          <ConnectionIndicator compact={collapsed} />
        </div>
        {!collapsed && (
          <p className="mt-3 border-t border-edge/70 pt-2 font-mono text-[8px] leading-4 text-dim">
            v1.0
            <br />
            root privileges required
          </p>
        )}
      </div>
    </aside>
  );
}
