import { useMemo, useState } from "react";
import {
  AlertStatusBadge,
  SeverityBadge,
  threatTypeColor,
  threatTypeLabel,
} from "../components/AlertBadges";
import {
  AlertIcon,
  CloseIcon,
  RefreshIcon,
  ShieldIcon,
} from "../components/Icons";
import Panel from "../components/Panel";
import MlClassification from "./MlClassification";
import { useCapture } from "../state/CaptureContext";
import {
  formatDateTime,
  formatEpoch,
  formatNumber,
  prettyField,
} from "../utils/format";

/*
 * Threat Detection page.
 *
 * Data flow (deliberately simple):
 *  - CaptureContext owns the alert list.  It loads /api/alerts at boot,
 *    replaces it on every 4s REST poll, and merges live WebSocket "alert"
 *    pushes (deduplicated by id, see applyAlerts in CaptureContext).
 *  - This page only *displays* that list: severity/type/status dropdowns
 *    filter it locally (instant, and the summary cards stay correct),
 *    clicking a row shows the stored alert object -- evidence included,
 *    so no second request is needed.  (GET /api/alerts/{id} exists in
 *    api.js if a deep-link ever needs it.)
 *  - "Clear alerts" calls DELETE /api/alerts after a two-step confirm,
 *    mirroring the session-clear flow on the Settings page.
 */

const SEVERITY_OPTIONS = ["ALL", "critical", "high", "medium", "low"];
const STATUS_OPTIONS = ["ALL", "confirmed", "suspicious"];
const THREAT_TYPE_OPTIONS = [
  { value: "ALL", label: "All threat types" },
  { value: "port_scan", label: "Port scan" },
  { value: "syn_flood", label: "SYN flood" },
  { value: "arp_spoofing", label: "ARP spoofing" },
  { value: "traffic_spike", label: "Traffic spike" },
];

function SummaryCard({ label, value, hint, color }) {
  return (
    <div className="panel relative min-w-0 px-3 py-2.5">
      <div className="flex items-center gap-1.5">
        <span className="h-1.5 w-1.5 shrink-0" style={{ backgroundColor: color }} />
        <span className="text-[9px] font-semibold uppercase tracking-[0.16em] text-dim">
          {label}
        </span>
      </div>
      <div className="mt-1.5 font-mono text-[25px] font-semibold leading-none tabular-nums text-txt">
        {formatNumber(value)}
      </div>
      <div className="mt-2 truncate font-mono text-[9px] text-dim">{hint}</div>
    </div>
  );
}

/* Evidence values come from Python dicts: numbers, strings, booleans,
   lists (e.g. probed ports) or nested objects.  Render each type plainly
   instead of assuming strings. */
function evidenceValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "—";
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  return String(value);
}

export default function ThreatDetection() {
  const {
    alerts,
    alertsLoading,
    alertsError,
    clearingAlerts,
    fetchAlerts,
    clearAlerts,
    mode,
    isCapturing,
  } = useCapture();

  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [selectedId, setSelectedId] = useState(null);
  const [confirmClear, setConfirmClear] = useState(false);
  // One window, two detection views: rule/Isolation-Forest alerts (this
  // file) and supervised ML classifications (MlClassification.jsx, embedded
  // below).  The tab state lives here so both stay mounted in one page.
  const [tab, setTab] = useState("alerts");

  // Summary counts always describe the *full* stored list, not the
  // filtered view -- that's why filtering happens locally in this page.
  const counts = useMemo(
    () => ({
      total: alerts.length,
      critical: alerts.filter((a) => a.severity === "critical").length,
      high: alerts.filter((a) => a.severity === "high").length,
      confirmed: alerts.filter((a) => a.status === "confirmed").length,
    }),
    [alerts],
  );

  const filtered = useMemo(
    () =>
      alerts.filter(
        (alert) =>
          (severityFilter === "ALL" || alert.severity === severityFilter) &&
          (typeFilter === "ALL" || alert.threatType === typeFilter) &&
          (statusFilter === "ALL" || alert.status === statusFilter),
      ),
    [alerts, severityFilter, statusFilter, typeFilter],
  );

  const hasActiveFilters =
    severityFilter !== "ALL" || typeFilter !== "ALL" || statusFilter !== "ALL";

  const resetFilters = () => {
    setSeverityFilter("ALL");
    setTypeFilter("ALL");
    setStatusFilter("ALL");
  };

  // The selected alert is looked up in the live list (not copied), so a
  // poll/WS refresh keeps the detail panel current.
  const selected =
    alerts.find((alert) => String(alert.id) === String(selectedId)) || null;

  const handleClear = async () => {
    const cleared = await clearAlerts();
    if (cleared) {
      setSelectedId(null);
      setConfirmClear(false);
    }
  };

  const evidenceEntries = selected ? Object.entries(selected.evidence || {}) : [];

  return (
    <div className="space-y-3">
      {/* Detection-mechanism tabs: alerts (rules + Isolation Forest) vs
          supervised ML classification, in a single Threat Detection window. */}
      <div className="flex gap-1 border-b border-edge" role="tablist" aria-label="Detection views">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "alerts"}
          className={`tab ${tab === "alerts" ? "tab-active" : ""}`}
          onClick={() => setTab("alerts")}
        >
          Rule alerts
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "ml"}
          className={`tab ${tab === "ml" ? "tab-active" : ""}`}
          onClick={() => setTab("ml")}
        >
          ML classification
        </button>
      </div>

      {tab === "ml" ? (
        <MlClassification />
      ) : (
        <>
      {/* Summary cards -------------------------------------------------- */}
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <SummaryCard
          label="Total alerts"
          value={counts.total}
          hint="stored detection alerts"
          color="#4f9cf9"
        />
        <SummaryCard
          label="Critical alerts"
          value={counts.critical}
          hint="highest severity — act now"
          color="#e5534b"
        />
        <SummaryCard
          label="High-severity alerts"
          value={counts.high}
          hint="confirmed or strong signals"
          color="#e8913a"
        />
        <SummaryCard
          label="Confirmed threats"
          value={counts.confirmed}
          hint="evidence beyond suspicion"
          color="#d9a03c"
        />
      </div>

      {/* Backend-disconnected / load-error strips ----------------------- */}
      {mode === "offline" && (
        <div className="strip-warn flex items-start gap-2 px-2.5 py-2 text-[11px]">
          <AlertIcon size={13} className="mt-[1px] shrink-0 text-amber" />
          <span>
            <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-amber">
              Backend disconnected
            </span>{" "}
            <span className="text-[#c9b68c]">
              Alerts cannot be loaded or updated while the capture service is
              unreachable. Start the backend, then use Refresh.
            </span>
          </span>
        </div>
      )}
      {alertsError && mode !== "offline" && (
        <div className="strip-error flex items-start gap-2 px-2.5 py-2 text-[11px]">
          <AlertIcon size={13} className="mt-[1px] shrink-0 text-red" />
          <span className="min-w-0 flex-1 break-words">
            <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-red">
              Alerts unavailable —{" "}
            </span>
            {alertsError}
          </span>
          <button
            type="button"
            className="btn btn-sm shrink-0"
            onClick={() => fetchAlerts()}
          >
            Retry
          </button>
        </div>
      )}

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_380px]">
        {/* Alerts table ------------------------------------------------- */}
        <Panel
          title="Detection alerts"
          meta={
            isCapturing
              ? `${formatNumber(filtered.length)} shown · live`
              : `${formatNumber(filtered.length)} shown · ${formatNumber(alerts.length)} stored`
          }
          actions={
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => fetchAlerts()}
                disabled={alertsLoading || mode === "offline"}
                title="Reload alerts from the backend"
              >
                <RefreshIcon size={11} className={alertsLoading ? "opacity-50" : ""} />
                Refresh
              </button>
              {confirmClear ? (
                <>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={handleClear}
                    disabled={clearingAlerts}
                  >
                    {clearingAlerts ? "Clearing…" : "Confirm clear"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setConfirmClear(false)}
                    disabled={clearingAlerts}
                  >
                    Cancel
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setConfirmClear(true)}
                  disabled={alerts.length === 0 || clearingAlerts || mode === "offline"}
                  title="Delete every stored alert"
                >
                  Clear alerts
                </button>
              )}
            </div>
          }
        >
          {/* Filters: local state, applied instantly to the stored list. */}
          <div className="flex flex-wrap items-center gap-1.5 border-b border-edge bg-panelhead px-3 py-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="field field-select h-7 w-[128px] text-[10px]"
              aria-label="Filter by severity"
            >
              {SEVERITY_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All severities" : s}
                </option>
              ))}
            </select>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="field field-select h-7 w-[150px] text-[10px]"
              aria-label="Filter by threat type"
            >
              {THREAT_TYPE_OPTIONS.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="field field-select h-7 w-[140px] text-[10px]"
              aria-label="Filter by status"
            >
              {STATUS_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All statuses" : s}
                </option>
              ))}
            </select>
            {hasActiveFilters && (
              <button type="button" className="btn btn-sm" onClick={resetFilters}>
                Reset filters
              </button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] table-fixed border-collapse">
              <colgroup>
                <col style={{ width: 44 }} />
                <col style={{ width: 104 }} />
                <col style={{ width: 128 }} />
                <col style={{ width: 118 }} />
                <col style={{ width: 124 }} />
                <col style={{ width: 124 }} />
                <col style={{ width: 96 }} />
                <col style={{ width: 72 }} />
              </colgroup>
              <thead>
                <tr className="table-head">
                  <th className="text-right">ID</th>
                  <th>Severity</th>
                  <th>Threat type</th>
                  <th>Status</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Time</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {alertsLoading && alerts.length === 0 && (
                  <tr>
                    <td colSpan={8} className="px-3 py-10 text-center">
                      <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">
                        Loading alerts…
                      </span>
                    </td>
                  </tr>
                )}

                {!alertsLoading && alerts.length === 0 && (
                  <tr>
                    <td colSpan={8}>
                      <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
                        <ShieldIcon size={22} className="text-dim" />
                        <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">
                          no alerts recorded
                        </div>
                        <p className="max-w-[420px] font-mono text-[9px] leading-4 text-dim">
                          {mode === "offline"
                            ? "The backend is unreachable, so no alert data is available right now."
                            : isCapturing
                              ? "Capture is running and detection is watching every packet. Suspicious behaviour will appear here immediately."
                              : "Start a capture and generate traffic — port scans, SYN floods, ARP conflicts and traffic spikes will be reported here."}
                        </p>
                      </div>
                    </td>
                  </tr>
                )}

                {!alertsLoading && alerts.length > 0 && filtered.length === 0 && (
                  <tr>
                    <td colSpan={8}>
                      <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
                        <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">
                          no matching alerts
                        </div>
                        <p className="font-mono text-[9px] text-dim">
                          the active filters exclude every stored alert.
                        </p>
                        <button type="button" className="btn btn-sm mt-1" onClick={resetFilters}>
                          Reset filters
                        </button>
                      </div>
                    </td>
                  </tr>
                )}

                {filtered.map((alert) => {
                  const isSelected = String(alert.id) === String(selectedId);
                  return (
                    <tr
                      key={alert.id}
                      className={`table-row cursor-pointer ${isSelected ? "table-row-selected" : ""}`}
                      onClick={() => setSelectedId(alert.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          setSelectedId(alert.id);
                        }
                      }}
                      tabIndex={0}
                      aria-selected={isSelected}
                    >
                      <td className="text-right tabular-nums text-dim">{alert.id}</td>
                      <td>
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td>
                        <span
                          className="mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle"
                          style={{ backgroundColor: threatTypeColor(alert.threatType) }}
                        />
                        <span className="align-middle text-muted">
                          {threatTypeLabel(alert.threatType)}
                        </span>
                      </td>
                      <td>
                        <AlertStatusBadge status={alert.status} />
                      </td>
                      <td title={alert.sourceIp || ""}>{alert.sourceIp || "—"}</td>
                      <td title={alert.destinationIp || ""}>{alert.destinationIp || "—"}</td>
                      <td
                        className="text-[10px] tabular-nums text-muted"
                        title={formatDateTime(alert.timestamp)}
                      >
                        {formatEpoch(alert.timestamp)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelectedId(alert.id);
                          }}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>

        {/* Alert details ------------------------------------------------ */}
        <Panel
          title="Alert details"
          meta={selected ? `alert #${selected.id}` : "inspector"}
          actions={
            selected ? (
              <button
                type="button"
                className="btn btn-sm h-7 w-7 px-0"
                onClick={() => setSelectedId(null)}
                aria-label="Close alert details"
                title="Close details"
              >
                <CloseIcon size={12} />
              </button>
            ) : null
          }
          bodyClassName={selected ? "px-3 py-2" : undefined}
        >
          {!selected ? (
            <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
              <ShieldIcon size={22} className="text-dim" />
              <p className="max-w-[280px] font-mono text-[9px] leading-4 text-dim">
                Select an alert row to inspect its description and the evidence
                that triggered the detection rule.
              </p>
            </div>
          ) : (
            <div>
              <div className="flex flex-wrap items-center gap-1.5 pb-2">
                <SeverityBadge severity={selected.severity} />
                <AlertStatusBadge status={selected.status} />
                <span className="chip">{threatTypeLabel(selected.threatType)}</span>
              </div>

              <div className="kv-row">
                <span className="kv-key">Source IP</span>
                <span className="kv-val">{selected.sourceIp || "—"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Destination IP</span>
                <span className="kv-val">{selected.destinationIp || "—"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Timestamp</span>
                <span className="kv-val">{formatDateTime(selected.timestamp)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Threat type</span>
                <span className="kv-val">{selected.threatType}</span>
              </div>

              <div className="mt-3">
                <div className="mb-1 font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                  Description
                </div>
                <p className="text-[11px] leading-5 text-muted">
                  {selected.description || "—"}
                </p>
              </div>

              <div className="mt-3">
                <div className="mb-1 font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                  Evidence — why this rule triggered
                </div>
                {evidenceEntries.length ? (
                  evidenceEntries.map(([key, value]) => (
                    <div
                      key={key}
                      className="grid grid-cols-[150px_minmax(0,1fr)] items-baseline gap-3 border-b border-edge/35 py-[4px] last:border-b-0"
                    >
                      <span className="text-[9px] font-semibold uppercase tracking-[0.1em] text-dim">
                        {prettyField(key)}
                      </span>
                      <span className="break-all font-mono text-[10px] leading-4 text-muted">
                        {evidenceValue(value)}
                      </span>
                    </div>
                  ))
                ) : (
                  <p className="font-mono text-[9px] text-dim">no evidence recorded</p>
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>
        </>
      )}
    </div>
  );
}
