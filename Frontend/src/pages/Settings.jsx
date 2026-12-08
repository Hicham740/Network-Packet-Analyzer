import { useState } from "react";
import Panel from "../components/Panel";
import ProtocolFilter from "../components/ProtocolFilter";
import StatusBadge, { ConnectionIndicator } from "../components/StatusBadge";
import { useCapture } from "../state/CaptureContext";
import {
  formatBytes,
  formatDuration,
  formatNumber,
} from "../utils/format";
import {
  AlertIcon,
  PlayIcon,
  RefreshIcon,
  ShieldIcon,
  StopIcon,
  TerminalIcon,
  WifiIcon,
} from "../components/Icons";

function startedLabel(value) {
  if (!value) return "—";
  const millis =
    typeof value === "number" ? (value > 1e12 ? value : value * 1000) : Date.parse(value);
  if (!millis || Number.isNaN(millis)) return "—";
  return new Date(millis).toLocaleString([], {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export default function Settings() {
  const {
    interfaces,
    interfacesLoading,
    interfacesError,
    refreshInterfaces,
    status,
    isCapturing,
    selectedInterface,
    setSelectedInterface,
    selectedProtocol,
    setCaptureFilter,
    packetLimit,
    setPacketLimit,
    startCapture,
    stopCapture,
    clearCapture,
    elapsedSeconds,
    stats,
    buffered,
    packetLimit: configuredLimit,
    connection,
    actionError,
    dismissActionError,
  } = useCapture();

  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const current = interfaces.find((item) => item.name === selectedInterface);
  const error = actionError || status.error || interfacesError;

  const handleStart = async () => {
    setBusy(true);
    await startCapture();
    setBusy(false);
  };

  const handleStop = async () => {
    setBusy(true);
    await stopCapture();
    setBusy(false);
  };

  const handleClear = async () => {
    setBusy(true);
    await clearCapture();
    setBusy(false);
    setConfirmClear(false);
  };

  return (
    <div className="space-y-3">
      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Panel
          title="Capture configuration"
          meta="applied to the backend sniffer"
          actions={<StatusBadge state={status.state} small />}
          bodyClassName="p-3"
        >
          <div className="grid gap-3 md:grid-cols-2">
            <div className="min-w-0">
              <label htmlFor="settings-interface" className="label-xs">
                Network interface
              </label>
              <div className="flex gap-1.5">
                <select
                  id="settings-interface"
                  className="field field-select"
                  value={selectedInterface}
                  disabled={isCapturing || !interfaces.length}
                  onChange={(event) => setSelectedInterface(event.target.value)}
                >
                  {!interfaces.length && <option value="">No interfaces found</option>}
                  {interfaces.map((item) => (
                    <option key={item.name} value={item.name}>
                      {item.name}
                      {item.ip ? ` — ${item.ip}` : ""}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={refreshInterfaces}
                  disabled={interfacesLoading || isCapturing}
                  className="btn h-8 w-8 shrink-0 px-0"
                  title="Re-enumerate interfaces"
                  aria-label="Re-enumerate interfaces"
                >
                  <RefreshIcon size={13} />
                </button>
              </div>
              <p className="mt-1 font-mono text-[9px] leading-4 text-dim">
                Loaded from the backend interface endpoint. Selection is locked
                while a capture is active.
              </p>
            </div>

            <ProtocolFilter
              id="settings-protocol"
              value={selectedProtocol}
              onChange={setCaptureFilter}
              label="Protocol filter"
            />

            <div>
              <label htmlFor="packet-limit" className="label-xs">
                Packet capture limit
              </label>
              <input
                id="packet-limit"
                type="number"
                min="0"
                step="1"
                className="field"
                value={packetLimit}
                onChange={(event) => setPacketLimit(event.target.value)}
              />
              <p className="mt-1 font-mono text-[9px] text-dim">
                0 = unlimited · limit is applied on the next start
              </p>
            </div>

            <div className="flex items-end gap-2">
              <button
                type="button"
                className="btn btn-start h-8 flex-1"
                onClick={handleStart}
                disabled={busy || isCapturing || !selectedInterface}
              >
                <PlayIcon size={11} />
                Start capture
              </button>
              <button
                type="button"
                className="btn btn-stop h-8 flex-1"
                onClick={handleStop}
                disabled={busy || !isCapturing}
              >
                <StopIcon size={11} />
                Stop capture
              </button>
            </div>
          </div>

          <div className="mt-3 grid gap-3 border-t border-edge/80 pt-3 sm:grid-cols-2">
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                Selected adapter
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-muted">
                {current?.name || "—"}
              </div>
              <div className="mt-0.5 truncate font-mono text-[9px] text-dim">
                {current?.description || "No interface selected"}
              </div>
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                Link metadata
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-muted">
                {current?.ip || "no IPv4"} · {current?.mac || "no MAC"}
              </div>
              <div className="mt-0.5 truncate font-mono text-[9px] text-dim">
                {current?.loopback ? "loopback adapter" : "physical / virtual adapter"}
              </div>
            </div>
          </div>

          {error && (
            <div className="strip-error mt-2 flex items-start gap-2 px-2.5 py-1.5 text-[10px]">
              <AlertIcon size={12} className="mt-[1px] shrink-0 text-red" />
              <div className="min-w-0 flex-1 break-words">
                <span className="font-mono font-semibold uppercase tracking-wider">
                  error —{" "}
                </span>
                {error}
              </div>
              {actionError && (
                <button
                  type="button"
                  onClick={dismissActionError}
                  className="shrink-0 font-mono text-[9px] uppercase text-red/80 hover:text-red"
                >
                  dismiss
                </button>
              )}
            </div>
          )}
        </Panel>

        <Panel
          title="Session state"
          meta="runtime values"
          actions={<ConnectionIndicator />}
          bodyClassName="p-3"
        >
          <div className="inset-box px-2.5 py-1">
            <div className="kv-row">
              <span className="kv-key">State</span>
              <span className="kv-val uppercase">{status.state}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Interface</span>
              <span className="kv-val">{status.interface || selectedInterface || "—"}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Filter</span>
              <span className="kv-val">{selectedProtocol}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Limit</span>
              <span className="kv-val">
                {configuredLimit > 0 ? `${formatNumber(configuredLimit)} pkts` : "unlimited"}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Captured</span>
              <span className="kv-val">
                {formatNumber(stats.totalPackets)} pkts · {formatBytes(stats.totalBytes)}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Buffer</span>
              <span className="kv-val">
                {formatNumber(buffered)} server · {formatNumber(stats.totalPackets)} session
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Duration</span>
              <span className="kv-val">{formatDuration(elapsedSeconds)}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Started at</span>
              <span className="kv-val">{startedLabel(status.startedAt)}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Transport</span>
              <span className="kv-val">
                {connection === "live"
                  ? "websocket + REST"
                  : connection === "polling"
                    ? "REST polling"
                    : "offline"}
              </span>
            </div>
          </div>

          <div className="mt-3 border-t border-edge/80 pt-3">
            {!confirmClear ? (
              <button
                type="button"
                className="btn btn-danger w-full"
                onClick={() => setConfirmClear(true)}
                disabled={busy}
              >
                Clear capture session
              </button>
            ) : (
              <div className="border border-red/40 bg-red/[0.05] p-2">
                <p className="text-[10px] leading-4 text-[#e5b3af]">
                  Remove all captured frames, statistics and packet details from
                  the current session?
                </p>
                <div className="mt-2 flex gap-2">
                  <button
                    type="button"
                    className="btn btn-danger h-7 flex-1 text-[9px]"
                    onClick={handleClear}
                    disabled={busy}
                  >
                    Confirm clear
                  </button>
                  <button
                    type="button"
                    className="btn h-7 flex-1 text-[9px]"
                    onClick={() => setConfirmClear(false)}
                    disabled={busy}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
            <p className="mt-2 font-mono text-[9px] leading-4 text-dim">
              Clearing stops an active capture and releases the session buffer.
              Interface settings are kept.
            </p>
          </div>
        </Panel>
      </div>

      <Panel
        title="Detected interfaces"
        meta={`${interfaces.length} reported by the backend`}
        actions={
          <button
            type="button"
            className="btn btn-sm h-6 px-2 text-[9px]"
            onClick={refreshInterfaces}
            disabled={interfacesLoading || isCapturing}
          >
            <RefreshIcon size={10} />
            {interfacesLoading ? "Loading" : "Refresh"}
          </button>
        }
        bodyClassName=""
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] table-fixed border-collapse">
            <colgroup>
              <col style={{ width: 120 }} />
              <col style={{ width: 130 }} />
              <col style={{ width: 160 }} />
              <col />
              <col style={{ width: 92 }} />
              <col style={{ width: 86 }} />
            </colgroup>
            <thead>
              <tr className="table-head">
                <th>Interface</th>
                <th>Address</th>
                <th>Hardware address</th>
                <th>Description</th>
                <th>State</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {interfaces.map((item) => {
                const selected = item.name === selectedInterface;
                return (
                  <tr
                    key={item.name}
                    className={`border-b border-edge/50 font-mono text-[10px] last:border-b-0 ${
                      selected ? "bg-raised" : ""
                    }`}
                  >
                    <td className="truncate px-2 py-[6px] text-txt">
                      {item.name}
                    </td>
                    <td className="truncate px-2 py-[6px] text-muted">
                      {item.ip || "—"}
                    </td>
                    <td className="truncate px-2 py-[6px] uppercase text-muted">
                      {item.mac || "—"}
                    </td>
                    <td className="truncate px-2 py-[6px] text-dim" title={item.description}>
                      {item.description || "—"}
                    </td>
                    <td className="px-2 py-[6px]">
                      <span
                        className={`inline-flex items-center gap-1.5 ${
                          selected ? "text-green" : "text-dim"
                        }`}
                      >
                        <span
                          className="status-dot"
                          style={{
                            backgroundColor: selected ? "#2fbf71" : "#55667c",
                          }}
                        />
                        {selected ? "SELECTED" : item.loopback ? "LOOPBACK" : "READY"}
                      </span>
                    </td>
                    <td className="px-2 py-[6px] text-right">
                      <button
                        type="button"
                        className="btn btn-sm h-6 px-2 text-[9px]"
                        onClick={() => setSelectedInterface(item.name)}
                        disabled={selected || isCapturing}
                        title={
                          isCapturing
                            ? "Stop capture before changing the interface"
                            : `Select ${item.name}`
                        }
                      >
                        {selected ? "In use" : "Use"}
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!interfaces.length && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center">
                    <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-dim">
                      no interfaces reported
                    </div>
                    <p className="mt-1 font-mono text-[9px] text-dim/80">
                      Check backend permissions and run interface discovery again.
                    </p>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="border-t border-edge bg-inset px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.06em] text-dim">
          loopback is de-prioritised · interface switch is locked while capturing
        </div>
      </Panel>

      <Panel title="Runtime notes" meta="capture prerequisites" bodyClassName="p-3">
        <div className="grid gap-3 md:grid-cols-3">
          <div className="flex gap-2.5 inset-box px-2.5 py-2">
            <ShieldIcon size={15} className="mt-[1px] shrink-0 text-amber" />
            <div>
              <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.12em] text-txt">
                Privileges
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                Linux requires root or CAP_NET_RAW to open a capture socket. The
                browser itself never touches the adapter.
              </p>
            </div>
          </div>
          <div className="flex gap-2.5 inset-box px-2.5 py-2">
            <TerminalIcon size={15} className="mt-[1px] shrink-0 text-accent" />
            <div>
              <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.12em] text-txt">
                Transport
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                REST for control and export, WebSocket for packet streaming. The
                UI falls back to REST polling automatically.
              </p>
            </div>
          </div>
          <div className="flex gap-2.5 inset-box px-2.5 py-2">
            <WifiIcon size={15} className="mt-[1px] shrink-0 text-green" />
            <div>
              <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.12em] text-txt">
                Interface source
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                {interfaces.length
                  ? `${interfaces.length} interfaces reported by the backend. Loopback is listed but de-prioritised.`
                  : "No interfaces have been reported. Check the backend service and permissions."}
              </p>
            </div>
          </div>
        </div>
      </Panel>
    </div>
  );
}
