import { useState } from "react";
import { useCapture } from "../state/CaptureContext";
import { formatDuration, formatNumber } from "../utils/format";
import {
  AlertIcon,
  ClockIcon,
  PlayIcon,
  RefreshIcon,
  StopIcon,
  TerminalIcon,
} from "./Icons";
import Panel from "./Panel";
import ProtocolFilter from "./ProtocolFilter";
import StatusBadge from "./StatusBadge";

export default function CapturePanel() {
  const {
    interfaces,
    interfacesLoading,
    interfacesError,
    refreshInterfaces,
    status,
    isCapturing,
    status: sessionStatus,
    selectedInterface,
    setSelectedInterface,
    selectedProtocol,
    setCaptureFilter,
    elapsedSeconds,
    stats,
    startCapture,
    stopCapture,
    actionError,
    dismissActionError,
  } = useCapture();

  const [busy, setBusy] = useState(false);
  const current = interfaces.find((item) => item.name === selectedInterface);
  const error = actionError || status.error || interfacesError;
  const limit = Number(sessionStatus.packetLimit) || 0;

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

  return (
    <Panel
      title="Capture Control"
      meta={isCapturing ? "live session" : "standby"}
      actions={
        <div className="flex items-center gap-2">
          {isCapturing && (
            <span className="hidden items-center gap-1 font-mono text-[9px] text-muted sm:inline-flex">
              <ClockIcon size={11} className="text-dim" />
              {formatDuration(elapsedSeconds)}
            </span>
          )}
          <StatusBadge state={status.state} small />
        </div>
      }
      bodyClassName="p-3"
    >
      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_200px_auto]">
        <div className="min-w-0">
          <label htmlFor="capture-interface" className="label-xs">
            Selected interface
          </label>
          <div className="flex min-w-0 gap-1.5">
            <select
              id="capture-interface"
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
              className="btn btn-sm h-8 w-8 shrink-0 px-0"
              title="Refresh interface list"
              aria-label="Refresh interface list"
            >
              <RefreshIcon size={13} className={interfacesLoading ? "opacity-50" : ""} />
            </button>
          </div>
          <p className="mt-1 truncate font-mono text-[9px] text-dim">
            {current
              ? `${current.description || current.name}${
                  current.mac ? ` · ${current.mac}` : ""
                }`
              : "select the adapter that carries the traffic to inspect"}
          </p>
        </div>

        <ProtocolFilter
          value={selectedProtocol}
          onChange={setCaptureFilter}
          label="Protocol filter"
        />

        <div className="flex items-end gap-2">
          <button
            type="button"
            className="btn btn-start h-8 min-w-[116px]"
            onClick={handleStart}
            disabled={busy || isCapturing || !selectedInterface}
          >
            <PlayIcon size={11} />
            Start capture
          </button>
          <button
            type="button"
            className="btn btn-stop h-8 min-w-[104px]"
            onClick={handleStop}
            disabled={busy || !isCapturing}
          >
            <StopIcon size={11} />
            Stop
          </button>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-x-5 gap-y-2 border-t border-edge/80 pt-2 font-mono text-[9px] uppercase tracking-[0.08em] text-dim">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>
            packets{" "}
            <span className="tabular-nums text-muted">
              {formatNumber(stats.totalPackets)}
            </span>
          </span>
          <span className="hidden h-3 w-px bg-edge sm:block" />
          <span>
            filter <span className="text-muted">{selectedProtocol}</span>
            {isCapturing && <span className="ml-1 text-green/80">live</span>}
          </span>
          <span className="hidden h-3 w-px bg-edge sm:block" />
          <span>
            limit{" "}
            <span className="text-muted">
              {limit > 0 ? formatNumber(limit) : "unlimited"}
            </span>
          </span>
        </div>
        <span className="flex items-center gap-1.5 normal-case tracking-normal text-dim">
          <TerminalIcon size={11} />
          capture runs in the Python backend · root required
        </span>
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
  );
}
