import { useState } from "react";
import Panel from "../components/Panel";
import StatusBadge from "../components/StatusBadge";
import { useCapture } from "../state/CaptureContext";
import {
  formatBytes,
  formatNumber,
  protocolColor,
  TRACKED_PROTOCOLS,
} from "../utils/format";
import {
  AlertIcon,
  CheckIcon,
  DownloadIcon,
  ExportIcon,
  ShieldIcon,
} from "../components/Icons";

export default function Export() {
  const {
    stats,
    status,
    buffered,
    exporting,
    lastExport,
    exportError,
    exportCapture,
    resetExport,
  } = useCapture();

  const [localError, setLocalError] = useState(null);
  const total = Number(stats.totalPackets) || 0;
  // PCAP export writes the frames still held in the backend buffer.
  const available = Number(buffered) || total;
  const evicted = Math.max(0, total - available);
  const disabled = exporting || available === 0;

  const handleExport = async () => {
    setLocalError(null);
    const result = await exportCapture();
    if (!result) {
      setLocalError("The export request did not return a downloadable file.");
    }
  };

  return (
    <div className="space-y-3">
      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="space-y-3">
          <Panel
            title="Export capture"
            meta="current session snapshot"
            actions={<StatusBadge state={status.state} small />}
            bodyClassName="p-3"
          >
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                Packets available
              </div>
              <div className="mt-1 font-mono text-[20px] font-semibold leading-none tabular-nums text-txt">
                {formatNumber(available)}
              </div>
              <div className="mt-1 font-mono text-[9px] text-dim">
                frames in session buffer
              </div>
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                Traffic volume
              </div>
              <div className="mt-1 font-mono text-[20px] font-semibold leading-none tabular-nums text-txt">
                {formatBytes(stats.totalBytes)}
              </div>
              <div className="mt-1 font-mono text-[9px] text-dim">
                captured this session
              </div>
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                Export format
              </div>
              <select
                className="field field-select mt-1.5 h-7 text-[10px]"
                value="pcap"
                disabled
                aria-label="Export format"
              >
                <option value="pcap">PCAP · libpcap</option>
              </select>
              <div className="mt-1 font-mono text-[9px] text-dim">
                Wireshark compatible
              </div>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-end justify-between gap-2 border-t border-edge/80 pt-3">
            <div className="min-w-0">
              <div className="font-mono text-[9px] uppercase tracking-[0.12em] text-dim">
                export destination
              </div>
              <div className="mt-0.5 truncate font-mono text-[10px] text-muted">
                generated on the backend · streamed to this device
              </div>
            </div>
            <button
              type="button"
              className="btn btn-primary h-8 min-w-[160px]"
              onClick={handleExport}
              disabled={disabled}
            >
              <ExportIcon size={12} />
              {exporting ? "Writing PCAP…" : "Export PCAP"}
            </button>
          </div>

          {available === 0 && (
            <p className="mt-2 inset-box px-2.5 py-2 font-mono text-[9px] text-dim">
              No frames are available. Start a capture and let traffic accumulate
              before exporting.
            </p>
          )}

          {(exportError || localError) && (
            <div className="strip-error mt-2 flex items-start gap-2 px-2.5 py-2 text-[10px]">
              <AlertIcon size={12} className="mt-[1px] shrink-0 text-red" />
              <div className="min-w-0 flex-1">
                <span className="font-mono font-semibold uppercase tracking-wider">
                  export failed —{" "}
                </span>
                {exportError || localError}
              </div>
            </div>
          )}

          {lastExport && (
            <div className="mt-3 border border-green/30 bg-green/[0.04] px-3 py-2.5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex min-w-0 items-start gap-2">
                  <CheckIcon size={14} className="mt-[1px] shrink-0 text-green" />
                  <div className="min-w-0">
                    <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-green">
                      export ready
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-[#d2e6da]">
                      {lastExport.filename}
                    </div>
                    <div className="mt-0.5 font-mono text-[9px] text-dim">
                      {formatNumber(lastExport.packets)} packets ·{" "}
                      {formatBytes(lastExport.bytes)} · generated by backend
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <a
                    href={lastExport.downloadUrl}
                    download={lastExport.filename}
                    className="btn btn-primary h-7 px-3 text-[9px]"
                  >
                    <DownloadIcon size={11} />
                    Download
                  </a>
                  <button
                    type="button"
                    onClick={resetExport}
                    className="btn h-7 px-2 text-[9px]"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <p className="mt-2 border-t border-green/15 pt-1.5 font-mono text-[9px] leading-4 text-[#8fb4a0]">
                Open the downloaded file in Wireshark to inspect frames, follow
                streams and apply display filters.
              </p>
            </div>
          )}

        </Panel>

        <Panel
          title="Session composition"
          meta="protocol mix across the session"
          bodyClassName="p-3"
        >
          {total > 0 ? (
            <div className="space-y-[7px]">
              {TRACKED_PROTOCOLS.map((protocol) => {
                const count = Number(stats.protocols?.[protocol]) || 0;
                if (!count) return null;
                const percent = (count / total) * 100;
                return (
                  <div
                    key={protocol}
                    className="flex items-center gap-2 font-mono text-[10px]"
                  >
                    <span
                      className="h-1.5 w-1.5 shrink-0"
                      style={{ backgroundColor: protocolColor(protocol) }}
                    />
                    <span className="w-11 shrink-0 text-muted">{protocol}</span>
                    <span className="h-[3px] flex-1 bg-track">
                      <span
                        className="block h-full"
                        style={{
                          width: `${Math.max(percent, 1)}%`,
                          backgroundColor: protocolColor(protocol),
                          opacity: 0.72,
                        }}
                      />
                    </span>
                    <span className="w-10 shrink-0 text-right tabular-nums text-muted">
                      {formatNumber(count)}
                    </span>
                    <span className="w-10 shrink-0 text-right tabular-nums text-dim">
                      {percent.toFixed(1)}%
                    </span>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="border border-dashed border-edge px-3 py-5 text-center font-mono text-[9px] uppercase tracking-[0.14em] text-dim">
              buffer empty
            </p>
          )}
          <p className="mt-2 border-t border-edge/70 pt-1.5 font-mono text-[9px] leading-4 text-dim">
            Table display filters and the capture filter do not remove frames
            already retained by the backend. The export contains the{" "}
            {formatNumber(available)} most recent frames
            {evicted > 0
              ? `; ${formatNumber(evicted)} older ones were evicted from memory.`
              : "."}
          </p>
        </Panel>
        </div>

        <div className="space-y-3">
          <Panel title="Export workflow" bodyClassName="p-3">
            <ol className="space-y-2">
              {[
                ["01", "Capture frames", "Start a session and let the sniffer accumulate packets."],
                ["02", "Optionally stop", "Stopping is not required; export takes a snapshot of the current buffer."],
                ["03", "Write PCAP", "The backend serialises retained frames with Scapy."],
                ["04", "Download", "Fetch the file and open it with Wireshark or tcpdump."],
              ].map(([step, title, body]) => (
                <li key={step} className="flex gap-2.5">
                  <span className="mt-[1px] font-mono text-[10px] font-semibold text-accent">
                    {step}
                  </span>
                  <div>
                    <div className="text-[10px] font-semibold uppercase tracking-[0.1em] text-muted">
                      {title}
                    </div>
                    <p className="mt-0.5 text-[10px] leading-4 text-dim">{body}</p>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="File notes" bodyClassName="p-3">
            <div className="flex gap-2.5">
              <ShieldIcon size={15} className="mt-[1px] shrink-0 text-amber" />
              <div className="space-y-2 text-[10px] leading-4 text-dim">
                <p>
                  PCAP files contain raw packet headers and payloads. Treat them as
                  sensitive network evidence; they may include credentials,
                  hostnames and private addresses.
                </p>
                <p>
                  The backend writes a temporary file on its host and streams it to
                  your browser. Download it to keep a copy.
                </p>
              </div>
            </div>
          </Panel>
        </div>
      </div>

      <Panel title="Session boundary" meta="what gets exported" bodyClassName="">
        <div className="grid gap-x-6 px-3 py-1 md:grid-cols-2">
          <div className="kv-row">
            <span className="kv-key">Session state</span>
            <span className="kv-val uppercase">{status.state}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Interface</span>
            <span className="kv-val">{status.interface || "—"}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Capture filter</span>
            <span className="kv-val">{status.protocol || "ALL"}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Retained frames</span>
            <span className="kv-val">{formatNumber(available)}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Session frames</span>
            <span className="kv-val">{formatNumber(total)}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Data volume</span>
            <span className="kv-val">{formatBytes(stats.totalBytes)}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Format</span>
            <span className="kv-val">libpcap · Ethernet link type</span>
          </div>
        </div>
      </Panel>
    </div>
  );
}
