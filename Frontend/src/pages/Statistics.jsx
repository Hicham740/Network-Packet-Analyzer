import Panel from "../components/Panel";
import ProtocolDonut from "../components/ProtocolDonut";
import StatisticsCards from "../components/StatisticsCards";
import TrafficChart from "../components/TrafficChart";
import { useCapture } from "../state/CaptureContext";
import {
  formatBytes,
  formatDuration,
  formatNumber,
  protocolColor,
  TRACKED_PROTOCOLS,
} from "../utils/format";

export default function Statistics() {
  const { stats, series, status, elapsedSeconds, isCapturing } = useCapture();
  const total = Number(stats.totalPackets) || 0;

  return (
    <div className="space-y-3">
      <StatisticsCards />

      <Panel
        title="Traffic over time"
        meta={`${series.length} one-second samples`}
        actions={
          <span className="panel-sub">
            {isCapturing ? "live sampling" : "session snapshot"}
          </span>
        }
        bodyClassName="p-3"
      >
        <TrafficChart series={series} />
      </Panel>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_420px]">
        <Panel
          title="Protocol breakdown"
          meta="packet count and share"
          bodyClassName=""
        >
          <table className="w-full table-fixed border-collapse">
            <colgroup>
              <col style={{ width: 92 }} />
              <col style={{ width: 92 }} />
              <col style={{ width: 72 }} />
              <col />
            </colgroup>
            <thead>
              <tr className="table-head">
                <th>Protocol</th>
                <th className="text-right">Packets</th>
                <th className="text-right">Share</th>
                <th>Distribution</th>
              </tr>
            </thead>
            <tbody>
              {TRACKED_PROTOCOLS.map((protocol) => {
                const count = Number(stats.protocols?.[protocol]) || 0;
                const percent = total ? (count / total) * 100 : 0;
                const color = protocolColor(protocol);
                return (
                  <tr
                    key={protocol}
                    className="border-b border-edge/50 font-mono text-[11px] last:border-b-0"
                  >
                    <td className="px-2 py-[7px]">
                      <span className="inline-flex items-center gap-2 text-muted">
                        <span
                          className="h-2 w-2"
                          style={{ backgroundColor: color }}
                        />
                        {protocol}
                      </span>
                    </td>
                    <td className="px-2 py-[7px] text-right tabular-nums text-muted">
                      {formatNumber(count)}
                    </td>
                    <td className="px-2 py-[7px] text-right tabular-nums text-dim">
                      {percent.toFixed(1)}%
                    </td>
                    <td className="px-2 py-[7px]">
                      <div className="h-[5px] w-full bg-track">
                        <div
                          className="h-full"
                          style={{
                            width: `${percent ? Math.max(percent, 1) : 0}%`,
                            backgroundColor: color,
                            opacity: 0.72,
                          }}
                        />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
            <tfoot>
              <tr className="border-t border-edge2 bg-inset font-mono text-[10px]">
                <td className="px-2 py-2 font-semibold uppercase tracking-[0.1em] text-muted">
                  Total
                </td>
                <td className="px-2 py-2 text-right tabular-nums text-txt">
                  {formatNumber(total)}
                </td>
                <td className="px-2 py-2 text-right tabular-nums text-dim">
                  {total ? "100.0%" : "0.0%"}
                </td>
                <td />
              </tr>
            </tfoot>
          </table>
        </Panel>

        <Panel title="Protocol mix" meta="share of captured frames" bodyClassName="p-3">
          <ProtocolDonut protocols={stats.protocols} />
        </Panel>
      </div>

      <Panel title="Session record" meta="current capture context" bodyClassName="">
        <div className="grid gap-x-6 px-3 py-1 md:grid-cols-2">
          <div className="kv-row">
            <span className="kv-key">Capture state</span>
            <span className="kv-val uppercase">{status.state}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Interface</span>
            <span className="kv-val">{status.interface || "—"}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Protocol filter</span>
            <span className="kv-val">{status.protocol || "ALL"}</span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Duration</span>
            <span className="kv-val">
              {formatDuration(elapsedSeconds)} · {formatNumber(total)} frames
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Data volume</span>
            <span className="kv-val">
              {formatBytes(stats.totalBytes)} ({formatNumber(stats.totalBytes)}{" "}
              bytes)
            </span>
          </div>
          <div className="kv-row">
            <span className="kv-key">Buffer mode</span>
            <span className="kv-val">
              capped frontend store · backend retains session
            </span>
          </div>
        </div>
      </Panel>
    </div>
  );
}
