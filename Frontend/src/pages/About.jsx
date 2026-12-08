import Panel from "../components/Panel";
import { ConnectionIndicator } from "../components/StatusBadge";
import { describeBackend } from "../services/api";
import { useCapture } from "../state/CaptureContext";
import {
  ArrowRightIcon,
  LayersIcon,
  ShieldIcon,
  TerminalIcon,
} from "../components/Icons";

const TECHNOLOGIES = [
  ["React 18", "interface and component state"],
  ["Vite", "development server and bundling"],
  ["Tailwind CSS", "compact dark tool styling"],
  ["FastAPI", "capture control REST API"],
  ["WebSockets", "live packet and statistics stream"],
  ["Scapy", "packet capture and dissection"],
  ["PCAP", "Wireshark-compatible export"],
];

export default function About() {
  const { connection } = useCapture();

  return (
    <div className="space-y-3">
      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_400px]">
        <Panel title="Project" meta="network packet analyzer" bodyClassName="p-4">
          <div className="flex flex-wrap items-start gap-3">
            <img
              src="/logo.svg"
              alt="Network Packet Analyzer"
              className="h-11 w-11 shrink-0"
            />
            <div className="min-w-0">
              <h1 className="font-mono text-[16px] font-semibold uppercase tracking-[0.1em] text-txt">
                Network Packet Analyzer
              </h1>
              <p className="mt-1 font-mono text-[9px] uppercase tracking-[0.16em] text-dim">
                real-time capture · dissection · traffic telemetry
              </p>
            </div>
          </div>

          <p className="mt-4 max-w-[720px] text-[12px] leading-6 text-muted">
            A desktop-oriented web console for observing live network traffic. The
            Python backend captures frames and dissects Ethernet, IPv4, TCP, UDP,
            ICMP, DNS and ARP. This React interface provides capture control,
            protocol filtering, a live packet table, packet inspection, traffic
            statistics and PCAP export.
          </p>

          <div className="mt-4 grid gap-2 sm:grid-cols-3">
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] uppercase tracking-[0.14em] text-dim">
                Version
              </div>
              <div className="mt-1 font-mono text-[11px] text-txt">1.0.0</div>
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] uppercase tracking-[0.14em] text-dim">
                API base
              </div>
              <div className="mt-1 truncate font-mono text-[11px] text-txt">
                {describeBackend()}
              </div>
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="font-mono text-[8px] uppercase tracking-[0.14em] text-dim">
                Data source
              </div>
              <div className="mt-1 flex items-center gap-2 font-mono text-[11px] text-txt">
                <ConnectionIndicator compact />
                {connection === "live"
                  ? "websocket"
                  : connection === "polling"
                    ? "rest polling"
                    : "offline"}
              </div>
            </div>
          </div>
        </Panel>

        <Panel title="Architecture" meta="separation of concerns" bodyClassName="p-3">
          <div className="space-y-2">
            <div className="inset-box px-2.5 py-2">
              <div className="flex items-center gap-2 font-mono text-[9px] uppercase tracking-[0.12em] text-txt">
                <LayersIcon size={12} className="text-accent" />
                React console
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                Dashboard, tables, charts, packet inspector. Never captures
                traffic directly.
              </p>
            </div>
            <div className="flex justify-center text-dim">
              <ArrowRightIcon size={13} className="rotate-90" />
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="flex items-center gap-2 font-mono text-[9px] uppercase tracking-[0.12em] text-txt">
                <TerminalIcon size={12} className="text-amber" />
                FastAPI service
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                REST control plane, WebSocket stream, session buffer and PCAP
                serialisation.
              </p>
            </div>
            <div className="flex justify-center text-dim">
              <ArrowRightIcon size={13} className="rotate-90" />
            </div>
            <div className="inset-box px-2.5 py-2">
              <div className="flex items-center gap-2 font-mono text-[9px] uppercase tracking-[0.12em] text-txt">
                <ShieldIcon size={12} className="text-green" />
                Scapy / NIC
              </div>
              <p className="mt-1 text-[10px] leading-4 text-dim">
                Privileged packet capture on the selected network interface.
              </p>
            </div>
          </div>
        </Panel>
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_400px]">
        <Panel title="Technologies" meta="build stack" bodyClassName="p-3">
          <div className="grid gap-2 sm:grid-cols-2">
            {TECHNOLOGIES.map(([name, role]) => (
              <div
                key={name}
                className="flex items-baseline justify-between gap-3 inset-box px-2.5 py-1.5"
              >
                <span className="font-mono text-[10px] font-semibold text-txt">
                  {name}
                </span>
                <span className="text-right font-mono text-[8px] uppercase tracking-[0.06em] text-dim">
                  {role}
                </span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Purpose" meta="learning goals" bodyClassName="p-3">
          <ul className="space-y-1.5 text-[11px] leading-5 text-muted">
            {[
              "Understand what traffic is present on a local network.",
              "Map protocols and hosts through a live packet table.",
              "Inspect headers and payload at frame level.",
              "Read traffic statistics while a capture is running.",
              "Practice PCAP export and offline analysis in Wireshark.",
            ].map((item) => (
              <li key={item} className="flex gap-2">
                <span className="mt-[7px] h-1 w-1 shrink-0 bg-accent" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </div>
  );
}
