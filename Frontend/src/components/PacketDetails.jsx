import { useEffect, useMemo, useState } from "react";
import { useCapture } from "../state/CaptureContext";
import {
  formatNumber,
  lookupRecordType,
  prettyField,
} from "../utils/format";
import {
  AlertIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CloseIcon,
  CopyIcon,
  LayersIcon,
  PacketIcon,
} from "./Icons";
import HexDump from "./HexDump";
import ProtocolTag from "./ProtocolTag";

const LAYER_ORDER = [
  "ethernet",
  "arp",
  "ip",
  "ipv6",
  "tcp",
  "udp",
  "icmp",
  "dns",
  "other",
];

const LAYER_META = {
  ethernet: { label: "Ethernet II", color: "#d9a03c" },
  arp: { label: "Address Resolution Protocol", color: "#e06bb3" },
  ip: { label: "Internet Protocol v4", color: "#4f9cf9" },
  ipv6: { label: "Internet Protocol v6", color: "#3ac7d6" },
  tcp: { label: "Transmission Control Protocol", color: "#4f9cf9" },
  udp: { label: "User Datagram Protocol", color: "#a580f5" },
  icmp: { label: "Internet Control Message Protocol", color: "#45c48a" },
  dns: { label: "Domain Name System", color: "#e3a24a" },
  other: { label: "Other", color: "#7f90a6" },
};

const FIELD_LABELS = {
  source_mac: "Source MAC",
  destination_mac: "Destination MAC",
  ether_type: "EtherType",
  source_ip: "Source IP",
  destination_ip: "Destination IP",
  header_length: "Header Length",
  total_length: "Total Length",
  ttl: "TTL",
  protocol: "Protocol",
  version: "Version",
  source_port: "Source Port",
  destination_port: "Destination Port",
  sequence_number: "Sequence Number",
  acknowledgment_number: "Acknowledgment Number",
  window_size: "Window Size",
  transaction_id: "Transaction ID",
  hardware_type: "Hardware Type",
  protocol_type: "Protocol Type",
  hardware_size: "Hardware Size",
  protocol_size: "Protocol Size",
  sender_mac: "Sender MAC",
  sender_ip: "Sender IP",
  target_mac: "Target MAC",
  target_ip: "Target IP",
  rdlength: "Record Length",
};

const ETHERTYPES = {
  0x0800: "IPv4",
  0x0806: "ARP",
  0x86dd: "IPv6",
  0x8100: "802.1Q VLAN",
  0x88cc: "LLDP",
};

const IP_PROTOCOLS = {
  1: "ICMP",
  2: "IGMP",
  6: "TCP",
  17: "UDP",
  41: "IPv6",
  58: "ICMPv6",
};

function isMacKey(key) {
  return key === "source_mac" || key === "destination_mac" || key.endsWith("_mac");
}

function displayValue(layerKey, key, value) {
  if (value === null || value === undefined || value === "") return "—";

  if (key === "ether_type" && Number.isFinite(Number(value))) {
    const numeric = Number(value);
    const name = ETHERTYPES[numeric];
    return `${name ? `${name} · ` : ""}0x${numeric.toString(16).padStart(4, "0")}`;
  }

  if (layerKey === "ip" && key === "protocol" && Number.isFinite(Number(value))) {
    const numeric = Number(value);
    return IP_PROTOCOLS[numeric]
      ? `${IP_PROTOCOLS[numeric]} · ${numeric}`
      : String(numeric);
  }

  if (key === "header_length" && Number.isFinite(Number(value))) {
    const words = Number(value);
    return `${words} words · ${words * 4} bytes`;
  }

  if (key === "record_type" && Number.isFinite(Number(value))) {
    return `${lookupRecordType(value)} · ${value}`;
  }

  if (isMacKey(key)) return String(value).toUpperCase();

  if (typeof value === "boolean") return value ? "true" : "false";

  if (typeof value === "object") return JSON.stringify(value);

  return String(value);
}

function FieldRows({ layerKey, fields }) {
  const entries = Object.entries(fields || {});
  if (!entries.length) return null;

  return (
    <div className="border-t border-edge/60 px-3 py-1.5">
      {entries.map(([key, value]) => (
        <div
          key={key}
          className="grid grid-cols-[132px_minmax(0,1fr)] items-baseline gap-3 border-b border-edge/35 py-[4px] last:border-b-0"
        >
          <span className="text-[9px] font-semibold uppercase tracking-[0.1em] text-dim">
            {FIELD_LABELS[key] || prettyField(key)}
          </span>
          <span className="break-all font-mono text-[10px] leading-4 text-muted">
            {displayValue(layerKey, key, value)}
          </span>
        </div>
      ))}
    </div>
  );
}

function DnsSection({ title, items }) {
  if (!Array.isArray(items) || !items.length) return null;

  return (
    <div className="border-t border-edge/60 px-3 py-2">
      <div className="mb-1 font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
        {title} · {items.length}
      </div>
      <div className="space-y-1">
        {items.map((item, index) => (
          <div
            key={`${title}-${index}`}
            className="inset-box px-2 py-1.5"
          >
            <div className="mb-1 font-mono text-[8px] uppercase tracking-[0.12em] text-dim">
              {title.slice(0, -1)} {index + 1}
            </div>
            {Object.entries(item || {}).map(([key, value]) => (
              <div
                key={key}
                className="grid grid-cols-[92px_minmax(0,1fr)] gap-2 py-[1px] font-mono text-[10px]"
              >
                <span className="text-dim">
                  {FIELD_LABELS[key] || prettyField(key)}
                </span>
                <span className="break-all text-muted">
                  {displayValue("dns", key, value)}
                </span>
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

function LayerBlock({ layerKey, layerValue }) {
  const meta = LAYER_META[layerKey] || {
    label: prettyField(layerKey),
    color: "#7f90a6",
  };

  if (!layerValue || typeof layerValue !== "object") {
    return (
      <div className="border border-edge">
        <div className="flex items-center gap-2 border-b border-edge bg-panelhead px-3 py-1.5">
          <span className="h-1.5 w-1.5" style={{ backgroundColor: meta.color }} />
          <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.12em] text-muted">
            {meta.label}
          </span>
        </div>
        <div className="px-3 py-2 font-mono text-[10px] text-muted">
          {String(layerValue)}
        </div>
      </div>
    );
  }

  const { questions, answers, ...fields } = layerValue;

  return (
    <div className="border border-edge">
      <div className="flex items-center justify-between gap-2 border-b border-edge bg-panelhead px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0" style={{ backgroundColor: meta.color }} />
          <span className="truncate font-mono text-[9px] font-semibold uppercase tracking-[0.12em] text-muted">
            {meta.label}
          </span>
        </div>
        <span className="shrink-0 font-mono text-[8px] uppercase tracking-[0.1em] text-dim">
          {Object.keys(fields).length} fields
        </span>
      </div>
      <FieldRows layerKey={layerKey} fields={fields} />
      <DnsSection title="Questions" items={questions} />
      <DnsSection title="Answers" items={answers} />
    </div>
  );
}

export default function PacketDetails() {
  const {
    packets,
    selectedPacket,
    selectedDetail,
    selectedPacketId,
    selectPacket,
    detailLoading,
    detailError,
    status,
  } = useCapture();

  const [tab, setTab] = useState("summary");
  const [copied, setCopied] = useState(false);

  const packet = selectedDetail || selectedPacket;
  const index = packets.findIndex(
    (item) => String(item.id) === String(selectedPacketId),
  );
  const payload = selectedDetail?.payload;
  const payloadBytes = Number(payload?.length) || 0;

  const layers = useMemo(() => {
    const raw = selectedDetail?.layers || {};
    return Object.entries(raw)
      .map(([key, value]) => [String(key).toLowerCase(), value])
      .sort(([a], [b]) => {
        const ai = LAYER_ORDER.indexOf(a);
        const bi = LAYER_ORDER.indexOf(b);
        return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
      });
  }, [selectedDetail]);

  useEffect(() => setCopied(false), [selectedPacketId, tab]);

  const navigate = (delta) => {
    if (index === -1) return;
    const next = index + delta;
    if (next < 0 || next >= packets.length) return;
    selectPacket(packets[next].id);
  };

  const copyHex = async () => {
    try {
      await navigator.clipboard.writeText(payload?.hex || payload?.ascii || "");
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const tabs = [
    { id: "summary", label: "Summary" },
    { id: "headers", label: "Headers", count: layers.length || null },
    {
      id: "payload",
      label: "Payload",
      count: payloadBytes ? `${payloadBytes} B` : null,
    },
  ];

  return (
    <section className="panel flex min-h-[459px] min-w-0 flex-col xl:sticky xl:top-0 xl:max-h-[calc(100vh-124px)]">
      <header className="flex shrink-0 items-center justify-between gap-2 border-b border-edge bg-panelhead px-3 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0 bg-accent" />
          <h2 className="panel-title">Packet inspector</h2>
          {packet && (
            <span className="panel-sub shrink-0">#{packet.number}</span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            className="flex h-6 w-6 items-center justify-center border border-edge2 text-muted hover:border-edge3 hover:text-txt disabled:opacity-30"
            onClick={() => navigate(-1)}
            disabled={index <= 0}
            title="Previous packet"
            aria-label="Previous packet"
          >
            <ChevronUpIcon size={12} />
          </button>
          <button
            type="button"
            className="flex h-6 w-6 items-center justify-center border border-edge2 text-muted hover:border-edge3 hover:text-txt disabled:opacity-30"
            onClick={() => navigate(1)}
            disabled={index === -1 || index >= packets.length - 1}
            title="Next packet"
            aria-label="Next packet"
          >
            <ChevronDownIcon size={12} />
          </button>
          <button
            type="button"
            className="flex h-6 w-6 items-center justify-center border border-edge2 text-muted hover:border-red/60 hover:text-red disabled:opacity-30"
            onClick={() => selectPacket(null)}
            disabled={!packet}
            title="Clear selection"
            aria-label="Clear packet selection"
          >
            <CloseIcon size={12} />
          </button>
        </div>
      </header>

      {!packet ? (
        <div className="flex min-h-0 flex-1 flex-col items-center justify-center px-6 py-8 text-center">
          <span className="mb-3 flex h-11 w-11 items-center justify-center border border-edge2 bg-inset text-dim">
            <PacketIcon size={22} />
          </span>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
            no packet selected
          </p>
          <p className="mt-2 max-w-[250px] text-[11px] leading-5 text-dim">
            Select a row in the captured packets table to inspect its protocol
            layers, header fields and raw payload.
          </p>
          <div className="mt-4 w-full max-w-[250px] inset-box px-3 py-2 text-left font-mono text-[9px] leading-5 text-dim">
            <div>
              <span className="text-accent">01</span> click a packet row
            </div>
            <div>
              <span className="text-accent">02</span> review summary + headers
            </div>
            <div>
              <span className="text-accent">03</span> inspect payload bytes
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="shrink-0 border-b border-edge bg-inset px-3 py-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <ProtocolTag protocol={packet.protocol} />
                <span className="truncate font-mono text-[9px] text-dim">
                  {packet.timeLabel}
                </span>
              </div>
              <span className="font-mono text-[9px] tabular-nums text-dim">
                {formatNumber(packet.length)} bytes
              </span>
            </div>
            <div className="mt-1.5 truncate font-mono text-[10px] text-muted" title={packet.info}>
              {packet.source}
              {packet.srcPort ? `:${packet.srcPort}` : ""}
              <span className="mx-1.5 text-dim">→</span>
              {packet.destination}
              {packet.dstPort ? `:${packet.dstPort}` : ""}
            </div>
            <p className="mt-1 line-clamp-2 text-[10px] leading-4 text-muted" title={packet.info}>
              {packet.info}
            </p>
          </div>

          <div className="flex shrink-0 border-b border-edge bg-panel px-1">
            {tabs.map((entry) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => setTab(entry.id)}
                className={`tab ${tab === entry.id ? "tab-active" : ""}`}
              >
                {entry.label}
                {entry.count !== null && (
                  <span className="ml-1.5 font-mono text-[8px] text-dim">
                    {entry.count}
                  </span>
                )}
              </button>
            ))}
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto p-3">
            {detailError && (
              <div className="strip-error mb-2 flex items-start gap-2 px-2 py-1.5 text-[10px]">
                <AlertIcon size={12} className="mt-[1px] shrink-0 text-red" />
                {detailError}
              </div>
            )}

            {detailLoading && !selectedDetail && (
              <div className="mb-2 inset-box px-2 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-dim">
                reading frame data<span className="ml-1 text-accent">...</span>
              </div>
            )}

            {tab === "summary" && (
              <div>
                <div className="mb-2 flex items-center gap-2">
                  <LayersIcon size={12} className="text-dim" />
                  <span className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                    frame overview
                  </span>
                </div>
                <div className="inset-box px-3 py-1">
                  <div className="kv-row">
                    <span className="kv-key">Frame number</span>
                    <span className="kv-val">#{packet.number}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Protocol</span>
                    <span className="kv-val">
                      <ProtocolTag protocol={packet.protocol} />
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Source</span>
                    <span className="kv-val">{packet.source}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Destination</span>
                    <span className="kv-val">{packet.destination}</span>
                  </div>
                  {packet.srcPort !== null && packet.srcPort !== undefined && (
                    <div className="kv-row">
                      <span className="kv-key">Source port</span>
                      <span className="kv-val">{packet.srcPort}</span>
                    </div>
                  )}
                  {packet.dstPort !== null && packet.dstPort !== undefined && (
                    <div className="kv-row">
                      <span className="kv-key">Destination port</span>
                      <span className="kv-val">{packet.dstPort}</span>
                    </div>
                  )}
                  <div className="kv-row">
                    <span className="kv-key">Frame length</span>
                    <span className="kv-val">
                      {formatNumber(packet.length)} bytes
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Capture time</span>
                    <span className="kv-val">{packet.timeLabel}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Interface</span>
                    <span className="kv-val">{status.interface || "—"}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Info</span>
                    <span className="kv-val">{packet.info || "—"}</span>
                  </div>
                </div>

                <p className="mt-2 inset-box px-3 py-2 font-mono text-[9px] leading-4 text-dim">
                  {layers.length
                    ? `${layers.length} decoded protocol layer${
                        layers.length === 1 ? "" : "s"
                      } · open the Headers tab for field-level detail.`
                    : detailLoading
                      ? "Fetching decoded headers from the capture service…"
                      : "No decoded layer information was returned for this frame."}
                </p>
              </div>
            )}

            {tab === "headers" && (
              <div className="space-y-2">
                {layers.length ? (
                  layers.map(([key, value]) => (
                    <LayerBlock key={key} layerKey={key} layerValue={value} />
                  ))
                ) : (
                  <div className="flex flex-col items-center justify-center gap-2 border border-dashed border-edge px-4 py-12 text-center">
                    <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-dim">
                      no header detail
                    </span>
                    <p className="max-w-[230px] font-mono text-[9px] leading-4 text-dim/80">
                      {detailLoading
                        ? "The selected frame is being dissected."
                        : "This frame did not expose any decodable protocol layers."}
                    </p>
                  </div>
                )}
              </div>
            )}

            {tab === "payload" && (
              <div>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                      raw payload
                    </div>
                    <div className="mt-0.5 font-mono text-[9px] text-dim">
                      {payloadBytes
                        ? `${formatNumber(payloadBytes)} bytes · hexadecimal + ascii`
                        : "no application data"}
                    </div>
                  </div>
                  {payloadBytes > 0 && (
                    <button
                      type="button"
                      onClick={copyHex}
                      className="btn btn-sm h-6 px-2 text-[9px]"
                      title="Copy payload hex to clipboard"
                    >
                      {copied ? <CheckIcon size={11} /> : <CopyIcon size={11} />}
                      {copied ? "Copied" : "Copy hex"}
                    </button>
                  )}
                </div>

                {payloadBytes > 0 ? (
                  <>
                    <HexDump hex={payload?.hex} />
                    <p className="mt-2 font-mono text-[9px] leading-4 text-dim">
                      Payload is the transport-layer data after protocol headers.
                      Control frames such as ARP and bare TCP ACKs may carry none.
                    </p>
                  </>
                ) : (
                  <div className="flex flex-col items-center justify-center gap-2 border border-dashed border-edge px-4 py-12 text-center">
                    <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-dim">
                      payload unavailable
                    </span>
                    <p className="max-w-[240px] font-mono text-[9px] leading-4 text-dim/80">
                      {detailLoading
                        ? "The frame payload is still being read."
                        : "No user payload was captured for this frame. This is normal for ARP, SYN, ACK and other control traffic."}
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
