import { useEffect, useMemo, useRef, useState } from "react";
import { useCapture } from "../state/CaptureContext";
import {
  formatNumber,
  TRACKED_PROTOCOLS,
} from "../utils/format";
import {
  FilterIcon,
  PlayIcon,
  SearchIcon,
} from "./Icons";
import ProtocolTag from "./ProtocolTag";

const LIMIT_OPTIONS = [100, 250, 500, 1000, 2000];

export default function PacketTable() {
  const {
    packets,
    totalCaptured,
    buffered,
    selectedPacketId,
    selectPacket,
    isCapturing,
    selectedInterface,
    startCapture,
  } = useCapture();

  const [displayFilter, setDisplayFilter] = useState("ALL");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(500);
  const [follow, setFollow] = useState(true);
  const [starting, setStarting] = useState(false);
  const scrollRef = useRef(null);

  const displayProtocols = useMemo(() => {
    const set = new Set(TRACKED_PROTOCOLS);
    for (const packet of packets) {
      if (packet.protocol) set.add(packet.protocol);
    }
    return Array.from(set);
  }, [packets]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const result = packets.filter((packet) => {
      if (displayFilter !== "ALL" && packet.protocol !== displayFilter) {
        return false;
      }
      if (!needle) return true;
      const haystack = [
        packet.number,
        packet.protocol,
        packet.source,
        packet.destination,
        packet.srcPort,
        packet.dstPort,
        packet.info,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
    return result.slice(-limit);
  }, [displayFilter, limit, packets, query]);

  useEffect(() => {
    if (!follow) return;
    const element = scrollRef.current;
    if (!element) return;
    element.scrollTop = element.scrollHeight;
  }, [filtered.length, follow, packets]);

  const handleSelect = (id) => {
    setFollow(false);
    selectPacket(id);
  };

  const handleScroll = () => {
    const element = scrollRef.current;
    if (!element) return;
    const atBottom =
      element.scrollHeight - element.scrollTop - element.clientHeight < 24;
    setFollow(atBottom);
  };

  const handleStart = async () => {
    setStarting(true);
    await startCapture();
    setStarting(false);
  };

  const emptyBuffered = packets.length === 0;
  const selectedKey = selectedPacketId === null ? null : String(selectedPacketId);

  return (
    <section className="panel flex min-w-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-edge bg-panelhead px-3 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="h-1.5 w-1.5 shrink-0 bg-accent" />
          <h2 className="panel-title">Captured packets</h2>
          <span className="chip">
            {formatNumber(totalCaptured)} captured
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <SearchIcon
              size={12}
              className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-dim"
            />
            <input
              type="text"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="filter host / info"
              className="field h-7 w-[154px] pl-6 text-[10px]"
              aria-label="Filter displayed packets"
            />
          </div>

          <div className="relative">
            <FilterIcon
              size={11}
              className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-dim"
            />
            <select
              value={displayFilter}
              onChange={(event) => setDisplayFilter(event.target.value)}
              className="field field-select h-7 w-[104px] pl-6 text-[10px]"
              aria-label="Display protocol filter"
              title="Display filter (does not change the capture filter)"
            >
              <option value="ALL">ALL</option>
              {displayProtocols.map((protocol) => (
                <option key={protocol} value={protocol}>
                  {protocol}
                </option>
              ))}
            </select>
          </div>

          <select
            value={limit}
            onChange={(event) => setLimit(Number(event.target.value))}
            className="field field-select h-7 w-[88px] text-[10px]"
            aria-label="Display row limit"
            title="Maximum rows rendered in the table"
          >
            {LIMIT_OPTIONS.map((value) => (
              <option key={value} value={value}>
                {value} rows
              </option>
            ))}
          </select>

          <label
            className="flex h-7 cursor-pointer select-none items-center gap-1.5 border border-edge2 bg-panel2 px-2 font-mono text-[9px] uppercase tracking-[0.08em] text-muted hover:border-edge3"
            title="Automatically scroll to the newest packet"
          >
            <input
              type="checkbox"
              checked={follow}
              onChange={(event) => setFollow(event.target.checked)}
              className="h-3 w-3 accent-[#3f8cff]"
            />
            follow
          </label>
        </div>
      </div>

      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="h-[388px] overflow-auto"
      >
        <table className="w-full min-w-[800px] table-fixed border-collapse">
          <colgroup>
            <col style={{ width: 54 }} />
            <col style={{ width: 96 }} />
            <col style={{ width: 72 }} />
            <col style={{ width: 132 }} />
            <col style={{ width: 132 }} />
            <col style={{ width: 64 }} />
            <col />
          </colgroup>
          <thead>
            <tr className="table-head">
              <th className="text-right">No.</th>
              <th>Time</th>
              <th>Protocol</th>
              <th>Source</th>
              <th>Destination</th>
              <th className="text-right">Length</th>
              <th>Info</th>
            </tr>
          </thead>
          <tbody>
            {emptyBuffered && (
              <tr>
                <td colSpan={7}>
                  <div className="flex h-[330px] flex-col items-center justify-center gap-2 px-4 text-center">
                    <div className="mb-1 font-mono text-[10px] uppercase tracking-[0.18em] text-muted">
                      no packets in buffer
                    </div>
                    <p className="max-w-[340px] font-mono text-[9px] leading-4 text-dim">
                      {isCapturing
                        ? "Capture is active. Frames will appear here as soon as the interface receives traffic."
                        : "Select an interface in the capture panel, then start a capture session to populate this table."}
                    </p>
                    {!isCapturing && (
                      <button
                        type="button"
                        onClick={handleStart}
                        className="btn btn-start mt-2"
                        disabled={starting || !selectedInterface}
                      >
                        <PlayIcon size={10} />
                        {starting ? "Starting…" : "Start capture"}
                      </button>
                    )}
                    <span className="mt-1 font-mono text-[8px] uppercase tracking-[0.14em] text-dim/60">
                      buffer cap 5,000 frames · follow mode {follow ? "on" : "off"}
                    </span>
                  </div>
                </td>
              </tr>
            )}

            {!emptyBuffered && filtered.length === 0 && (
              <tr>
                <td colSpan={7}>
                  <div className="flex h-[330px] flex-col items-center justify-center gap-2 px-4 text-center">
                    <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">
                      no matching frames
                    </div>
                    <p className="font-mono text-[9px] text-dim">
                      display filter &amp; search excluded every buffered packet.
                    </p>
                    <button
                      type="button"
                      className="btn btn-sm mt-2"
                      onClick={() => {
                        setDisplayFilter("ALL");
                        setQuery("");
                      }}
                    >
                      Reset display filter
                    </button>
                  </div>
                </td>
              </tr>
            )}

            {filtered.map((packet) => {
              const selected = selectedKey === String(packet.id);
              return (
                <tr
                  key={String(packet.id)}
                  className={`table-row ${selected ? "table-row-selected" : ""}`}
                  onClick={() => handleSelect(packet.id)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      handleSelect(packet.id);
                    }
                  }}
                  tabIndex={0}
                  aria-selected={selected}
                >
                  <td className="text-right tabular-nums text-dim">
                    {packet.number}
                  </td>
                  <td className="text-[10px] tabular-nums text-muted">
                    {packet.timeLabel}
                  </td>
                  <td>
                    <ProtocolTag protocol={packet.protocol} compact />
                  </td>
                  <td
                    title={
                      packet.srcPort ? `${packet.source}:${packet.srcPort}` : packet.source
                    }
                  >
                    {packet.source}
                  </td>
                  <td
                    title={
                      packet.dstPort
                        ? `${packet.destination}:${packet.dstPort}`
                        : packet.destination
                    }
                  >
                    {packet.destination}
                  </td>
                  <td className="text-right tabular-nums text-muted">
                    {formatNumber(packet.length)}
                  </td>
                  <td className="text-muted" title={packet.info}>
                    {packet.info}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-edge bg-inset px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.06em] text-dim">
        <span>
          showing{" "}
          <span className="text-muted">{formatNumber(filtered.length)}</span>{" "}
          of <span className="text-muted">{formatNumber(packets.length)}</span>{" "}
          buffered
          {displayFilter !== "ALL" || query ? " · filtered" : ""}
        </span>
        <span className="hidden sm:inline">
          server buffer {formatNumber(buffered)} · auto-follow{" "}
          {follow ? "enabled" : "paused"}
        </span>
      </div>
    </section>
  );
}
