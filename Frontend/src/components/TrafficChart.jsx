import { useMemo, useRef, useState } from "react";
import { formatBytes, shortTimeLabel } from "../utils/format";

const WIDTH = 820;
const HEIGHT = 224;
const PAD = { left: 44, right: 50, top: 14, bottom: 24 };
const INNER_W = WIDTH - PAD.left - PAD.right;
const INNER_H = HEIGHT - PAD.top - PAD.bottom;

function densify(series) {
  if (!Array.isArray(series) || !series.length) return [];
  const sorted = [...series]
    .filter((point) => Number.isFinite(Number(point.t)))
    .sort((a, b) => Number(a.t) - Number(b.t));
  if (!sorted.length) return [];

  const lookup = new Map(sorted.map((point) => [Math.floor(Number(point.t)), point]));
  const end = Math.floor(Number(sorted[sorted.length - 1].t));
  const start = Math.max(Math.floor(Number(sorted[0].t)), end - 89);
  const result = [];
  for (let t = start; t <= end; t += 1) {
    const point = lookup.get(t);
    result.push({
      t,
      packets: Number(point?.packets) || 0,
      bytes: Number(point?.bytes) || 0,
    });
  }
  return result.length > 1 ? result : [result[0], { ...result[0], t: result[0].t + 1 }];
}

export default function TrafficChart({ series }) {
  const points = useMemo(() => densify(series), [series]);
  const [hover, setHover] = useState(null);
  const containerRef = useRef(null);

  if (!points.length) {
    return (
      <div className="flex h-[196px] flex-col items-center justify-center gap-1.5 border border-dashed border-edge2 bg-inset px-4 text-center">
        <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-dim">
          no traffic in buffer
        </span>
        <span className="font-mono text-[9px] text-dim/70">
          [ start capture to populate the traffic timeline ]
        </span>
      </div>
    );
  }

  const maxPackets = Math.max(4, Math.ceil(Math.max(1, ...points.map((point) => point.packets)) / 4) * 4);
  const maxBytes = Math.max(1, ...points.map((point) => point.bytes));

  const xFor = (index) =>
    PAD.left + (index / Math.max(1, points.length - 1)) * INNER_W;
  const yPackets = (value) =>
    PAD.top + (1 - value / maxPackets) * INNER_H;
  const yBytes = (value) => PAD.top + (1 - value / maxBytes) * INNER_H;

  const packetsPath = points
    .map(
      (point, index) =>
        `${index === 0 ? "M" : "L"}${xFor(index).toFixed(1)},${yPackets(
          point.packets,
        ).toFixed(1)}`,
    )
    .join(" ");

  const packetsArea = `${packetsPath} L${xFor(points.length - 1).toFixed(1)},${
    PAD.top + INNER_H
  } L${xFor(0).toFixed(1)},${PAD.top + INNER_H} Z`;

  const bytesPath = points
    .map(
      (point, index) =>
        `${index === 0 ? "M" : "L"}${xFor(index).toFixed(1)},${yBytes(
          point.bytes,
        ).toFixed(1)}`,
    )
    .join(" ");

  const xTicks = Array.from(
    new Set([0, 0.25, 0.5, 0.75, 1].map((fraction) =>
      Math.round(fraction * (points.length - 1)),
    )),
  );

  const yTicks = [0, 0.25, 0.5, 0.75, 1];

  const handleMove = (event) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const ratio = (event.clientX - rect.left) / rect.width;
    const svgX = ratio * WIDTH;
    const index = Math.round(
      Math.min(1, Math.max(0, (svgX - PAD.left) / INNER_W)) *
        (points.length - 1),
    );
    setHover(index);
  };

  const hovered = hover !== null ? points[hover] : null;
  const hoverX = hover !== null ? xFor(hover) : 0;
  const hoverPacketsY = hovered ? yPackets(hovered.packets) : 0;
  const hoverBytesY = hovered ? yBytes(hovered.bytes) : 0;
  const tooltipLeft = Math.min(86, Math.max(14, (hoverX / WIDTH) * 100));

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[9px] uppercase tracking-[0.1em] text-dim">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-4 bg-[#4f9cf9]" />
            packets / second
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-4 border-t border-dashed border-amber" />
            data / second
          </span>
        </div>
        <span>window · last {points.length}s</span>
      </div>

      <div className="relative">
        <div
          ref={containerRef}
          className="relative w-full"
          onMouseMove={handleMove}
          onMouseLeave={() => setHover(null)}
        >
          <svg
            viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
            className="block w-full select-none"
            role="img"
            aria-label="Traffic over time: packets and bytes per second"
          >
            {yTicks.map((fraction) => {
              const y = PAD.top + fraction * INNER_H;
              return (
                <g key={fraction}>
                  <line
                    x1={PAD.left}
                    x2={WIDTH - PAD.right}
                    y1={y}
                    y2={y}
                    stroke="#24344f"
                    strokeWidth="1"
                    strokeDasharray={fraction === 1 ? "0" : "2 4"}
                  />
                  <text
                    x={PAD.left - 7}
                    y={y + 3}
                    textAnchor="end"
                    fill="#6f84a3"
                    fontSize="9"
                    fontFamily="ui-monospace, monospace"
                  >
                    {Math.round(maxPackets * (1 - fraction))}
                  </text>
                  <text
                    x={WIDTH - PAD.right + 7}
                    y={y + 3}
                    textAnchor="start"
                    fill="#6f84a3"
                    fontSize="9"
                    fontFamily="ui-monospace, monospace"
                  >
                    {formatBytes(maxBytes * (1 - fraction))}
                  </text>
                </g>
              );
            })}

            <line
              x1={PAD.left}
              x2={WIDTH - PAD.right}
              y1={PAD.top + INNER_H}
              y2={PAD.top + INNER_H}
              stroke="#34496b"
            />

            <path d={packetsArea} fill="#4f9cf9" opacity="0.07" />
            <path
              d={packetsPath}
              fill="none"
              stroke="#4f9cf9"
              strokeWidth="1.8"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
            <path
              d={bytesPath}
              fill="none"
              stroke="#d9a03c"
              strokeWidth="1.4"
              strokeDasharray="3 3"
              strokeLinejoin="round"
            />

            {points.length <= 70 &&
              points.map((point, index) => (
                <circle
                  key={`p-${point.t}`}
                  cx={xFor(index)}
                  cy={yPackets(point.packets)}
                  r="1.5"
                  fill="#4f9cf9"
                  opacity="0.8"
                />
              ))}

            {xTicks.map((index) => (
              <text
                key={`x-${index}`}
                x={xFor(index)}
                y={HEIGHT - 7}
                textAnchor={
                  index === 0
                    ? "start"
                    : index === points.length - 1
                      ? "end"
                      : "middle"
                }
                fill="#6f84a3"
                fontSize="9"
                fontFamily="ui-monospace, monospace"
              >
                {shortTimeLabel(points[index].t)}
              </text>
            ))}

            {hovered && (
              <g>
                <line
                  x1={hoverX}
                  x2={hoverX}
                  y1={PAD.top}
                  y2={PAD.top + INNER_H}
                  stroke="#3b82f6"
                  strokeWidth="1"
                  strokeDasharray="2 3"
                  opacity="0.55"
                />
                <circle
                  cx={hoverX}
                  cy={hoverPacketsY}
                  r="3"
                  fill="#111a2a"
                  stroke="#4f9cf9"
                  strokeWidth="1.5"
                />
                <circle
                  cx={hoverX}
                  cy={hoverBytesY}
                  r="3"
                  fill="#111a2a"
                  stroke="#d9a03c"
                  strokeWidth="1.5"
                />
              </g>
            )}
          </svg>
        </div>

        {hovered && (
          <div
            className="pointer-events-none absolute top-1 z-10 -translate-x-1/2 border border-edge2 bg-panelhead px-2 py-1.5 font-mono text-[9px]"
            style={{ left: `${tooltipLeft}%` }}
          >
            <div className="mb-1 text-dim">T+{shortTimeLabel(hovered.t)}</div>
            <div className="flex items-center gap-1.5 text-[#9fc5f8]">
              <span className="h-1.5 w-1.5 bg-[#4f9cf9]" />
              {hovered.packets} packets
            </div>
            <div className="flex items-center gap-1.5 text-[#e3c28c]">
              <span className="h-1.5 w-1.5 bg-amber" />
              {formatBytes(hovered.bytes)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
