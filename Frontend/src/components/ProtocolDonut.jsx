import { useMemo } from "react";
import {
  formatNumber,
  protocolColor,
  TRACKED_PROTOCOLS,
} from "../utils/format";

const SIZE = 136;
const CENTER = SIZE / 2;
const RADIUS = 50;
const STROKE = 14;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

export default function ProtocolDonut({ protocols }) {
  const entries = useMemo(
    () =>
      TRACKED_PROTOCOLS.map((name) => ({
        name,
        count: Number(protocols?.[name]) || 0,
      }))
        .filter((entry) => entry.count > 0)
        .sort((a, b) => b.count - a.count),
    [protocols],
  );

  const total = entries.reduce((sum, entry) => sum + entry.count, 0);
  let offset = 0;

  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row">
      <div className="relative shrink-0" style={{ width: SIZE, height: SIZE }}>
        <svg
          width={SIZE}
          height={SIZE}
          viewBox={`0 0 ${SIZE} ${SIZE}`}
          role="img"
          aria-label="Protocol distribution"
        >
          <circle
            cx={CENTER}
            cy={CENTER}
            r={RADIUS}
            fill="none"
            stroke="#1b2b44"
            strokeWidth={STROKE}
          />
          {total > 0 && (
            <g transform={`rotate(-90 ${CENTER} ${CENTER})`}>
              {entries.map((entry) => {
                const fraction = entry.count / total;
                const length = fraction * CIRCUMFERENCE;
                const gap = entries.length > 1 ? Math.min(2, length * 0.25) : 0;
                const dash = Math.max(0.5, length - gap);
                const circle = (
                  <circle
                    key={entry.name}
                    cx={CENTER}
                    cy={CENTER}
                    r={RADIUS}
                    fill="none"
                    stroke={protocolColor(entry.name)}
                    strokeWidth={STROKE}
                    strokeDasharray={`${dash} ${CIRCUMFERENCE - dash}`}
                    strokeDashoffset={-offset}
                    strokeLinecap="butt"
                  >
                    <title>
                      {entry.name}: {entry.count} packets (
                      {((entry.count / total) * 100).toFixed(1)}%)
                    </title>
                  </circle>
                );
                offset += length;
                return circle;
              })}
            </g>
          )}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-[18px] font-semibold leading-none tabular-nums text-txt">
            {formatNumber(total)}
          </span>
          <span className="mt-1 font-mono text-[8px] uppercase tracking-[0.16em] text-dim">
            packets
          </span>
        </div>
      </div>

      <div className="min-w-0 flex-1 self-stretch">
        {entries.length ? (
          <div className="space-y-[6px]">
            {entries.map((entry) => {
              const percent = (entry.count / total) * 100;
              return (
                <div
                  key={entry.name}
                  className="flex items-center gap-1.5 font-mono text-[9px]"
                >
                  <span
                    className="h-1.5 w-1.5 shrink-0"
                    style={{ backgroundColor: protocolColor(entry.name) }}
                  />
                  <span className="w-10 shrink-0 text-muted">{entry.name}</span>
                  <span className="h-[3px] min-w-[18px] flex-1 bg-track">
                    <span
                      className="block h-full"
                      style={{
                        width: `${Math.max(percent, 1.5)}%`,
                        backgroundColor: protocolColor(entry.name),
                        opacity: 0.65,
                      }}
                    />
                  </span>
                  <span className="w-9 shrink-0 text-right tabular-nums text-muted">
                    {formatNumber(entry.count)}
                  </span>
                  <span className="w-10 shrink-0 text-right tabular-nums text-dim">
                    {percent.toFixed(1)}%
                  </span>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="flex h-full min-h-[130px] flex-col items-center justify-center border border-dashed border-edge/80 px-3 text-center">
            <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-dim">
              no protocol data
            </span>
            <span className="mt-1 font-mono text-[9px] text-dim/70">
              awaiting first frame
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
