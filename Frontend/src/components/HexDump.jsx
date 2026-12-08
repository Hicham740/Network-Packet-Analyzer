import { useMemo } from "react";

const BYTES_PER_ROW = 8;
const MAX_BYTES = 4096;

function toBytes(hex = "") {
  const clean = String(hex).replace(/[^0-9a-f]/gi, "");
  const bytes = [];
  for (let index = 0; index + 1 < clean.length; index += 2) {
    bytes.push(parseInt(clean.slice(index, index + 2), 16));
  }
  return bytes;
}

function hexPart(bytes) {
  return bytes
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join(" ")
    .padEnd(BYTES_PER_ROW * 3 - 1, " ");
}

function asciiPart(bytes) {
  return bytes
    .map((byte) => (byte >= 32 && byte < 127 ? String.fromCharCode(byte) : "."))
    .join("");
}

export default function HexDump({ hex }) {
  const bytes = useMemo(() => toBytes(hex), [hex]);
  const visible = bytes.slice(0, MAX_BYTES);
  const offsetWidth = Math.max(4, (visible.length - 1).toString(16).length);
  const truncated = bytes.length > MAX_BYTES;

  const rows = [];
  for (let index = 0; index < visible.length; index += BYTES_PER_ROW) {
    rows.push({
      offset: index,
      bytes: visible.slice(index, index + BYTES_PER_ROW),
    });
  }

  if (!visible.length) {
    return (
      <div className="border border-dashed border-edge px-3 py-6 text-center font-mono text-[9px] uppercase tracking-[0.14em] text-dim">
        payload is empty
      </div>
    );
  }

  return (
    <div>
      <div className="overflow-x-auto border border-edge2 bg-inset">
        <table className="w-full border-collapse font-mono text-[10px]">
          <thead>
            <tr className="border-b border-edge2 bg-panelhead text-left text-[8px] uppercase tracking-[0.1em] text-muted">
              <th className="px-2 py-1.5 font-semibold">offset</th>
              <th className="px-2 py-1.5 font-semibold">
                00 01 02 03 04 05 06 07
              </th>
              <th className="px-2 py-1.5 font-semibold">ascii</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.offset}
                className="border-b border-edge/60 last:border-b-0 hover:bg-raised"
              >
                <td className="whitespace-nowrap px-2 py-[3px] align-top text-dim">
                  {row.offset.toString(16).padStart(offsetWidth, "0")}
                </td>
                <td className="whitespace-pre px-2 py-[3px] text-[#a9c4e2]">
                  {hexPart(row.bytes)}
                </td>
                <td className="whitespace-pre px-2 py-[3px] text-[#7f9a7f]">
                  {asciiPart(row.bytes)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {truncated && (
        <p className="mt-1.5 font-mono text-[9px] text-dim">
          display truncated to first {MAX_BYTES.toLocaleString()} bytes ·{" "}
          {bytes.length.toLocaleString()} bytes total
        </p>
      )}
    </div>
  );
}
