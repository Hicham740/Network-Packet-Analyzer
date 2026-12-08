import { protocolColor } from "../utils/format";

export default function ProtocolTag({ protocol, compact = false }) {
  const color = protocolColor(protocol);
  return (
    <span
      className={`proto-tag ${compact ? "text-[9px]" : ""}`}
      style={{
        color,
        borderColor: `${color}59`,
        background: `${color}12`,
      }}
      title={`Protocol: ${protocol}`}
    >
      <span className="dot" style={{ backgroundColor: color }} />
      {protocol}
    </span>
  );
}
