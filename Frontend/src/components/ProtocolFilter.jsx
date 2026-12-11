const PROTOCOL_OPTIONS = ["ALL", "IP", "TCP", "UDP", "ICMP", "DNS", "ARP"];

export default function ProtocolFilter({
  value,
  onChange,
  disabled = false,
  label = "Capture filter",
  id = "protocol-filter",
  compact = false,
}) {
  return (
    <div className={compact ? "" : "w-full"}>
      <label htmlFor={id} className="label-xs">
        {label}
      </label>
      <select
        id={id}
        className="field field-select"
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      >
        {PROTOCOL_OPTIONS.map((protocol) => (
          <option key={protocol} value={protocol}>
            {protocol === "ALL" ? "ALL PROTOCOLS" : protocol}
          </option>
        ))}
      </select>
    </div>
  );
}

export { PROTOCOL_OPTIONS };
