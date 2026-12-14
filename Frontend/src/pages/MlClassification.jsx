import { useMemo, useState } from "react";
import {
  AlertIcon,
  CloseIcon,
  RefreshIcon,
  ShieldIcon,
} from "../components/Icons";
import Panel from "../components/Panel";
import { useCapture } from "../state/CaptureContext";
import { formatDateTime, formatEpoch, formatNumber } from "../utils/format";

/*
 * ML Classification page (supervised threat classifier).
 *
 * Data comes from CaptureContext:
 *  - mlStatus: GET /api/ml/status snapshot (engine state, model version,
 *    counters, recent classifications) refreshed by boot + polling.
 *  - mlClassifications: the live feed -- the same recent window merged
 *    with WebSocket "ml_classification" pushes (deduplicated by flow id).
 *
 * Every completed flow is classified (benign included); only confident
 * malicious verdicts also become stored alerts (Threat Detection page).
 * This page shows *all* verdicts and keeps the three mechanisms visually
 * separate: rules + Isolation Forest live on Threat Detection, this
 * supervised classifier lives here.
 */

const VERDICT_COLORS = {
  malicious: "#e5534b",
  benign: "#2fbf71",
  uncertain: "#d9a03c",
};

function VerdictBadge({ verdict }) {
  const color = VERDICT_COLORS[verdict] || VERDICT_COLORS.uncertain;
  return (
    <span
      className="inline-flex items-center gap-1.5 border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-[0.1em]"
      style={{ color, borderColor: `${color}66`, background: `${color}14`, borderRadius: 2 }}
      title={`Verdict: ${verdict}`}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
      {verdict}
    </span>
  );
}

function StatCard({ label, value, unit, hint, color }) {
  return (
    <div className="panel relative min-w-0 px-3 py-2.5">
      <div className="flex items-center gap-1.5">
        <span className="h-1.5 w-1.5 shrink-0" style={{ backgroundColor: color }} />
        <span className="text-[9px] font-semibold uppercase tracking-[0.16em] text-dim">{label}</span>
      </div>
      <div className="mt-1.5 flex items-baseline gap-1.5">
        <span className="font-mono text-[25px] font-semibold leading-none tabular-nums text-txt">{value}</span>
        {unit && <span className="font-mono text-[9px] uppercase text-dim">{unit}</span>}
      </div>
      <div className="mt-2 truncate font-mono text-[9px] text-dim" title={hint}>{hint}</div>
    </div>
  );
}

function BarRow({ label, count, max, color }) {
  const pct = max > 0 ? Math.max((count / max) * 100, count > 0 ? 1.5 : 0) : 0;
  return (
    <div className="flex items-center gap-2 font-mono text-[10px]">
      <span className="w-[130px] shrink-0 truncate text-muted" title={label}>{label}</span>
      <span className="h-[6px] min-w-[24px] flex-1 bg-track">
        <span className="block h-full" style={{ width: `${pct}%`, backgroundColor: color }} />
      </span>
      <span className="w-12 shrink-0 text-right tabular-nums text-muted">{formatNumber(count)}</span>
    </div>
  );
}

/* Last-12-minutes flow counts (malicious stacked over benign+uncertain). */
function TimeBuckets({ items }) {
  const buckets = useMemo(() => {
    const byMinute = new Map();
    for (const item of items) {
      const minute = Math.floor((Number(item.timestamp) || 0) / 60) * 60;
      const bucket = byMinute.get(minute) || { minute, malicious: 0, other: 0 };
      if (item.verdict === "malicious") bucket.malicious += 1;
      else bucket.other += 1;
      byMinute.set(minute, bucket);
    }
    return [...byMinute.values()].sort((a, b) => a.minute - b.minute).slice(-12);
  }, [items]);

  if (!buckets.length) return <p className="font-mono text-[9px] text-dim">no classified flows yet</p>;
  const max = Math.max(...buckets.map((b) => b.malicious + b.other), 1);
  return (
    <div className="flex h-[110px] items-end gap-1.5" aria-label="Classifications over time">
      {buckets.map((bucket) => {
        const total = bucket.malicious + bucket.other;
        return (
          <div
            key={bucket.minute}
            className="flex min-w-0 flex-1 flex-col justify-end"
            title={`${formatEpoch(bucket.minute)} — ${total} flows (${bucket.malicious} malicious)`}
          >
            <div className="flex flex-col-reverse">
              <div style={{ height: `${(bucket.other / max) * 84}px`, backgroundColor: "#2fbf71" }} />
              <div style={{ height: `${(bucket.malicious / max) * 84}px`, backgroundColor: "#e5534b" }} />
            </div>
            <div className="mt-1 truncate text-center font-mono text-[8px] text-dim">
              {formatEpoch(bucket.minute).slice(0, 5)}
            </div>
          </div>
        );
      })}
    </div>
  );
}

const CONFIDENCE_BUCKETS = [
  { label: "< 0.60 (uncertain zone)", test: (c) => c < 0.6 },
  { label: "0.60 – 0.80", test: (c) => c >= 0.6 && c < 0.8 },
  { label: "0.80 – 0.95", test: (c) => c >= 0.8 && c < 0.95 },
  { label: "≥ 0.95", test: (c) => c >= 0.95 },
];

const TIME_RANGES = [
  { value: "ALL", label: "Any time", seconds: null },
  { value: "300", label: "Last 5 min", seconds: 300 },
  { value: "900", label: "Last 15 min", seconds: 900 },
  { value: "3600", label: "Last hour", seconds: 3600 },
];

function classificationKey(c) {
  return c.flowId !== null && c.flowId !== undefined
    ? `flow-${c.flowId}`
    : `${c.sourceIp}:${c.sourcePort}->${c.destinationIp}:${c.destinationPort}@${c.timestamp}`;
}

export default function MlClassification() {
  const {
    mlStatus,
    mlClassifications,
    mlLoading,
    mlError,
    fetchMlStatus,
    mode,
    isCapturing,
  } = useCapture();

  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [verdictFilter, setVerdictFilter] = useState("ALL");
  const [confidenceFilter, setConfidenceFilter] = useState("ALL");
  const [timeFilter, setTimeFilter] = useState("ALL");
  const [selectedKey, setSelectedKey] = useState(null);

  const engineState = !mlStatus
    ? "loading"
    : !mlStatus.enabled
      ? "disabled"
      : !mlStatus.hasModel
        ? "error"
        : "active";

  const categories = useMemo(() => {
    const fromStatus = mlStatus?.labels || [];
    const seen = [...new Set(mlClassifications.map((c) => c.predictedCategory))];
    return [...new Set([...fromStatus, ...seen])];
  }, [mlStatus, mlClassifications]);

  const filtered = useMemo(() => {
    const range = TIME_RANGES.find((r) => r.value === timeFilter);
    const cutoff = range?.seconds ? Date.now() / 1000 - range.seconds : null;
    return mlClassifications.filter((c) => {
      if (categoryFilter !== "ALL" && c.predictedCategory !== categoryFilter) return false;
      if (verdictFilter !== "ALL" && c.verdict !== verdictFilter) return false;
      if (confidenceFilter === "high" && !(c.confidence >= 0.95)) return false;
      if (confidenceFilter === "mid" && !(c.confidence >= 0.6 && c.confidence < 0.95)) return false;
      if (confidenceFilter === "low" && !(c.confidence < 0.6)) return false;
      if (cutoff !== null && (Number(c.timestamp) || 0) < cutoff) return false;
      return true;
    });
  }, [categoryFilter, confidenceFilter, mlClassifications, timeFilter, verdictFilter]);

  const hasFilters =
    categoryFilter !== "ALL" || verdictFilter !== "ALL" || confidenceFilter !== "ALL" || timeFilter !== "ALL";
  const resetFilters = () => {
    setCategoryFilter("ALL");
    setVerdictFilter("ALL");
    setConfidenceFilter("ALL");
    setTimeFilter("ALL");
  };

  const selected =
    mlClassifications.find((c) => classificationKey(c) === selectedKey) || null;

  const byCategoryEntries = Object.entries(mlStatus?.byCategory || {}).sort((a, b) => b[1] - a[1]);
  const maxCategory = byCategoryEntries[0]?.[1] || 1;
  const confidenceCounts = CONFIDENCE_BUCKETS.map((b) => ({
    label: b.label,
    count: mlClassifications.filter((c) => b.test(Number(c.confidence) || 0)).length,
  }));
  const maxConfBucket = Math.max(...confidenceCounts.map((c) => c.count), 1);

  return (
    <div className="space-y-3">
      {/* Engine status --------------------------------------------------- */}
      <Panel
        title="Detection engine status"
        meta={mlStatus?.modelVersion ? `model ${mlStatus.modelVersion}` : "flow classifier"}
        actions={
          <div className="flex items-center gap-2">
            <span
              className="chip"
              style={{
                color:
                  engineState === "active"
                    ? "#2fbf71"
                    : engineState === "error"
                      ? "#e5534b"
                      : "#d9a03c",
              }}
            >
              {engineState === "active"
                ? "● Active"
                : engineState === "error"
                  ? "● Error — no usable model"
                  : engineState === "disabled"
                    ? "● Disabled"
                    : "● Loading…"}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => fetchMlStatus()}
              disabled={mlLoading || mode === "offline"}
            >
              <RefreshIcon size={11} className={mlLoading ? "opacity-50" : ""} />
              Refresh
            </button>
          </div>
        }
        bodyClassName="px-3 py-2"
      >
        {engineState === "disabled" && (
          <p className="text-[11px] leading-5 text-muted">
            The supervised classifier is <strong>disabled</strong>. Train it in Google
            Colab (ML/notebooks/05–06), copy the artifacts into
            <span className="font-mono text-[10px]"> Backend/detection/ml/</span>, then restart
            the backend with <span className="font-mono text-[10px]">NPA_ML_CLASSIFIER_ENABLED=1</span>.
            Rule-based detection and Isolation Forest are unaffected.
          </p>
        )}
        {engineState === "error" && (
          <p className="text-[11px] leading-5 text-muted">
            The flow classifier is enabled but <strong>no compatible model could be loaded</strong>
            {mlStatus?.error ? <> ({mlStatus.error})</> : null}. Check the backend log and
            artifact paths (<span className="font-mono text-[10px]">Backend/detection/ml/</span>),
            then Refresh. Capture and rule-based detection continue normally.
          </p>
        )}
        {engineState === "active" && (
          <p className="text-[11px] leading-5 text-muted">
            Every completed flow is classified live. Confident malicious verdicts also
            appear as alerts on the Threat Detection page. “Uncertain” means the model
            lacked confidence — no category is asserted for those flows.
          </p>
        )}
      </Panel>

      {mode === "offline" && (
        <div className="strip-warn flex items-start gap-2 px-2.5 py-2 text-[11px]">
          <AlertIcon size={13} className="mt-[1px] shrink-0 text-amber" />
          <span>
            <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-amber">
              Backend disconnected
            </span>{" "}
            <span className="text-[#c9b68c]">Classification status cannot be refreshed right now.</span>
          </span>
        </div>
      )}
      {mlError && mode !== "offline" && (
        <div className="strip-error flex items-start gap-2 px-2.5 py-2 text-[11px]">
          <AlertIcon size={13} className="mt-[1px] shrink-0 text-red" />
          <span className="min-w-0 flex-1 break-words">
            <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-red">
              Detection status unavailable —{" "}
            </span>
            {mlError}
          </span>
          <button type="button" className="btn btn-sm shrink-0" onClick={() => fetchMlStatus()}>
            Retry
          </button>
        </div>
      )}

      {/* Summary cards --------------------------------------------------- */}
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard label="Total classified" value={formatNumber(mlStatus?.totalClassified || 0)} hint="completed flows this session" color="#4f9cf9" />
        <StatCard label="Benign flows" value={formatNumber(mlStatus?.benign || 0)} hint="predicted normal" color="#2fbf71" />
        <StatCard label="Malicious flows" value={formatNumber(mlStatus?.malicious || 0)} hint="confident attack predictions" color="#e5534b" />
        <StatCard
          label="Avg inference"
          value={mlStatus ? Number(mlStatus.avgInferenceMs || 0).toFixed(2) : "0.00"}
          unit="ms / flow"
          hint={mlStatus?.uncertain ? `${formatNumber(mlStatus.uncertain)} uncertain (low confidence)` : "per completed flow"}
          color="#d9a03c"
        />
      </div>

      {/* Distribution charts -------------------------------------------- */}
      <div className="grid items-start gap-3 xl:grid-cols-3">
        <Panel title="Threat distribution" meta="predictions per category" bodyClassName="space-y-1.5 px-3 py-3">
          {byCategoryEntries.length ? (
            byCategoryEntries.map(([label, count]) => (
              <BarRow
                key={label}
                label={label}
                count={count}
                max={maxCategory}
                color={label === "Benign" ? "#2fbf71" : "#e5534b"}
              />
            ))
          ) : (
            <p className="font-mono text-[9px] text-dim">no classifications yet — start a capture and let flows complete</p>
          )}
        </Panel>
        <Panel title="Confidence distribution" meta="recent flows by confidence" bodyClassName="space-y-1.5 px-3 py-3">
          {confidenceCounts.map((bucket) => (
            <BarRow key={bucket.label} label={bucket.label} count={bucket.count} max={maxConfBucket} color="#4f9cf9" />
          ))}
          <p className="pt-1 font-mono text-[8px] leading-4 text-dim">
            Below 0.60 the backend reports “uncertain” instead of asserting a category.
          </p>
        </Panel>
        <Panel title="Classifications over time" meta="malicious (top) vs benign+uncertain" bodyClassName="px-3 py-3">
          <TimeBuckets items={mlClassifications} />
        </Panel>
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_360px]">
        {/* Live classification feed ------------------------------------- */}
        <Panel
          title="Live classifications"
          meta={`${formatNumber(filtered.length)} shown · ${formatNumber(mlClassifications.length)} recent`}
          actions={
            <span className="chip">{isCapturing ? "capturing" : "not capturing"}</span>
          }
        >
          <div className="flex flex-wrap items-center gap-1.5 border-b border-edge bg-panelhead px-3 py-2">
            <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} className="field field-select h-7 w-[150px] text-[10px]" aria-label="Filter by category">
              <option value="ALL">All categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
            <select value={verdictFilter} onChange={(e) => setVerdictFilter(e.target.value)} className="field field-select h-7 w-[140px] text-[10px]" aria-label="Filter by verdict">
              <option value="ALL">Any verdict</option>
              <option value="malicious">Malicious</option>
              <option value="benign">Benign</option>
              <option value="uncertain">Uncertain</option>
            </select>
            <select value={confidenceFilter} onChange={(e) => setConfidenceFilter(e.target.value)} className="field field-select h-7 w-[150px] text-[10px]" aria-label="Filter by confidence">
              <option value="ALL">Any confidence</option>
              <option value="high">≥ 0.95</option>
              <option value="mid">0.60 – 0.95</option>
              <option value="low">&lt; 0.60</option>
            </select>
            <select value={timeFilter} onChange={(e) => setTimeFilter(e.target.value)} className="field field-select h-7 w-[124px] text-[10px]" aria-label="Filter by time range">
              {TIME_RANGES.map((r) => (
                <option key={r.value} value={r.value}>{r.label}</option>
              ))}
            </select>
            {hasFilters && (
              <button type="button" className="btn btn-sm" onClick={resetFilters}>Reset filters</button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] table-fixed border-collapse">
              <colgroup>
                <col style={{ width: 52 }} />
                <col style={{ width: 150 }} />
                <col style={{ width: 96 }} />
                <col style={{ width: 150 }} />
                <col style={{ width: 150 }} />
                <col style={{ width: 70 }} />
                <col style={{ width: 96 }} />
                <col style={{ width: 64 }} />
              </colgroup>
              <thead>
                <tr className="table-head">
                  <th className="text-right">Flow</th>
                  <th>Prediction</th>
                  <th className="text-right">Confidence</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Proto</th>
                  <th>Time</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {mlLoading && !mlClassifications.length && (
                  <tr><td colSpan={8} className="px-3 py-10 text-center">
                    <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">Loading detection status…</span>
                  </td></tr>
                )}
                {!mlLoading && !mlClassifications.length && (
                  <tr><td colSpan={8}>
                    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
                      <ShieldIcon size={22} className="text-dim" />
                      <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">no classifications yet</div>
                      <p className="max-w-[420px] font-mono text-[9px] leading-4 text-dim">
                        {engineState !== "active"
                          ? "The classifier is not active, so completed flows are not being classified. See the engine status above."
                          : "Start a capture and let flows complete (FIN/RST or timeout) — each verdict appears here live."}
                      </p>
                    </div>
                  </td></tr>
                )}
                {!mlLoading && mlClassifications.length > 0 && !filtered.length && (
                  <tr><td colSpan={8}>
                    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
                      <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-muted">no matching classifications</div>
                      <button type="button" className="btn btn-sm mt-1" onClick={resetFilters}>Reset filters</button>
                    </div>
                  </td></tr>
                )}
                {filtered.map((c) => {
                  const key = classificationKey(c);
                  const isSelected = key === selectedKey;
                  return (
                    <tr
                      key={key}
                      className={`table-row cursor-pointer ${isSelected ? "table-row-selected" : ""}`}
                      onClick={() => setSelectedKey(key)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelectedKey(key); }
                      }}
                      tabIndex={0}
                      aria-selected={isSelected}
                    >
                      <td className="text-right tabular-nums text-dim">{c.flowId ?? "—"}</td>
                      <td>
                        <span className="mr-1.5 align-middle text-muted">{c.predictedCategory}</span>
                        <VerdictBadge verdict={c.verdict} />
                      </td>
                      <td className="text-right tabular-nums text-muted">
                        {`${((Number(c.confidence) || 0) * 100).toFixed(1)}%`}
                      </td>
                      <td title={c.sourcePort ? `${c.sourceIp}:${c.sourcePort}` : c.sourceIp || ""}>
                        {c.sourceIp || "—"}{c.sourcePort ? <span className="text-dim">:{c.sourcePort}</span> : null}
                      </td>
                      <td title={c.destinationPort ? `${c.destinationIp}:${c.destinationPort}` : c.destinationIp || ""}>
                        {c.destinationIp || "—"}{c.destinationPort ? <span className="text-dim">:{c.destinationPort}</span> : null}
                      </td>
                      <td className="text-muted">{c.protocol}</td>
                      <td className="text-[10px] tabular-nums text-muted" title={formatDateTime(c.timestamp)}>
                        {formatEpoch(c.timestamp)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={(e) => { e.stopPropagation(); setSelectedKey(key); }}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>

        {/* Classification details --------------------------------------- */}
        <Panel
          title="Classification details"
          meta={selected ? `flow ${selected.flowId ?? "—"}` : "inspector"}
          actions={
            selected ? (
              <button type="button" className="btn btn-sm h-7 w-7 px-0" onClick={() => setSelectedKey(null)} aria-label="Close details" title="Close details">
                <CloseIcon size={12} />
              </button>
            ) : null
          }
          bodyClassName={selected ? "px-3 py-2" : undefined}
        >
          {!selected ? (
            <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
              <ShieldIcon size={22} className="text-dim" />
              <p className="max-w-[280px] font-mono text-[9px] leading-4 text-dim">
                Select a classification to inspect its flow endpoints, confidence
                and top model probabilities. Rule-based and Isolation Forest
                alerts remain on the Threat Detection page.
              </p>
            </div>
          ) : (
            <div>
              <div className="flex flex-wrap items-center gap-1.5 pb-2">
                <span className="chip">{selected.predictedCategory}</span>
                <VerdictBadge verdict={selected.verdict} />
                <span className="chip">{`${((Number(selected.confidence) || 0) * 100).toFixed(1)}% confidence`}</span>
              </div>
              <div className="kv-row"><span className="kv-key">Source</span><span className="kv-val">{selected.sourceIp || "—"}{selected.sourcePort ? `:${selected.sourcePort}` : ""}</span></div>
              <div className="kv-row"><span className="kv-key">Destination</span><span className="kv-val">{selected.destinationIp || "—"}{selected.destinationPort ? `:${selected.destinationPort}` : ""}</span></div>
              <div className="kv-row"><span className="kv-key">Protocol</span><span className="kv-val">{selected.protocol}</span></div>
              <div className="kv-row"><span className="kv-key">Timestamp</span><span className="kv-val">{formatDateTime(selected.timestamp)}</span></div>
              <div className="kv-row"><span className="kv-key">Inference time</span><span className="kv-val">{Number(selected.inferenceMs || 0).toFixed(2)} ms</span></div>
              <div className="kv-row"><span className="kv-key">Model version</span><span className="kv-val">{selected.modelVersion || "—"}</span></div>
              <div className="mt-3">
                <div className="mb-1.5 font-mono text-[8px] font-semibold uppercase tracking-[0.16em] text-dim">
                  Top probabilities
                </div>
                {Object.entries(selected.topProbabilities || {}).length ? (
                  Object.entries(selected.topProbabilities)
                    .sort((a, b) => b[1] - a[1])
                    .map(([label, prob]) => (
                      <BarRow key={label} label={label} count={Math.round(prob * 1000) / 10} max={100} color="#4f9cf9" />
                    ))
                ) : (
                  <p className="font-mono text-[9px] text-dim">no probabilities recorded</p>
                )}
                <p className="mt-2 font-mono text-[8px] leading-4 text-dim">
                  Supervised classifier prediction on flow shape — a malicious
                  verdict also appears as an alert on Threat Detection.
                  Uncertain verdicts assert no category.
                </p>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
