import { useCapture } from "../state/CaptureContext";
import { AlertIcon, RefreshIcon } from "./Icons";

export default function ModeStrip() {
  const { mode, backendError, retryBackend } = useCapture();
  if (mode !== "offline") return null;

  return (
    <div className="strip-warn mb-3 flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11px]">
      <div className="flex min-w-0 items-start gap-2">
        <AlertIcon size={14} className="mt-[1px] shrink-0 text-amber" />
        <div className="min-w-0">
          <span className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-amber">
            Backend offline
          </span>
          <span className="ml-2 text-[#c9b68c]">
            The capture service is unreachable. Start the FastAPI backend, then
            retry.
          </span>
          {backendError && (
            <span className="ml-1 hidden font-mono text-[9px] text-dim lg:inline">
              ({backendError})
            </span>
          )}
        </div>
      </div>
      <button type="button" onClick={retryBackend} className="btn btn-sm">
        <RefreshIcon size={11} />
        Retry backend
      </button>
    </div>
  );
}
