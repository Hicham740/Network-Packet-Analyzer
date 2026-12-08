import { useCapture } from "../state/CaptureContext";
import { AlertIcon, CheckIcon, CloseIcon } from "./Icons";

export default function Toasts() {
  const {
    actionError,
    actionNotice,
    dismissActionError,
    dismissNotice,
  } = useCapture();

  if (!actionError && !actionNotice) return null;

  return (
    <div className="pointer-events-none fixed bottom-9 right-3 z-50 flex w-[min(420px,calc(100vw-24px))] flex-col gap-2">
      {actionError && (
        <div className="pointer-events-auto flex items-start gap-2 border border-red/40 bg-[#1a0f12] px-3 py-2 text-[11px] text-[#f0b0ab]">
          <AlertIcon size={14} className="mt-[1px] shrink-0 text-red" />
          <div className="min-w-0 flex-1">
            <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-red">
              Capture error
            </div>
            <p className="mt-0.5 break-words">{actionError}</p>
          </div>
          <button
            type="button"
            onClick={dismissActionError}
            className="shrink-0 text-red/70 hover:text-red"
            aria-label="Dismiss error"
          >
            <CloseIcon size={12} />
          </button>
        </div>
      )}

      {actionNotice && (
        <div className="pointer-events-auto flex items-start gap-2 border border-green/35 bg-[#0c1a14] px-3 py-2 text-[11px] text-[#a8ddc0]">
          <CheckIcon size={14} className="mt-[1px] shrink-0 text-green" />
          <div className="min-w-0 flex-1">
            <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.14em] text-green">
              Status
            </div>
            <p className="mt-0.5 break-words">{actionNotice}</p>
          </div>
          <button
            type="button"
            onClick={dismissNotice}
            className="shrink-0 text-green/70 hover:text-green"
            aria-label="Dismiss message"
          >
            <CloseIcon size={12} />
          </button>
        </div>
      )}
    </div>
  );
}
