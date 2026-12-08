export default function BootScreen() {
  return (
    <div className="flex h-screen w-screen items-center justify-center bg-bg px-6">
      <div className="w-full max-w-[380px]">
        <div className="mb-6 flex items-center gap-3">
          <img
            src="/logo.svg"
            alt="Network Packet Analyzer"
            className="h-10 w-10 shrink-0"
          />
          <div className="font-mono leading-tight">
            <div className="text-[12px] font-semibold uppercase tracking-[0.14em] text-txt">
              Network Packet Analyzer
            </div>
            <div className="text-[9px] uppercase tracking-[0.3em] text-dim">
              capture console / 1.0
            </div>
          </div>
        </div>

        <div className="border border-edge bg-panel p-3 font-mono text-[10px]">
          <div className="mb-2 flex items-center justify-between text-dim">
            <span>SYS.BOOT</span>
            <span>please wait</span>
          </div>
          <div className="space-y-1.5 text-muted">
            <p>
              <span className="text-accent">$</span> connect capture service
              <span className="ml-1 text-dim">............</span>
            </p>
            <p className="text-dim">
              <span className="mr-1 text-amber">[..]</span>
              probing /api/status
            </p>
            <p className="text-dim">
              <span className="mr-1 text-dim">[ ]</span>
              enumerate interfaces
            </p>
            <p className="text-dim">
              <span className="mr-1 text-dim">[ ]</span>
              attach packet stream
            </p>
          </div>
          <div className="mt-3 h-[2px] w-full overflow-hidden bg-edge">
            <div className="h-full w-1/2 bg-accent/70" />
          </div>
        </div>

        <p className="mt-3 font-mono text-[9px] leading-4 text-dim">
          If the FastAPI service is not running, the console shows an offline
          banner and stays empty until the backend is available.
        </p>
      </div>
    </div>
  );
}
