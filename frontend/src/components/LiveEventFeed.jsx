const TYPE_STYLE = {
  scan_started: "text-cyan-400",
  phase: "text-sky-300",
  scanner_update: "text-indigo-300",
  finding: "text-rose-400",
  surface: "text-emerald-400",
  log: "text-slate-300",
  scan_completed: "text-emerald-300 font-semibold",
  scan_failed: "text-rose-500 font-semibold",
  scan_cancelled: "text-amber-400 font-semibold",
};

export default function LiveEventFeed({ events, progress, scanners, isRunning }) {
  return (
    <div className="space-y-4">
      {/* Progress Bar & Scanners */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-2 flex items-center justify-between text-xs">
          <span className="flex items-center gap-2 font-semibold text-slate-200">
            <span
              className={`h-2 w-2 rounded-full ${
                isRunning ? "animate-pulse bg-cyan-400" : progress >= 100 ? "bg-emerald-400" : "bg-slate-600"
              }`}
            />
            {isRunning ? "Live Scan Streaming..." : progress >= 100 ? "Assessment Complete" : "Ready"}
          </span>
          <span className="font-mono text-slate-400">{progress}%</span>
        </div>
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-300"
            style={{ width: `${progress}%` }}
          />
        </div>

        {scanners?.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {scanners.map((s) => {
              const badge =
                s.status === "completed"
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : s.status === "running"
                  ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200 animate-pulse"
                  : s.status === "error"
                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                  : "border-slate-700 bg-slate-800/50 text-slate-400";
              return (
                <span key={s.name} className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium ${badge}`}>
                  {s.label}
                  {s.status === "completed" ? ` (${s.findings_count})` : ""}
                </span>
              );
            })}
          </div>
        )}
      </div>

      {/* Streaming Terminal */}
      <div className="rounded-2xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs">
        <div className="mb-2 flex items-center justify-between text-[11px] text-slate-500">
          <span>REAL-TIME EVENT STREAM (WebSocket)</span>
          <span>{events.length} event(s)</span>
        </div>
        <div className="max-h-64 space-y-1 overflow-y-auto pr-1">
          {events.length === 0 ? (
            <p className="text-slate-600">Launch a scan or select a previous run to inspect live events.</p>
          ) : (
            events.map((ev, idx) => (
              <div key={`${ev.timestamp}-${idx}`} className="flex gap-2 leading-relaxed">
                <span className="shrink-0 text-slate-600">
                  {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "--:--:--"}
                </span>
                <span className={`shrink-0 uppercase ${TYPE_STYLE[ev.type] || "text-slate-400"}`}>
                  [{ev.type}]
                </span>
                <span className="text-slate-200 break-all">{ev.message}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
