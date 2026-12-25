const STATUS_DOT = {
  completed: "bg-emerald-400",
  running: "bg-cyan-400 animate-pulse",
  queued: "bg-sky-400 animate-pulse",
  failed: "bg-rose-500",
  cancelled: "bg-amber-400",
};

export default function HistorySidebar({ scans, activeId, onSelect, onDelete }) {
  return (
    <aside className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Scan History</h2>
        <span className="font-mono text-[11px] text-slate-500">{scans.length}</span>
      </div>
      <div className="max-h-[600px] space-y-2 overflow-y-auto pr-1">
        {scans.length === 0 ? (
          <p className="text-xs text-slate-500">No scans recorded yet.</p>
        ) : (
          scans.map((s) => (
            <div
              key={s.scan_id}
              onClick={() => onSelect(s.scan_id)}
              className={`group cursor-pointer rounded-xl border p-3 transition ${
                activeId === s.scan_id
                  ? "border-cyan-500/50 bg-cyan-500/10"
                  : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 overflow-hidden">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${STATUS_DOT[s.status] || "bg-slate-500"}`} />
                  <span className="truncate text-xs font-medium text-slate-100">{s.target_url}</span>
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDelete(s.scan_id);
                  }}
                  className="hidden text-xs text-slate-500 hover:text-rose-400 group-hover:inline"
                  title="Delete scan"
                >
                  ×
                </button>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-400">
                <span>
                  {s.total_findings} finding(s) · Grade {s.risk_grade}
                </span>
                <span className="font-mono uppercase">{s.profile}</span>
              </div>
            </div>
          ))
        )}
      </div>
    </aside>
  );
}
