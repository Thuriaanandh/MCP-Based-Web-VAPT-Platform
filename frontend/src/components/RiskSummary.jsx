const GRADE_STYLES = {
  A: "text-emerald-400 border-emerald-500/40 bg-emerald-500/10",
  B: "text-cyan-400 border-cyan-500/40 bg-cyan-500/10",
  C: "text-amber-400 border-amber-500/40 bg-amber-500/10",
  D: "text-orange-400 border-orange-500/40 bg-orange-500/10",
  F: "text-rose-400 border-rose-500/40 bg-rose-500/10",
};

const SEV_META = [
  { key: "critical", label: "Critical", bar: "bg-rose-500", text: "text-rose-400" },
  { key: "high", label: "High", bar: "bg-orange-500", text: "text-orange-400" },
  { key: "medium", label: "Medium", bar: "bg-amber-400", text: "text-amber-300" },
  { key: "low", label: "Low", bar: "bg-sky-500", text: "text-sky-400" },
  { key: "info", label: "Info", bar: "bg-slate-500", text: "text-slate-400" },
];

export default function RiskSummary({ scan }) {
  if (!scan) return null;
  const counts = scan.severity_counts || {};
  const total = Math.max(1, scan.total_findings || 0);
  const gradeStyle = GRADE_STYLES[scan.risk_grade] || GRADE_STYLES.A;

  return (
    <div className="grid gap-4 md:grid-cols-3">
      {/* Risk Score */}
      <div className="flex items-center justify-between rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Risk Score</p>
          <p className="mt-1 text-3xl font-bold text-slate-100">
            {scan.risk_score ?? 0}
            <span className="text-base font-normal text-slate-500"> / 100</span>
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {scan.total_findings ?? 0} total finding(s)
            {scan.duration_ms ? ` · ${scan.duration_ms}ms` : ""}
          </p>
        </div>
        <div
          className={`flex h-16 w-16 items-center justify-center rounded-2xl border-2 text-2xl font-black ${gradeStyle}`}
        >
          {scan.risk_grade || "A"}
        </div>
      </div>

      {/* Severity Bars */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Severity Distribution
        </p>
        <div className="space-y-2">
          {SEV_META.map(({ key, label, bar, text }) => {
            const val = counts[key] || 0;
            const pct = scan.total_findings ? Math.round((val / total) * 100) : 0;
            return (
              <div key={key} className="flex items-center gap-2 text-xs">
                <span className={`w-14 font-medium ${text}`}>{label}</span>
                <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                  <div className={`h-full rounded-full ${bar} transition-all`} style={{ width: `${pct}%` }} />
                </div>
                <span className="w-6 text-right font-mono text-slate-300">{val}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Attack Surface & Tech */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Attack Surface
        </p>
        <div className="grid grid-cols-3 gap-2 text-center">
          <div className="rounded-xl bg-slate-950/70 p-2.5">
            <div className="text-xl font-bold text-cyan-400">{scan.discovered_urls?.length || 0}</div>
            <div className="text-[11px] text-slate-400">URLs</div>
          </div>
          <div className="rounded-xl bg-slate-950/70 p-2.5">
            <div className="text-xl font-bold text-amber-400">{scan.forms?.length || 0}</div>
            <div className="text-[11px] text-slate-400">Forms</div>
          </div>
          <div className="rounded-xl bg-slate-950/70 p-2.5">
            <div className="text-xl font-bold text-emerald-400">{scan.technologies?.length || 0}</div>
            <div className="text-[11px] text-slate-400">Tech</div>
          </div>
        </div>
        {scan.technologies?.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {scan.technologies.slice(0, 6).map((t) => (
              <span
                key={t.name}
                className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] text-slate-200"
              >
                {t.name}
                {t.version ? ` ${t.version}` : ""}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
