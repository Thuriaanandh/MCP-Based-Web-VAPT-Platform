import { useMemo, useState } from "react";

const SEV_BADGE = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  info: "bg-slate-700/50 text-slate-300 border-slate-600",
};

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function FindingsTable({ findings = [] }) {
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [selected, setSelected] = useState(null);

  const filtered = useMemo(() => {
    return findings
      .filter((f) => severityFilter === "all" || f.severity === severityFilter)
      .filter((f) => {
        if (!query.trim()) return true;
        const q = query.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.rule_id.toLowerCase().includes(q) ||
          (f.cwe_id || "").toLowerCase().includes(q) ||
          f.url.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  }, [findings, severityFilter, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search title, rule ID, CWE, or URL..."
          className="flex-1 min-w-[200px] rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-slate-100 placeholder-slate-500 outline-none focus:border-cyan-500"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-cyan-500"
        >
          <option value="all">All Severities ({findings.length})</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70 lg:col-span-2">
          <div className="max-h-[480px] overflow-y-auto">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-slate-950 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Rule</th>
                  <th className="px-4 py-3">Finding</th>
                  <th className="px-4 py-3">CWE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                      No findings match your current filters.
                    </td>
                  </tr>
                ) : (
                  filtered.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelected(f)}
                      className={`cursor-pointer transition hover:bg-slate-800/60 ${
                        selected?.id === f.id ? "bg-slate-800/80" : ""
                      }`}
                    >
                      <td className="px-4 py-3">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                            SEV_BADGE[f.severity] || SEV_BADGE.info
                          }`}
                        >
                          {f.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400">{f.rule_id}</td>
                      <td className="px-4 py-3 font-medium text-slate-100">{f.title}</td>
                      <td className="px-4 py-3 font-mono text-xs text-cyan-400">{f.cwe_id || "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          {selected ? (
            <div className="space-y-3 text-sm">
              <div className="flex items-start justify-between gap-2">
                <h3 className="font-semibold text-slate-100">{selected.title}</h3>
                <span
                  className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                    SEV_BADGE[selected.severity] || SEV_BADGE.info
                  }`}
                >
                  {selected.severity}
                </span>
              </div>
              <div className="flex flex-wrap gap-2 text-[11px] text-slate-400">
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono">{selected.rule_id}</span>
                {selected.cwe_id && <span className="rounded bg-slate-800 px-2 py-0.5 font-mono">{selected.cwe_id}</span>}
                <span className="rounded bg-slate-800 px-2 py-0.5">{selected.scanner}</span>
              </div>
              {selected.owasp_category && (
                <p className="text-xs text-cyan-300">{selected.owasp_category}</p>
              )}
              <p className="text-xs text-slate-300">{selected.description}</p>
              <div>
                <p className="mb-1 text-[11px] font-semibold uppercase text-slate-500">URL</p>
                <p className="break-all rounded-lg bg-slate-950 p-2 font-mono text-xs text-slate-300">
                  {selected.url}
                </p>
              </div>
              {selected.evidence && (
                <div>
                  <p className="mb-1 text-[11px] font-semibold uppercase text-slate-500">Evidence</p>
                  <pre className="max-h-32 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-950 p-2 font-mono text-[11px] text-amber-200">
                    {selected.evidence}
                  </pre>
                </div>
              )}
              <div>
                <p className="mb-1 text-[11px] font-semibold uppercase text-emerald-500">Remediation</p>
                <p className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-2.5 text-xs text-emerald-200">
                  {selected.remediation}
                </p>
              </div>
            </div>
          ) : (
            <div className="flex h-full min-h-[200px] items-center justify-center text-center text-xs text-slate-500">
              Select a finding from the table to inspect evidence, OWASP mapping, and remediation guidance.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
