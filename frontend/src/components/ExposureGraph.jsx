import { useMemo, useState } from "react";

const NODE_COLORS = {
  target: "#22d3ee",
  host: "#38bdf8",
  technology: "#34d399",
  endpoint: "#818cf8",
  form: "#fbbf24",
  owasp: "#a78bfa",
};

const SEV_COLORS = {
  critical: "#f43f5e",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  info: "#64748b",
};

const COLUMNS = ["target", "host", "endpoint", "finding", "owasp"];

export default function ExposureGraph({ graph }) {
  const [selected, setSelected] = useState(null);

  const layout = useMemo(() => {
    if (!graph?.nodes?.length) return { nodes: [], edges: [], width: 900, height: 420 };
    const width = 920;
    const height = 460;
    const grouped = { target: [], host: [], endpoint: [], finding: [], owasp: [] };

    graph.nodes.forEach((n) => {
      if (n.type === "technology" || n.type === "form") grouped.endpoint.push(n);
      else if (grouped[n.type]) grouped[n.type].push(n);
      else grouped.endpoint.push(n);
    });

    const positioned = {};
    COLUMNS.forEach((col, ci) => {
      const list = grouped[col];
      const x = 80 + ci * ((width - 160) / (COLUMNS.length - 1));
      list.forEach((n, i) => {
        const y = list.length === 1 ? height / 2 : 50 + (i * (height - 100)) / Math.max(1, list.length - 1);
        positioned[n.id] = { ...n, x, y };
      });
    });

    return {
      nodes: Object.values(positioned),
      edges: graph.edges
        .map((e) => ({ ...e, a: positioned[e.source], b: positioned[e.target] }))
        .filter((e) => e.a && e.b),
      width,
      height,
    };
  }, [graph]);

  if (!graph?.nodes?.length) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center text-sm text-slate-500">
        No exposure graph data yet. Complete a scan to visualize the relationship between target surface, findings, and OWASP categories.
      </div>
    );
  }

  return (
    <div className="grid gap-4 lg:grid-cols-4">
      <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-950 p-3 lg:col-span-3">
        <div className="mb-2 flex items-center justify-between px-2 text-xs text-slate-400">
          <span>Exposure Graph (Target → Host → Surface → Findings → OWASP)</span>
          <span>
            {graph.stats?.total_nodes} nodes · {graph.stats?.total_edges} edges
          </span>
        </div>
        <svg viewBox={`0 0 ${layout.width} ${layout.height}`} className="w-full min-w-[680px]">
          {layout.edges.map((e, idx) => (
            <line
              key={idx}
              x1={e.a.x}
              y1={e.a.y}
              x2={e.b.x}
              y2={e.b.y}
              stroke="#334155"
              strokeWidth="1.2"
              strokeOpacity="0.7"
            />
          ))}
          {layout.nodes.map((n) => {
            const fill = n.type === "finding" ? SEV_COLORS[n.severity] || "#64748b" : NODE_COLORS[n.type] || "#94a3b8";
            const isSel = selected?.id === n.id;
            return (
              <g
                key={n.id}
                onClick={() => setSelected(n)}
                className="cursor-pointer"
                transform={`translate(${n.x},${n.y})`}
              >
                <circle r={isSel ? 12 : 9} fill={fill} stroke={isSel ? "#ffffff" : "#0f172a"} strokeWidth={isSel ? 2.5 : 1.5} />
                <text
                  x={13}
                  y={4}
                  fontSize="10"
                  fill="#cbd5e1"
                  className="pointer-events-none select-none"
                >
                  {n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 text-xs">
        <p className="mb-2 font-semibold uppercase tracking-wider text-slate-400">Node Inspector</p>
        {selected ? (
          <div className="space-y-2">
            <p className="text-sm font-semibold text-slate-100">{selected.label}</p>
            <p className="text-slate-400">
              Type: <span className="text-cyan-300">{selected.type}</span>
            </p>
            {selected.severity && (
              <p className="text-slate-400">
                Severity: <span className="uppercase text-amber-300">{selected.severity}</span>
              </p>
            )}
            <p className="text-slate-400">
              Risk Rank Score: <span className="font-mono text-slate-200">{selected.score}</span>
            </p>
            {selected.details && Object.keys(selected.details).length > 0 && (
              <pre className="max-h-56 overflow-auto rounded-lg bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(selected.details, null, 2)}
              </pre>
            )}
          </div>
        ) : (
          <p className="text-slate-500">Click any node on the graph to inspect its metadata and centrality risk score.</p>
        )}
      </div>
    </div>
  );
}
