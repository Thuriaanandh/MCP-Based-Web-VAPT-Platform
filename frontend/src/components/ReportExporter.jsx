import { reportDownloadUrl } from "../services/api";

const FORMATS = [
  { id: "sarif", label: "SARIF 2.1.0", desc: "GitHub Code Scanning & CI/CD compatible security report." },
  { id: "html", label: "Standalone HTML", desc: "Shareable executive & technical report with styled findings." },
  { id: "markdown", label: "Markdown", desc: "PR/issue-ready summary with remediation steps." },
  { id: "json", label: "Structured JSON", desc: "Full machine-readable scan payload and evidence." },
];

export default function ReportExporter({ scan }) {
  if (!scan) return null;

  return (
    <div className="grid gap-4 md:grid-cols-2">
      {FORMATS.map((fmt) => (
        <a
          key={fmt.id}
          href={reportDownloadUrl(scan.scan_id, fmt.id)}
          download
          className="group rounded-2xl border border-slate-800 bg-slate-900/70 p-5 transition hover:border-cyan-500/50 hover:bg-slate-800/70"
        >
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-slate-100 group-hover:text-cyan-300">{fmt.label}</h3>
            <span className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 group-hover:border-cyan-500/50 group-hover:text-cyan-300">
              Download
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">{fmt.desc}</p>
        </a>
      ))}
    </div>
  );
}
