import { useState } from "react";

const PROFILES = [
  { id: "quick", label: "Quick", desc: "TLS, Headers, Cookies, CORS, Tech" },
  { id: "standard", label: "Standard", desc: "Quick + Crawler & Exposure checks" },
  { id: "full", label: "Full", desc: "Deeper crawl & full exposure audit" },
];

export default function ScanLauncher({ onStart, onCancel, isRunning, error }) {
  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:8080");
  const [profile, setProfile] = useState("standard");
  const [authorized, setAuthorized] = useState(false);

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!targetUrl.trim() || !authorized || isRunning) return;
    onStart({ target_url: targetUrl.trim(), profile, authorized });
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl backdrop-blur"
    >
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
        <div className="flex-1">
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">
            Authorized Target URL
          </label>
          <input
            type="text"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://example.com or http://localhost:3000"
            className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 outline-none transition focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20"
            disabled={isRunning}
          />
        </div>

        <div className="w-full lg:w-64">
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">
            Assessment Profile
          </label>
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            disabled={isRunning}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyan-500"
          >
            {PROFILES.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label} — {p.desc}
              </option>
            ))}
          </select>
        </div>

        <div className="flex gap-2">
          {isRunning ? (
            <button
              type="button"
              onClick={onCancel}
              className="rounded-xl bg-rose-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-500"
            >
              Stop Scan
            </button>
          ) : (
            <button
              type="submit"
              disabled={!authorized || !targetUrl.trim()}
              className="rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400"
            >
              Launch Scan
            </button>
          )}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
        <label className="flex cursor-pointer items-center gap-2 text-slate-300">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
          />
          I confirm I own or have explicit written authorization to assess this target (non-destructive checks only).
        </label>
        {error && <span className="font-medium text-rose-400">{error}</span>}
      </div>
    </form>
  );
}
