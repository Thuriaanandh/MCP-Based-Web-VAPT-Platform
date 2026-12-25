import { useEffect, useRef, useState } from "react";
import ExposureGraph from "./components/ExposureGraph";
import FindingsTable from "./components/FindingsTable";
import HistorySidebar from "./components/HistorySidebar";
import LiveEventFeed from "./components/LiveEventFeed";
import ReportExporter from "./components/ReportExporter";
import RiskSummary from "./components/RiskSummary";
import ScanLauncher from "./components/ScanLauncher";
import {
  cancelScan,
  connectScanStream,
  deleteScan,
  fetchExposureGraph,
  fetchHealth,
  fetchScan,
  fetchScans,
  startScan,
} from "./services/api";

const TABS = [
  { id: "live", label: "Live Stream" },
  { id: "findings", label: "Findings" },
  { id: "graph", label: "Exposure Graph" },
  { id: "reports", label: "Reports" },
];

export default function App() {
  const [health, setHealth] = useState(null);
  const [scans, setScans] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [events, setEvents] = useState([]);
  const [graph, setGraph] = useState(null);
  const [tab, setTab] = useState("live");
  const [error, setError] = useState("");
  const wsRef = useRef(null);

  const isRunning = activeScan?.status === "running" || activeScan?.status === "queued";

  const closeStream = () => {
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
  };

  const refreshHistory = async () => {
    try {
      const list = await fetchScans();
      setScans(list);
    } catch {
      // ignore initial offline error
    }
  };

  useEffect(() => {
    fetchHealth().then(setHealth).catch(() => setHealth({ status: "offline" }));
    refreshHistory();
    return () => closeStream();
  }, []);

  const attachStream = (scanId) => {
    closeStream();
    wsRef.current = connectScanStream(scanId, {
      onEvent: (ev) => {
        setEvents((prev) => [...prev.slice(-299), ev]);
        setActiveScan((prev) => {
          if (!prev || prev.scan_id !== scanId) return prev;
          const next = { ...prev, progress: ev.progress ?? prev.progress };
          if (ev.type === "scan_started") next.status = "running";
          if (ev.type === "scanner_update" && ev.payload?.scanner) {
            const sp = ev.payload.scanner;
            next.scanners = (prev.scanners || []).map((s) => (s.name === sp.name ? sp : s));
          }
          if (ev.type === "finding" && ev.payload?.finding) {
            const exists = (prev.findings || []).some((f) => f.id === ev.payload.finding.id);
            next.findings = exists ? prev.findings : [...(prev.findings || []), ev.payload.finding];
            next.total_findings = next.findings.length;
            next.risk_score = ev.payload.risk_score ?? prev.risk_score;
            next.risk_grade = ev.payload.risk_grade ?? prev.risk_grade;
            next.severity_counts = ev.payload.severity_counts ?? prev.severity_counts;
          }
          if (ev.type === "scan_completed") {
            next.status = "completed";
            next.progress = 100;
            next.duration_ms = ev.payload?.duration_ms ?? prev.duration_ms;
          }
          if (ev.type === "scan_failed") next.status = "failed";
          if (ev.type === "scan_cancelled") next.status = "cancelled";
          return next;
        });

        if (["scan_completed", "scan_failed", "scan_cancelled"].includes(ev.type)) {
          fetchScan(scanId).then(setActiveScan).catch(() => {});
          fetchExposureGraph(scanId).then(setGraph).catch(() => {});
          refreshHistory();
        }
      },
    });
  };

  const handleStart = async (payload) => {
    setError("");
    try {
      const scan = await startScan(payload);
      setActiveScan(scan);
      setEvents([]);
      setGraph(null);
      setTab("live");
      await refreshHistory();
      attachStream(scan.scan_id);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleSelectScan = async (scanId) => {
    setError("");
    try {
      const detail = await fetchScan(scanId);
      setActiveScan(detail);
      setEvents([]);
      fetchExposureGraph(scanId).then(setGraph).catch(() => setGraph(null));
      attachStream(scanId);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDelete = async (scanId) => {
    await deleteScan(scanId);
    if (activeScan?.scan_id === scanId) {
      closeStream();
      setActiveScan(null);
      setEvents([]);
      setGraph(null);
    }
    refreshHistory();
  };

  const handleCancel = async () => {
    if (!activeScan) return;
    await cancelScan(activeScan.scan_id);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-10 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-500 font-black text-slate-950">
              V
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-slate-100">
                MCP-Based Web VAPT Platform
              </h1>
              <p className="text-[11px] text-slate-400">
                Real-Time Defensive Security Assessment &amp; Model Context Protocol Engine
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                health?.status === "ok" ? "bg-emerald-400" : "bg-rose-500"
              }`}
            />
            <span className="text-slate-300">
              {health?.status === "ok"
                ? `API Online · ${health.scanners_count} scanners`
                : "API Offline"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-5 py-6">
        <ScanLauncher
          onStart={handleStart}
          onCancel={handleCancel}
          isRunning={isRunning}
          error={error}
        />

        <div className="grid gap-5 lg:grid-cols-4">
          <div className="lg:col-span-1">
            <HistorySidebar
              scans={scans}
              activeId={activeScan?.scan_id}
              onSelect={handleSelectScan}
              onDelete={handleDelete}
            />
          </div>

          <div className="space-y-5 lg:col-span-3">
            {activeScan && <RiskSummary scan={activeScan} />}

            {/* Tabs */}
            <div className="flex gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
              {TABS.map((t) => (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className={`flex-1 rounded-lg px-3 py-2 text-xs font-semibold transition ${
                    tab === t.id
                      ? "bg-slate-800 text-cyan-300 shadow"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {t.label}
                  {t.id === "findings" && activeScan ? ` (${activeScan.total_findings || 0})` : ""}
                </button>
              ))}
            </div>

            {tab === "live" && (
              <LiveEventFeed
                events={events}
                progress={activeScan?.progress || 0}
                scanners={activeScan?.scanners || []}
                isRunning={isRunning}
              />
            )}
            {tab === "findings" && <FindingsTable findings={activeScan?.findings || []} />}
            {tab === "graph" && <ExposureGraph graph={graph} />}
            {tab === "reports" && <ReportExporter scan={activeScan} />}
          </div>
        </div>
      </main>
    </div>
  );
}
