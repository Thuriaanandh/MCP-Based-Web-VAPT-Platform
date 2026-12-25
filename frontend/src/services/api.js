const API_BASE = import.meta.env.VITE_API_BASE || "";

function wsBase() {
  if (import.meta.env.VITE_WS_BASE) return import.meta.env.VITE_WS_BASE;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

export async function fetchHealth() {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export async function fetchScanners() {
  const res = await fetch(`${API_BASE}/api/v1/scanners`);
  if (!res.ok) throw new Error("Failed to load scanners");
  return res.json();
}

export async function fetchScans() {
  const res = await fetch(`${API_BASE}/api/v1/scans`);
  if (!res.ok) throw new Error("Failed to load scans");
  return res.json();
}

export async function fetchScan(scanId) {
  const res = await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) throw new Error("Failed to load scan details");
  return res.json();
}

export async function startScan(payload) {
  const res = await fetch(`${API_BASE}/api/v1/scans`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to start scan (${res.status})`);
  }
  return res.json();
}

export async function cancelScan(scanId) {
  const res = await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: "POST",
  });
  return res.json();
}

export async function deleteScan(scanId) {
  const res = await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}`, {
    method: "DELETE",
  });
  return res.json();
}

export async function fetchExposureGraph(scanId) {
  const res = await fetch(`${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}/graph`);
  if (!res.ok) throw new Error("Failed to load exposure graph");
  return res.json();
}

export function reportDownloadUrl(scanId, format) {
  return `${API_BASE}/api/v1/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`;
}

export function connectScanStream(scanId, { onEvent, onClose, onError }) {
  const ws = new WebSocket(`${wsBase()}/ws/scans/${encodeURIComponent(scanId)}`);
  ws.onmessage = (msg) => {
    try {
      const data = JSON.parse(msg.data);
      onEvent?.(data);
    } catch {
      // ignore malformed frames
    }
  };
  ws.onclose = () => onClose?.();
  ws.onerror = (e) => onError?.(e);
  return ws;
}
