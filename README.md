# MCP-Based Web VAPT Platform

A real-time, defensive **Web Vulnerability Assessment & Penetration Testing (VAPT)** platform powered by the **Model Context Protocol (MCP)**, **FastAPI** (REST + WebSocket + SSE), **NetworkX** exposure graphs, **SARIF 2.1.0** reporting, and a **React + Vite + Tailwind** SOC dashboard.

Built to run out of the box with **zero external binary dependencies** (no mandatory Nmap/SQLMap/Redis/Celery setup required). All built-in scanners perform **safe, non-destructive security assessments** intended strictly for authorized targets.

---

## Key Features

- **Real MCP Server (`backend/mcp_server.py`)**: Built with the official `mcp` SDK (`FastMCP`), exposing real tools (`run_web_assessment`, `quick_check_headers_and_tls`, `list_scanners`, `list_recent_scans`, `get_scan_report`, `get_exposure_graph`) to Claude Desktop, Cursor, VS Code Copilot, or any MCP client.
- **Real-Time Event Streaming**: Asynchronous orchestrator publishes live phase transitions, scanner progress, discovered attack surface, and findings over **WebSocket (`/ws/scans/{id}`)** and **SSE (`/api/v1/scans/{id}/stream`)**.
- **7 Built-In Non-Destructive Security Scanners**:
  1. `tls` — HTTPS enforcement, TLS protocol version, cipher strength, certificate expiry/SAN/self-signed checks.
  2. `headers` — CSP (including weak directives), HSTS, clickjacking (`X-Frame-Options` / `frame-ancestors`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, and version-leaking headers.
  3. `cors` — Benign `Origin` probes detecting arbitrary origin reflection, wildcard + credentials, and `null` origin trust.
  4. `cookies` — `Secure`, `HttpOnly`, `SameSite` auditing (with cookie values automatically redacted in evidence).
  5. `tech` — Passive server/framework/CMS/library fingerprinting from headers and HTML.
  6. `crawler` — Rate-limited, capped same-origin BFS crawler inspecting forms (anti-CSRF tokens, password-over-HTTP, password-via-GET).
  7. `exposure` — Non-destructive checks for `/.well-known/security.txt`, accidentally exposed metadata (`/.git/HEAD`, `/.env`, `/openapi.json`, `/swagger.json`, `/actuator/env`, `/server-status` — contents redacted), and risky `OPTIONS` methods (`TRACE`/`PUT`/`DELETE`).
- **Exposure Graph (`NetworkX`)**: Maps `Target → Host → Surface/Tech/Forms → Findings → OWASP Top 10` with centrality-weighted risk ranking and an interactive SVG graph inspector.
- **Actionable Reports**: One-click export in **SARIF 2.1.0** (GitHub Code Scanning / CI), **Standalone HTML**, **Markdown**, and **JSON**.
- **Security-by-Design**: Mandatory authorization confirmation, SSRF guard blocking cloud metadata & bad schemes (plus configurable `ALLOW_PRIVATE_TARGETS`), optional constant-time `X-API-Key` auth, sliding-window rate limiting, and non-root Docker images.
- **Persistent History**: Async SQLite storage (`SQLAlchemy 2.0 + aiosqlite`) retaining scans, findings, and event logs.

---

## Architecture

```mermaid
flowchart LR
    UI["React SOC Dashboard<br/>(Vite + Tailwind)"]
    MCP["MCP Clients<br/>(Claude / Cursor / VS Code)"]
    API["FastAPI Backend<br/>REST + WebSocket + SSE"]
    MCPServer["FastMCP Server<br/>backend/mcp_server.py"]
    Orch["Async Scan Orchestrator<br/>+ EventBus"]
    Scanners["7 Built-In Scanners<br/>TLS · Headers · CORS · Cookies<br/>Tech · Crawler · Exposure"]
    DB[("SQLite<br/>(SQLAlchemy Async)")]
    Graph["NetworkX Exposure Graph<br/>& SARIF/HTML/MD Exporters"]

    UI <-->|"REST + WS"| API
    MCP <-->|"stdio / MCP"| MCPServer
    API --> Orch
    MCPServer --> Orch
    Orch --> Scanners
    Orch --> DB
    Orch --> Graph
```

---

## Quick Start

### Option 1: Docker Compose (Single Command)
```bash
cp .env.example .env
docker compose up --build -d
```
- **Dashboard:** `http://localhost:3000`
- **API & Swagger Docs:** `http://localhost:8000/docs`

### Option 2: Local Development

**Backend:**
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

**Frontend (separate terminal):**
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

---

## Connecting an MCP Client

Add this server to your MCP client configuration (e.g., Claude Desktop / Cursor / VS Code):

```json
{
  "mcpServers": {
    "mcp-web-vapt": {
      "command": "python",
      "args": ["/absolute/path/to/MCP-Based-Web-VAPT-Platform/backend/mcp_server.py"]
    }
  }
}
```

### Available MCP Tools
| Tool | Description |
|------|-------------|
| `list_scanners` | List all built-in defensive scanner modules |
| `run_web_assessment` | Run a full authorized assessment and return normalized findings |
| `quick_check_headers_and_tls` | Fast passive check for TLS, headers, cookies, CORS, and tech |
| `list_recent_scans` | Retrieve recent persisted scan summaries |
| `get_scan_report` | Export any scan as `markdown`, `sarif`, or `json` |
| `get_exposure_graph` | Return the NetworkX exposure graph JSON |

---

## Running Tests & Build Verification

```bash
# Backend pytest suite (spins up an in-process local test server — no internet required)
cd backend
pytest -v

# Frontend production build
cd ../frontend
npm run build
```

---

## Configuration (`.env`)

| Variable | Default | Description |
|----------|---------|-------------|
| `API_KEY` | *(empty)* | Optional `X-API-Key` secret; empty disables auth for local dev |
| `ALLOW_PRIVATE_TARGETS` | `true` | Allow localhost/private IPs for authorized dev labs; set `false` for public/multi-tenant deployments |
| `ALLOW_CLOUD_METADATA` | `false` | Always blocks cloud metadata IPs (`169.254.169.254`, etc.) |
| `CORS_ORIGINS` | `localhost:5173,3000` | Comma-separated allowed browser origins |
| `MAX_CRAWL_PAGES` | `15` | Maximum same-origin pages crawled per scan |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/webvapt.db` | SQLAlchemy async database URL |

---

## Responsible Use

This platform is strictly designed for **authorized defensive security assessments**, engineering hardening, and educational labs. It intentionally performs **non-destructive checks only** (no exploit payloads, brute-forcing, or secret exfiltration). Never scan systems without explicit permission from the owner.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
