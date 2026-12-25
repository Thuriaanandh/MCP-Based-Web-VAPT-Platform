"""Report exporters: JSON, SARIF 2.1.0, Markdown, and standalone HTML."""

from __future__ import annotations

import html
import json
from typing import Any

from ..models.scan import ScanDetail, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def export_json(scan: ScanDetail) -> str:
    return json.dumps(scan.model_dump(), indent=2)


def export_sarif(scan: ScanDetail) -> str:
    """Export findings in SARIF 2.1.0 format compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation or "Review and remediate according to OWASP guidance."},
                "properties": {
                    "category": f.category,
                    "severity": f.severity.value,
                    "cwe": f.cwe_id,
                    "owasp": f.owasp_category,
                },
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.title}\nEvidence: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.url},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "scanner": f.scanner,
                },
            }
        )

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP-Based Web VAPT Platform",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/Thuriaanandh/MCP-Based-Web-VAPT-Platform",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def export_markdown(scan: ScanDetail) -> str:
    lines = [
        "# Web Security Assessment Report",
        "",
        f"- **Target:** `{scan.target_url}`",
        f"- **Scan ID:** `{scan.scan_id}`",
        f"- **Profile:** `{scan.profile.value}`",
        f"- **Status:** `{scan.status.value}`",
        f"- **Risk Score:** **{scan.risk_score}/100 (Grade {scan.risk_grade})**",
        f"- **Total Findings:** {scan.total_findings}",
        f"- **Duration:** {scan.duration_ms or 0} ms",
        f"- **Started:** {scan.started_at}",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|----------|------|--------|-----|------|",
        f"| {scan.severity_counts.get('critical', 0)} | {scan.severity_counts.get('high', 0)} | {scan.severity_counts.get('medium', 0)} | {scan.severity_counts.get('low', 0)} | {scan.severity_counts.get('info', 0)} |",
        "",
        "## Findings",
        "",
    ]

    if not scan.findings:
        lines.append("_No findings detected._")
    else:
        for i, f in enumerate(scan.findings, start=1):
            lines.extend(
                [
                    f"### {i}. [{f.severity.value.upper()}] {f.title} (`{f.rule_id}`)",
                    f"- **URL:** `{f.url}`",
                    f"- **Scanner:** `{f.scanner}` | **CWE:** `{f.cwe_id or 'N/A'}` | **OWASP:** {f.owasp_category or 'N/A'}",
                    f"- **Description:** {f.description}",
                    f"- **Evidence:** `{f.evidence}`" if f.evidence else "- **Evidence:** N/A",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )
    return "\n".join(lines)


def export_html(scan: ScanDetail) -> str:
    sev_colors = {
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#eab308",
        "low": "#3b82f6",
        "info": "#64748b",
    }
    rows = []
    for f in scan.findings:
        color = sev_colors.get(f.severity.value, "#64748b")
        rows.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <span class="badge" style="background:{color}">{html.escape(f.severity.value.upper())}</span>
                <strong>{html.escape(f.title)}</strong>
                <span class="rule">{html.escape(f.rule_id)}</span>
              </div>
              <p class="meta">{html.escape(f.url)} &bull; {html.escape(f.cwe_id or 'N/A')} &bull; {html.escape(f.owasp_category or '')}</p>
              <p>{html.escape(f.description)}</p>
              <pre>{html.escape(f.evidence or 'N/A')}</pre>
              <p class="rem"><strong>Remediation:</strong> {html.escape(f.remediation)}</p>
            </div>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Web VAPT Report - {html.escape(scan.target_url)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:32px; }}
  .wrap {{ max-width:960px; margin:0 auto; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px; margin-bottom:20px; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; }}
  .stat {{ background:#0f172a; border-radius:8px; padding:12px; text-align:center; }}
  .stat .num {{ font-size:24px; font-weight:700; }}
  .finding {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; margin-bottom:12px; }}
  .finding-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .badge {{ color:#fff; font-size:11px; font-weight:700; padding:3px 8px; border-radius:999px; }}
  .rule {{ color:#94a3b8; font-size:12px; margin-left:auto; }}
  .meta {{ color:#94a3b8; font-size:12px; }}
  pre {{ background:#0f172a; padding:10px; border-radius:6px; overflow-x:auto; font-size:12px; color:#cbd5e1; }}
  .rem {{ color:#86efac; font-size:13px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>MCP-Based Web VAPT Report</h1>
    <p class="meta">Target: <strong>{html.escape(scan.target_url)}</strong> &bull; Scan ID: {html.escape(scan.scan_id)} &bull; Profile: {html.escape(scan.profile.value)}</p>
    <div class="grid">
      <div class="stat"><div class="num">{scan.risk_score}/100</div><div>Risk Score (Grade {html.escape(scan.risk_grade)})</div></div>
      <div class="stat"><div class="num">{scan.total_findings}</div><div>Total Findings</div></div>
      <div class="stat"><div class="num" style="color:#ef4444">{scan.severity_counts.get('critical', 0) + scan.severity_counts.get('high', 0)}</div><div>Critical + High</div></div>
      <div class="stat"><div class="num">{scan.duration_ms or 0}ms</div><div>Duration</div></div>
    </div>
  </div>
  <h2>Findings</h2>
  {''.join(rows) if rows else '<div class="card">No findings detected.</div>'}
</div>
</body>
</html>"""
