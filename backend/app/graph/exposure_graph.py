"""NetworkX exposure graph builder & centrality-based risk scorer."""

from __future__ import annotations

from urllib.parse import urlparse

import networkx as nx

from ..models.scan import ExposureGraphResponse, GraphEdge, GraphNode, ScanDetail, SEVERITY_WEIGHT, Severity


def build_exposure_graph(scan: ScanDetail) -> ExposureGraphResponse:
    """Build an exposure graph linking Target -> Host -> Tech/Surface -> Findings -> OWASP."""
    g = nx.DiGraph()
    parsed = urlparse(scan.target_url)
    host = parsed.netloc or parsed.hostname or scan.target_url

    target_id = "target::root"
    host_id = f"host::{host}"
    g.add_node(target_id, label=scan.target_url, type="target", severity=None, details={"profile": scan.profile.value})
    g.add_node(host_id, label=host, type="host", severity=None, details=scan.metadata.get("tls", {}))
    g.add_edge(target_id, host_id, relation="resolves_to")

    for tech in scan.technologies:
        tid = f"tech::{tech['name']}"
        label = f"{tech['name']} {tech['version']}".strip() if tech.get("version") else tech["name"]
        g.add_node(tid, label=label, type="technology", severity=None, details=tech)
        g.add_edge(host_id, tid, relation="runs")

    endpoint_ids: dict[str, str] = {}
    for url in scan.discovered_urls[:25]:
        path = urlparse(url).path or "/"
        eid = f"ep::{path}"
        if eid not in endpoint_ids:
            endpoint_ids[url] = eid
            g.add_node(eid, label=path, type="endpoint", severity=None, details={"url": url})
            g.add_edge(host_id, eid, relation="exposes")
        else:
            endpoint_ids[url] = eid

    for idx, form in enumerate(scan.forms[:15]):
        fid = f"form::{idx}"
        g.add_node(
            fid,
            label=f"{form.get('method', 'GET')} Form",
            type="form",
            severity="medium" if (form.get("method") == "POST" and not form.get("has_csrf")) else None,
            details=form,
        )
        parent = endpoint_ids.get(form.get("page", ""), host_id)
        g.add_edge(parent, fid, relation="contains_form")

    for finding in scan.findings:
        nid = f"finding::{finding.id}"
        g.add_node(
            nid,
            label=f"{finding.rule_id}: {finding.title[:48]}",
            type="finding",
            severity=finding.severity.value,
            details={
                "rule_id": finding.rule_id,
                "title": finding.title,
                "category": finding.category,
                "cwe_id": finding.cwe_id,
                "url": finding.url,
            },
        )
        parent = endpoint_ids.get(finding.url, host_id)
        g.add_edge(parent, nid, relation="has_finding")

        if finding.owasp_category:
            oid = f"owasp::{finding.owasp_category.split(' ')[0]}"
            g.add_node(oid, label=finding.owasp_category, type="owasp", severity=None, details={})
            g.add_edge(nid, oid, relation="maps_to")

    # Compute simple degree/severity weighting so UI can emphasize high-impact nodes
    try:
        pr = nx.pagerank(g) if g.number_of_nodes() > 0 else {}
    except Exception:
        pr = {}

    nodes: list[GraphNode] = []
    for nid, data in g.nodes(data=True):
        sev_str = data.get("severity")
        base_score = float(SEVERITY_WEIGHT.get(Severity(sev_str), 0)) if sev_str else 0.0
        nodes.append(
            GraphNode(
                id=nid,
                label=data.get("label", nid),
                type=data.get("type", "unknown"),
                severity=sev_str,
                score=round(base_score + float(pr.get(nid, 0.0)) * 100.0, 2),
                details=data.get("details", {}),
            )
        )

    edges = [
        GraphEdge(source=u, target=v, relation=data.get("relation", "related"))
        for u, v, data in g.edges(data=True)
    ]

    return ExposureGraphResponse(
        scan_id=scan.scan_id,
        nodes=nodes,
        edges=edges,
        stats={
            "total_nodes": g.number_of_nodes(),
            "total_edges": g.number_of_edges(),
            "finding_nodes": sum(1 for n in nodes if n.type == "finding"),
            "owasp_categories": sum(1 for n in nodes if n.type == "owasp"),
        },
    )
