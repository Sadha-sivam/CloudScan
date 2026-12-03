"""Scan comparison and executive summary reports (HTML/JSON/Markdown-safe; every dynamic value is HTML-escaped)."""

from __future__ import annotations

import html
from collections import Counter
from typing import Any

from .models import ScanResult


def compare_scans(base: ScanResult, target: ScanResult) -> dict[str, Any]:
    """What changed from ``base`` (older) to ``target`` (newer), by finding fingerprint."""
    b = {f.fingerprint: f for f in base.findings}
    t = {f.fingerprint: f for f in target.findings}
    unver = {x.fingerprint for x in target.unverified}
    new = [t[k] for k in t if k not in b]
    gone = [b[k] for k in b if k not in t]
    persisted = [t[k] for k in t if k in b]
    sev_changed = [{"fingerprint": k, "rule_id": t[k].rule_id, "resource": t[k].resource_name, "from": b[k].severity.value, "to": t[k].severity.value}
                   for k in t if k in b and b[k].severity != t[k].severity]
    return {
        "base_scan_id": base.scan.scan_id, "target_scan_id": target.scan.scan_id,
        "base_score": base.scan.posture_score, "target_score": target.scan.posture_score,
        "score_delta": target.scan.posture_score - base.scan.posture_score,
        "new": [_brief(f) for f in new],
        "resolved": [_brief(f) for f in gone if f.fingerprint not in unver],
        "unable_to_verify": [_brief(f) for f in gone if f.fingerprint in unver],
        "persisting": len(persisted), "severity_changed": sev_changed,
        "partial_scan": target.scan.partial,
        "note": "Findings missing from the newer scan are only 'resolved' when every dependent API read succeeded; otherwise they are listed under unable_to_verify.",
    }


def _brief(f) -> dict[str, str]:
    return {"rule_id": f.rule_id, "severity": f.severity.value, "service": f.service, "resource": f.resource_name, "region": f.region or "global", "title": f.title}


_CSS = ("body{font:14px system-ui,sans-serif;margin:2rem auto;max-width:960px;color:#1b2a28;background:#fff}"
        "h1{font-size:1.5rem}h2{margin-top:1.8rem;font-size:1.1rem}table{border-collapse:collapse;width:100%}"
        "td,th{border-bottom:1px solid #d6dedc;padding:.35rem .5rem;text-align:left}.k{font-size:2rem;font-weight:700}"
        ".cards{display:flex;gap:1rem;flex-wrap:wrap}.card{border:1px solid #d6dedc;border-radius:8px;padding:.7rem 1rem;min-width:120px}"
        "@media (prefers-color-scheme: dark){body{background:#101716;color:#e3ecea}td,th,.card{border-color:#34403e}}")


def _page(title: str, body: str) -> str:
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>{body}</body></html>")


def _table(rows: list[dict[str, str]], cols: list[str]) -> str:
    if not rows:
        return "<p>None.</p>"
    head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(r.get(c.lower(), '')))}</td>" for c in cols) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def render_comparison_html(cmp: dict[str, Any]) -> str:
    cols = ["Severity", "Rule_id", "Service", "Resource", "Region"]
    body = (f"<h1>Scan comparison: #{cmp['base_scan_id']} → #{cmp['target_scan_id']}</h1>"
            f"<div class=cards><div class=card><div class=k>{cmp['target_score']}</div>posture score ({cmp['score_delta']:+d})</div>"
            f"<div class=card><div class=k>{len(cmp['new'])}</div>new</div><div class=card><div class=k>{len(cmp['resolved'])}</div>resolved</div>"
            f"<div class=card><div class=k>{len(cmp['unable_to_verify'])}</div>unable to verify</div><div class=card><div class=k>{cmp['persisting']}</div>still open</div></div>"
            + ("<p><b>The newer scan was partial</b>: some reads failed or were skipped.</p>" if cmp["partial_scan"] else "")
            + f"<h2>New findings</h2>{_table([{k.lower(): v for k, v in r.items()} for r in cmp['new']], cols)}"
            f"<h2>Resolved</h2>{_table(cmp['resolved'], cols)}<h2>Unable to verify (not resolved)</h2>{_table(cmp['unable_to_verify'], cols)}"
            f"<p><small>{html.escape(cmp['note'])}</small></p>")
    return _page("Scan comparison", body)


def render_executive_html(result: ScanResult) -> str:
    s = result.scan
    by_service = Counter(f.service for f in result.findings)
    top = [f for f in result.findings if f.severity.rank >= 3][:10]
    sev = s.severity_counts
    body = (f"<h1>Executive security summary</h1><p>Account <b>{html.escape(s.account_id or 'n/a')}</b> · source {html.escape(s.source)} · "
            f"{s.finished_at:%Y-%m-%d %H:%M} UTC · scan #{s.scan_id}</p>"
            + ("<p><b>Mock data:</b> this is sample data, not a real account.</p>" if s.is_mock else "")
            + (f"<p><b>Partial scan:</b> {len([i for i in s.collection_issues if i.kind != 'info'])} read(s) failed or were skipped; "
               f"{s.unverified_count} existing finding(s) could not be re-verified.</p>" if s.partial else "")
            + f"<div class=cards><div class=card><div class=k>{s.posture_score}/100</div>posture score</div>"
            f"<div class=card><div class=k>{s.resource_count}</div>resources scanned</div><div class=card><div class=k>{s.finding_count}</div>open findings</div>"
            f"<div class=card><div class=k>{s.new_count}</div>new</div><div class=card><div class=k>{s.resolved_count}</div>resolved</div></div>"
            f"<h2>By severity</h2>{_table([{'severity': k, 'findings': str(sev.get(k, 0))} for k in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')], ['Severity', 'Findings'])}"
            f"<h2>By service</h2>{_table([{'service': k, 'findings': str(v)} for k, v in by_service.most_common()], ['Service', 'Findings'])}"
            f"<h2>Priority items (critical and high)</h2>{_table([{'severity': f.severity.value, 'rule': f.rule_id, 'resource': f.resource_name, 'issue': f.summary} for f in top], ['Severity', 'Rule', 'Resource', 'Issue'])}"
            f"<p><small>Generated by CloudScan {html.escape(s.tool_version)}. Scores reflect detected misconfigurations only and are not a certification.</small></p>")
    return _page("Executive summary", body)
