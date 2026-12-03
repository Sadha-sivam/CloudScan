"""Report generation: JSON, CSV and self-contained HTML."""

from __future__ import annotations

import csv
import io
import json
from importlib import resources as importlib_resources
from pathlib import Path

from jinja2 import Environment, select_autoescape

from ..exceptions import ConfigurationError
from ..models import SEVERITY_ORDER, ScanResult

FORMATS = ("json", "csv", "html")
DISCLAIMER = (
    "CloudScan only reads configuration. It never changes cloud resources, and the commands shown in "
    "remediation guidance are suggestions that you must review and run yourself."
)
CSV_COLUMNS = [
    "finding_id", "rule_id", "severity", "base_severity", "risk_score", "status", "service", "resource_type",
    "resource_name", "resource_id", "region", "account_id", "source", "title", "summary", "impact",
    "remediation_summary", "cli_example", "first_seen_at",
]


def _safe_cell(value: object) -> str:
    """Neutralise spreadsheet formula injection (cell text starting with = + - @ tab or CR)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_json(result: ScanResult) -> str:
    payload = {
        "report": {"generator": "cloudscan", "tool_version": result.scan.tool_version, "disclaimer": DISCLAIMER,
                   "data_origin": "SAMPLE DATA (mock) - not a real AWS account" if result.scan.is_mock else "Live AWS account (read-only scan)"},
        **result.model_dump(mode="json"),
    }
    return json.dumps(payload, indent=2, default=str) + "\n"


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for f in result.findings:
        row = {
            "finding_id": f.finding_id, "rule_id": f.rule_id, "severity": f.severity.value,
            "base_severity": f.base_severity.value, "risk_score": f.risk_score, "status": f.status.value,
            "service": f.service, "resource_type": f.resource_type, "resource_name": f.resource_name,
            "resource_id": f.resource_id, "region": f.region or "", "account_id": f.account_id or "",
            "source": f.source, "title": f.title, "summary": f.summary, "impact": f.impact,
            "remediation_summary": f.remediation.summary, "cli_example": f.remediation.cli_example or "",
            "first_seen_at": f.first_seen_at.isoformat(),
        }
        writer.writerow({k: _safe_cell(v) for k, v in row.items()})
    return buf.getvalue()


def to_html(result: ScanResult) -> str:
    env = Environment(autoescape=select_autoescape(default=True, default_for_string=True), trim_blocks=True, lstrip_blocks=True)
    env.filters["pretty"] = lambda v: json.dumps(v, indent=2, default=str)
    env.filters["short_date"] = lambda d: d.strftime("%Y-%m-%d %H:%M UTC") if d else ""
    template = env.from_string(importlib_resources.files("cloudscan.reporting").joinpath("report.html.j2").read_text("utf-8"))
    scan = result.scan
    return template.render(
        result=result, scan=scan, findings=result.findings, severities=SEVERITY_ORDER, disclaimer=DISCLAIMER,
        counts=scan.severity_counts, total=max(1, scan.finding_count),
    )


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "csv":
        return to_csv(result)
    if fmt == "html":
        return to_html(result)
    raise ConfigurationError(f"Unknown report format {fmt!r}; choose from {', '.join(FORMATS)}")


def write_reports(result: ScanResult, directory: str | Path, formats: tuple[str, ...] = FORMATS) -> list[Path]:
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"cloudscan-{result.scan.source}-{result.scan.scan_id or 'unsaved'}-{result.scan.finished_at:%Y%m%dT%H%M%SZ}"
    paths = []
    for fmt in formats:
        path = out / f"{stem}.{fmt}"
        path.write_text(render(result, fmt), encoding="utf-8")
        paths.append(path)
    return paths
