import csv
import io
import json

from cloudscan.collectors import MockCollector
from cloudscan.reporting import CSV_COLUMNS, _safe_cell, render, to_csv, to_html, to_json, write_reports
from cloudscan.scanner import run_scan


def scans(db):
    run_scan(MockCollector("insecure"), db)
    return run_scan(MockCollector("partially_remediated"), db)


def test_json_report_is_valid_and_complete(db):
    r = scans(db)
    data = json.loads(to_json(r))
    assert data["report"]["data_origin"].startswith("SAMPLE DATA")
    assert len(data["findings"]) == 55 and len(data["resolved"]) == 46
    f = data["findings"][0]
    for key in ("evidence", "impact", "remediation", "severity", "status", "references", "resource_id"):
        assert key in f


def test_csv_report_has_one_row_per_finding(db):
    r = scans(db)
    rows = list(csv.DictReader(io.StringIO(to_csv(r))))
    assert len(rows) == 55 and list(rows[0].keys()) == CSV_COLUMNS
    assert {x["status"] for x in rows} == {"NEW", "OPEN"}


def test_csv_neutralises_formula_injection():
    assert _safe_cell("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert _safe_cell("+1") == "'+1" and _safe_cell("@x") == "'@x" and _safe_cell("ok") == "ok" and _safe_cell(None) == ""


def test_html_report_content_and_mock_banner(db):
    html = to_html(scans(db))
    assert "Sample data" in html and "not from a real AWS account" in html
    assert "S3 bucket is publicly accessible" in html and "Resolved since the previous scan" in html
    assert "never runs" not in html and "does not run it" in html
    assert "<script" not in html  # self-contained, no JS, no external fetches
    assert "http://" not in html.replace("http://acs.amazonaws.com", "")


def test_html_escapes_hostile_resource_names(db):
    c = MockCollector("insecure")
    orig = c.collect_raw

    def hostile():
        raw = orig()
        raw["s3"]["buckets"][0]["Name"] = "<script>alert(1)</script>"
        return raw

    c.collect_raw = hostile
    html = to_html(run_scan(c, db))
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_write_reports_creates_all_formats(db, tmp_path):
    r = scans(db)
    paths = write_reports(r, tmp_path / "out")
    assert sorted(p.suffix for p in paths) == [".csv", ".html", ".json"]
    assert all(p.stat().st_size > 500 for p in paths)


def test_unknown_format_rejected(db):
    import pytest

    from cloudscan.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError):
        render(scans(db), "pdf")
