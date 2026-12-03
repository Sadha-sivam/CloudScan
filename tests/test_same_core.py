"""CLI, API and dashboard must all go through the same scanner and give identical results."""

import io
import json
import re
from importlib import resources

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

APP = str(resources.files('cloudscan.dashboard') / 'app.py')

from cloudscan.api import create_app
from cloudscan.cli import main
from cloudscan.config import ScannerConfig
from cloudscan.storage import Database


def fingerprints(db_path, scan_id):
    return sorted(f.fingerprint for f in Database(db_path).findings_for(scan_id))


def test_cli_api_dashboard_produce_identical_findings(tmp_path, monkeypatch):
    out = io.StringIO()
    main(["--db", str(tmp_path / "cli.db"), "scan", "--dataset", "insecure"], out=out)
    cli_fps = fingerprints(tmp_path / "cli.db", 1)

    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "api.db"))
    api = TestClient(create_app(ScannerConfig.from_env()))
    body = api.post("/scans", json={"source": "mock", "dataset": "insecure"}).json()
    api_fps = sorted(f["fingerprint"] for f in body["findings"])

    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "ui.db"))
    at = AppTest.from_file(APP, default_timeout=60).run()
    [b for b in at.sidebar.button if b.label == "Run scan"][0].click()
    at.run()
    assert not at.exception
    ui_fps = fingerprints(tmp_path / "ui.db", 1)

    assert len(cli_fps) == 90 and cli_fps == api_fps == ui_fps


def test_history_written_by_cli_is_visible_to_api_and_dashboard(tmp_path, monkeypatch):
    db = tmp_path / "shared.db"
    main(["--db", str(db), "scan", "--dataset", "insecure"], out=io.StringIO())
    main(["--db", str(db), "scan", "--dataset", "partially_remediated"], out=io.StringIO())
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(db))
    api = TestClient(create_app(ScannerConfig.from_env()))
    assert [s["scan_id"] for s in api.get("/scans").json()] == [2, 1]
    assert api.get("/scans/2").json()["scan"]["resolved_count"] == 46
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    cards = {}
    for md in at.markdown:
        for v, label in re.findall(r'<div class="v">([^<]*)</div><div class="l">([^<]*)</div>', md.value):
            cards[label] = v
    assert cards["Resolved"] == "46"
    assert cards["Total findings"] == "55"
    assert cards["New"] == "11" and cards["Still open"] == "44"


def test_report_formats_agree_across_interfaces(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "r.db"))
    main(["scan", "--dataset", "insecure", "--report-dir", str(tmp_path / "rep"), "--format", "json"], out=io.StringIO())
    cli_json = json.loads(next((tmp_path / "rep").glob("*.json")).read_text())
    api = TestClient(create_app(ScannerConfig.from_env()))
    api_json = api.get("/scans/1/report", params={"format": "json"}).json()
    assert [f["fingerprint"] for f in cli_json["findings"]] == [f["fingerprint"] for f in api_json["findings"]]
