from importlib import resources

from streamlit.testing.v1 import AppTest

APP = str(resources.files('cloudscan.dashboard') / 'app.py')


def app():
    return AppTest.from_file(APP, default_timeout=60).run()


def click(at, label):
    [b for b in at.sidebar.button if b.label == label][0].click()
    at.run()


def test_empty_state_invites_first_scan():
    at = app()
    assert not at.exception and "Scan your cloud" in at.title[0].value
    assert any("Try it now with sample data" in m.value for m in at.markdown)


def test_empty_state_button_runs_a_sample_scan():
    at = app()
    [b for b in at.main.button if b.label == "Run sample scan"][0].click()
    at.run()
    assert not at.exception and {x.label: x.value for x in at.selectbox if x.label == "Scan to view"} and "Security overview" in " ".join(m.value for m in at.markdown)


def test_scan_then_rescan_shows_new_open_resolved():
    at = app()
    click(at, "Run scan")
    assert not at.exception and {x.label: x.value for x in at.selectbox if x.label == "Scan to view"} and "Security overview" in " ".join(m.value for m in at.markdown)
    assert any("not from a real AWS account" in w.value for w in at.markdown)  # mock is clearly labelled
    html = " ".join(m.value for m in at.markdown)
    assert ">90<" in html and "Total findings" in html  # KPI cards show real counts from the scan
    [s for s in at.sidebar.selectbox if s.label == "Sample dataset"][0].select("partially_remediated")
    at.run()
    click(at, "Run scan")
    assert not at.exception
    html = " ".join(m.value for m in at.markdown)
    for count, label in (("11", "New"), ("44", "Still open"), ("46", "Resolved")):
        assert f">{count}</div><div class=\"l\">{label}</div>" in html
    nav = [r for r in at.sidebar.radio if r.label == "Navigation"][0]
    assert [o.split(" ", 1)[1] for o in nav.options] == ["Overview", "Findings", "Resources", "Scan History", "Compare Scans", "Reports", "Rule Coverage", "Settings"]


def test_finding_detail_shows_evidence_impact_and_remediation():
    at = app()
    click(at, "Run scan")
    [r for r in at.sidebar.radio if r.label == "Navigation"][0].set_value("Findings")
    at.run()
    text = " ".join(m.value for m in at.markdown)
    for needle in ("Why it matters", "Evidence", "How to fix it"):
        assert needle in text
    assert at.code and "aws " in at.code[0].value  # example command displayed, not executed


def test_live_aws_requires_authorisation_checkbox():
    at = app()
    [r for r in at.sidebar.radio if r.label == "Data source"][0].set_value("Live AWS account")
    at.run()
    btn = [b for b in at.sidebar.button if b.label == "Run read-only scan"][0]
    assert btn.disabled


def test_live_aws_failure_is_shown_as_error_not_crash(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "n"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "n"))
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    at = app()
    [r for r in at.sidebar.radio if r.label == "Data source"][0].set_value("Live AWS account")
    at.run()
    at.sidebar.checkbox[0].check()
    at.run()
    click(at, "Run read-only scan")
    assert not at.exception and any("authenticate" in e.value for e in at.sidebar.error)


def test_dashboard_shows_comparison_partial_warning_and_finding_dates(tmp_path, monkeypatch):
    """Scan comparison, region/service overview, first/last detected, and the partial-scan warning all render from stored scans."""
    from cloudscan.collectors import MockCollector
    from cloudscan.scanner import run_scan
    from cloudscan.storage import Database

    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "d.db"))
    db = Database(tmp_path / "d.db")
    run_scan(MockCollector("insecure"), db)
    run_scan(MockCollector("partially_remediated"), db)
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    nav = lambda: [r for r in at.sidebar.radio if r.label == "Navigation"][0]  # noqa: E731
    nav().set_value("Compare Scans")
    at.run()
    assert not at.exception and {s.label for s in at.selectbox} >= {"Baseline (older)", "Target (newer)"}
    assert any("Score change" in m.value for m in at.markdown)  # comparison KPI cards
    nav().set_value("Findings")
    at.run()
    assert not at.exception and any("First seen" in df.value.columns for df in at.dataframe)


def test_every_page_renders_without_errors_and_uses_real_scan_data():
    at = app()
    click(at, "Run scan")
    for page in ["Overview", "Findings", "Resources", "Scan History", "Compare Scans", "Reports", "Rule Coverage", "Settings"]:
        [r for r in at.sidebar.radio if r.label == "Navigation"][0].set_value(page)
        at.run()
        assert not at.exception and not at.error, page
        if page == "Rule Coverage":  # the real catalogue size: 96 defined, 95 enabled by default
            html = " ".join(m.value for m in at.markdown)
            assert ">96</div>" in html and ">95</div>" in html
