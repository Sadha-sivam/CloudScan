import io

from cloudscan.cli import main


def run(*argv):
    buf = io.StringIO()
    code = main(list(argv), out=buf)
    return code, buf.getvalue()


def test_scan_rescan_history_show_report(tmp_path):
    code, out = run("scan", "--mock", "--report-dir", str(tmp_path / "r"))
    assert code == 0 and "MOCK SCAN" in out and "90 findings" in out and out.count("Report written") == 3
    code, out = run("scan", "--dataset", "partially_remediated")
    assert code == 0 and "New 11   Still open 44   Reopened 0   Resolved 46" in out and "RESOLVED  S3-001" in out
    code, out = run("history")
    assert code == 0 and out.count("mock") == 2
    code, out = run("show", "1", "--min-severity", "critical")
    assert code == 0 and "90 findings" in out and "LOW" not in out.split("Resolved")[0].split("\n\n", 2)[-1]
    code, out = run("report", "2", "--format", "json", "--output-dir", str(tmp_path / "r2"))
    assert code == 0 and list((tmp_path / "r2").glob("*.json"))


def test_fail_on_threshold_exit_code():
    assert run("scan", "--fail-on", "critical")[0] == 2
    assert run("scan", "--dataset", "hardened", "--fail-on", "low")[0] == 0


def test_no_save_does_not_write_history():
    run("scan", "--no-save")
    assert "No scans stored" in run("history")[1]


def test_errors_are_clean_exit_1(capsys):
    assert run("scan", "--dataset", "nope")[0] == 1
    assert run("scan", "--dataset", "../x")[0] == 1
    assert run("scan", "--format", "pdf")[0] == 1
    assert run("show", "42")[0] == 1
    assert run("scan", "--aws", "--region", "bad region; ls")[0] == 1
    assert "Error:" in capsys.readouterr().err


def test_rules_explain_datasets():
    assert "96 rule(s)" in run("rules")[1]
    assert "8 rule(s)" in run("rules", "--service", "s3")[1]
    code, out = run("explain", "net-001")
    assert code == 0 and "SSH" in out and "does not run" not in out and "not run by CloudScan" in out
    assert run("explain", "zzz-999")[0] == 1
    assert run("datasets")[1].split() == ["hardened", "insecure", "partially_remediated"]


def test_aws_without_credentials_fails_cleanly(monkeypatch, tmp_path):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    code, _ = run("scan", "--aws", "--region", "us-east-1", "--no-save")
    assert code == 1
