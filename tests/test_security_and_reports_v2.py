import io
import json
import time

import pytest
from fastapi.testclient import TestClient

from cloudscan.api import create_app
from cloudscan.cli import main
from cloudscan.collectors import MockCollector
from cloudscan.compare import compare_scans, render_comparison_html, render_executive_html
from cloudscan.config import ScannerConfig
from cloudscan.exceptions import ConfigurationError
from cloudscan.scanner import run_scan
from cloudscan.storage import Database
from tests.test_lifecycle_v2 import Raw


def cfg(tmp_path, **env):
    return ScannerConfig.from_env({"CLOUDSCAN_DB_PATH": str(tmp_path / "t.db"), **env})


# ---------------------------------------------------------------- access controls
def test_api_key_must_be_long_enough(tmp_path):
    with pytest.raises(ConfigurationError):
        cfg(tmp_path, CLOUDSCAN_API_KEY="short")


def test_account_id_config_is_validated(tmp_path):
    with pytest.raises(ConfigurationError):
        cfg(tmp_path, CLOUDSCAN_EXPECT_ACCOUNT_ID="abc")


@pytest.mark.parametrize("cmd", ["api", "dashboard"])
def test_refuses_non_loopback_bind_without_authentication(cmd, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("CLOUDSCAN_API_KEY", raising=False)
    assert main([cmd, "--host", "0.0.0.0"]) != 0
    assert "Refusing to bind" in capsys.readouterr().err


def test_dashboard_never_binds_publicly_even_with_api_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("CLOUDSCAN_API_KEY", "x" * 24)
    assert main(["dashboard", "--host", "0.0.0.0"]) != 0


def test_concurrent_scan_is_rejected_with_409(tmp_path):
    from cloudscan import api
    client = TestClient(create_app(cfg(tmp_path)))
    assert api._scan_lock.acquire(blocking=False)
    try:
        assert client.post("/scans", json={"source": "mock", "dataset": "insecure"}).status_code == 409
    finally:
        api._scan_lock.release()
    assert client.post("/scans", json={"source": "mock", "dataset": "insecure"}).status_code == 201


def test_live_scan_over_api_requires_key_and_validates_account(tmp_path):
    client = TestClient(create_app(cfg(tmp_path)))
    assert client.post("/scans", json={"source": "aws"}).status_code == 403
    assert client.post("/scans", json={"source": "mock", "expected_account_id": "12"}).status_code == 422


def test_cli_scan_with_rule_config_applies_exclusion(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "t.db"))
    rc = tmp_path / "rc.json"
    rc.write_text(json.dumps({"disabled_rules": ["S3-006"], "exclusions": [{"rule_id": "S3-001", "resource_name": "acme-public-assets", "reason": "intended public website"}]}))
    out = io.StringIO()
    assert main(["scan", "--mock", "--rule-config", str(rc), "--report-dir", str(tmp_path / "r"), "--format", "json"], out=out) == 0
    data = json.loads(next((tmp_path / "r").glob("*.json")).read_text())
    ids = {(f["rule_id"], f["resource_name"]) for f in data["findings"]}
    assert ("S3-001", "acme-public-assets") not in ids and not any(r == "S3-006" for r, _ in ids)
    assert data["scan"]["suppressed_count"] == 1


def test_invalid_rule_config_is_rejected(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "t.db"))
    bad = tmp_path / "bad.json"
    bad.write_text('{"exclusions": [{"rule_id": "S3-001", "resource_name": "x", "reason": ""}]}')
    assert main(["scan", "--mock", "--rule-config", str(bad)]) != 0


# ---------------------------------------------------------------- comparison / executive reports
def test_comparison_separates_resolved_from_unable_to_verify(tmp_path):
    db = Database(tmp_path / "c.db")
    a = run_scan(MockCollector("insecure"), db)
    b = run_scan(MockCollector("partially_remediated"), db)
    c = compare_scans(a, b)
    assert len(c["new"]) == b.scan.new_count and len(c["resolved"]) == b.scan.resolved_count and c["score_delta"] > 0
    html_doc = render_comparison_html(c)
    assert "<script" not in html_doc.lower() and "Unable to verify" in html_doc


def test_executive_summary_escapes_untrusted_values(tmp_path):
    raw = {"account_id": "111122223333", "s3": {"account_public_access_block": None, "buckets": [{"Name": "<img src=x onerror=alert(1)>", "Region": "us-east-1", "PublicAccessBlock": None,
           "Policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}, "PolicyStatus": {"IsPublic": True}}]}}
    page = render_executive_html(run_scan(Raw(raw)))
    assert "<img src=x" not in page and "&lt;img" in page


def test_executive_and_compare_endpoints(tmp_path):
    client = TestClient(create_app(cfg(tmp_path)))
    client.post("/scans", json={"dataset": "insecure"})
    client.post("/scans", json={"dataset": "partially_remediated"})
    assert client.get("/compare", params={"base": 1, "target": 2}).json()["score_delta"] > 0
    r = client.get("/scans/2/executive")
    assert r.status_code == 200 and "default-src 'none'" in r.headers["content-security-policy"]


# ---------------------------------------------------------------- performance with large mock datasets
def _big(nb, nsg, nu):
    return {"account_id": "111122223333", "regions": ["us-east-1"],
            "s3": {"account_public_access_block": None, "buckets": [{"Name": f"b{i}", "Region": "us-east-1", "PublicAccessBlock": None, "Acl": {"Grants": []}, "Policy": None,
                                                                   "PolicyStatus": None, "Versioning": {}, "Logging": None, "Encryption": None} for i in range(nb)]},
            "ec2": {"security_groups": [{"GroupId": f"sg-{i:08x}", "GroupName": f"g{i}", "VpcId": "v", "Region": "us-east-1", "InUse": True,
                                         "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]} for i in range(nsg)],
                    "volumes": [{"VolumeId": f"vol-{i}", "Region": "us-east-1", "Encrypted": False, "State": "available"} for i in range(nsg)]},
            "iam": {"users": [{"UserName": f"u{i}", "Arn": f"arn:aws:iam::111122223333:user/u{i}", "HasLoginProfile": True, "MfaDevices": [], "AccessKeys": []} for i in range(nu)], "policies": []}}


def test_performance_scales_roughly_linearly_with_large_datasets(tmp_path):
    def timed(n):
        t = time.perf_counter()
        r = run_scan(Raw(_big(n, 2 * n, n // 5)), Database(tmp_path / f"p{n}.db"))
        return time.perf_counter() - t, r
    t1, r1 = timed(1000)
    t2, r2 = timed(5000)
    assert r2.scan.resource_count > 15000 and r2.scan.finding_count > 20000
    assert t2 < 60, f"5000-bucket scan took {t2:.1f}s"
    assert t2 / max(t1, 0.05) < 12, f"super-linear growth: {t1:.2f}s -> {t2:.2f}s for 5x data"
    again = run_scan(Raw(_big(5000, 10000, 1000)), Database(tmp_path / "p5000.db"))
    assert again.scan.new_count == 0 and again.scan.open_count == r2.scan.finding_count  # rescan stable at scale
