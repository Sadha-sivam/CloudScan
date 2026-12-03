import pytest
from fastapi.testclient import TestClient

from cloudscan.api import create_app
from cloudscan.config import ScannerConfig


@pytest.fixture
def client():
    return TestClient(create_app(ScannerConfig.from_env()))


def test_health_and_listing(client):
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/datasets").json() == ["hardened", "insecure", "partially_remediated"]
    assert len(client.get("/rules").json()) == 96
    assert len(client.get("/rules", params={"service": "S3"}).json()) == 8


def test_full_workflow_over_api(client):
    r1 = client.post("/scans", json={"source": "mock", "dataset": "insecure"})
    assert r1.status_code == 201 and r1.json()["scan"]["finding_count"] == 90
    r2 = client.post("/scans", json={"source": "mock", "dataset": "partially_remediated"})
    s = r2.json()["scan"]
    assert (s["new_count"], s["open_count"], s["resolved_count"]) == (11, 44, 46)
    assert len(r2.json()["resolved"]) == 46
    assert [x["scan_id"] for x in client.get("/scans").json()] == [2, 1]
    crit = client.get("/scans/2/findings", params={"severity": "critical", "status": "NEW"}).json()
    assert crit and all(f["severity"] == "CRITICAL" and f["status"] == "NEW" for f in crit)
    for fmt, ctype in (("json", "application/json"), ("csv", "text/csv"), ("html", "text/html")):
        rep = client.get("/scans/2/report", params={"format": fmt})
        assert rep.status_code == 200 and rep.headers["content-type"].startswith(ctype) and rep.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in client.get("/scans/2/report", params={"format": "html"}).headers["content-security-policy"]


def test_errors(client):
    assert client.get("/scans/99").status_code == 404
    assert client.post("/scans", json={"source": "mock", "dataset": "nope"}).status_code == 404
    assert client.post("/scans", json={"source": "mock", "dataset": "../../etc/passwd"}).status_code == 422
    assert client.post("/scans", json={"source": "aws", "regions": ["x; drop"]}).status_code == 422
    assert client.get("/scans/1/findings", params={"severity": "bogus"}).status_code in (404, 422)
    assert client.get("/scans", params={"limit": 0}).status_code == 422


def test_live_scans_refused_without_api_key(client):
    r = client.post("/scans", json={"source": "aws"})
    assert r.status_code == 403 and "CLOUDSCAN_API_KEY" in r.json()["detail"]


def test_api_key_enforced(monkeypatch):
    monkeypatch.setenv("CLOUDSCAN_API_KEY", "s3cret-key-value")
    c = TestClient(create_app(ScannerConfig.from_env()))
    assert c.get("/health").status_code == 200
    assert c.get("/scans").status_code == 401
    assert c.get("/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.get("/scans", headers={"X-API-Key": "s3cret-key-value"}).status_code == 200
    assert c.post("/scans", json={"source": "mock"}).status_code == 401


def test_scan_request_rejects_unknown_fields(tmp_path, monkeypatch):
    """Regression: unknown body fields used to be silently ignored and a scan still ran."""
    from fastapi.testclient import TestClient

    from cloudscan.api import create_app
    from cloudscan.config import ScannerConfig

    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "x.db"))
    client = TestClient(create_app(ScannerConfig.from_env()))
    r = client.post("/scans", json={"source": "mock", "dataset": "insecure", "foo": 1})
    assert r.status_code == 422
    assert client.get("/scans").json() == []
