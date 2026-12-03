"""End-to-end mock scanning workflow, scan history and NEW / OPEN / RESOLVED tracking."""

import json

import pytest

from cloudscan.collectors import MockCollector
from cloudscan.models import FindingStatus
from cloudscan.scanner import run_scan


def test_first_scan_everything_is_new(db):
    r = run_scan(MockCollector("insecure"), db)
    s = r.scan
    assert s.source == "mock" and s.is_mock and s.scan_id == 1
    assert s.finding_count == 90 and s.new_count == 90 and s.open_count == 0 and s.resolved_count == 0
    assert s.previous_scan_id is None and s.rules_evaluated == 95 and s.resource_count == 49
    assert all(f.status == FindingStatus.NEW for f in r.findings)
    assert 0 <= s.posture_score < 30


def test_detects_the_deliberately_insecure_configuration(db):
    r = run_scan(MockCollector("insecure"), db)
    pairs = {(f.rule_id, f.resource_name) for f in r.findings}
    for expected in [("S3-001", "acme-customer-exports"), ("S3-001", "acme-public-assets"), ("IAM-005", "AWS account 123456789012"),
                     ("IAM-001", "ci-wildcard-policy"), ("NET-001", "web-sg"), ("NET-002", "windows-sg"), ("NET-003", "db-sg"),
                     ("NET-004", "debug-all"), ("LOG-001", "AWS account 123456789012")]:
        assert expected in pairs
    # the genuinely safe things are not flagged
    assert not any(f.resource_name == "acme-secure-data" for f in r.findings)
    assert not any(f.resource_name in ("carol.analyst", "app-internal") for f in r.findings if f.rule_id.startswith(("IAM-002", "IAM-003", "NET")))
    for f in r.findings:
        assert f.evidence and f.impact and f.remediation.steps and f.remediation.verification and f.source == "mock"
        assert f.remediation.automated is False


def test_rescan_marks_resolved_open_and_new(db):
    first = run_scan(MockCollector("insecure"), db)
    second = run_scan(MockCollector("partially_remediated"), db)
    s = second.scan
    assert s.previous_scan_id == first.scan.scan_id
    assert (s.new_count, s.open_count, s.resolved_count) == (11, 44, 46)
    assert s.new_count + s.open_count == s.finding_count
    resolved = {(r.rule_id, r.resource_name) for r in second.resolved}
    assert ("S3-001", "acme-customer-exports") in resolved      # public bucket fixed
    assert ("IAM-005", "AWS account 123456789012") in resolved  # root MFA enabled
    assert ("NET-001", "web-sg") in resolved                    # SSH restricted
    assert ("NET-004", "debug-all") in resolved                 # resource deleted
    reasons = {r.resource_name: r.reason for r in second.resolved if r.rule_id == "NET-004"}
    assert "no longer exists" in reasons["debug-all"]
    new = {(f.rule_id, f.resource_name) for f in second.findings if f.status == FindingStatus.NEW}
    assert ("S3-001", "acme-new-analytics") in new               # newly introduced mistake
    assert ("LOG-002", "AWS account 123456789012") in new        # surfaced after trail was started
    still_open = {(f.rule_id, f.resource_name) for f in second.findings if f.status == FindingStatus.OPEN}
    assert ("NET-003", "db-sg") in still_open and ("S3-001", "acme-public-assets") in still_open
    assert not (resolved & (new | still_open))


def test_first_seen_is_preserved_across_scans(db):
    run_scan(MockCollector("insecure"), db)
    second = run_scan(MockCollector("partially_remediated"), db)
    third = run_scan(MockCollector("partially_remediated"), db)
    old = next(f for f in third.findings if f.rule_id == "NET-003")
    assert old.first_seen_scan_id == 1
    fresh = next(f for f in third.findings if f.rule_id == "S3-001" and f.resource_name == "acme-new-analytics")
    assert fresh.first_seen_scan_id == second.scan.scan_id
    assert third.scan.new_count == 0 and third.scan.open_count == third.scan.finding_count and third.scan.resolved_count == 0


def test_hardened_dataset_is_clean_and_resolves_everything(db):
    run_scan(MockCollector("insecure"), db)
    clean = run_scan(MockCollector("hardened"), db)
    assert clean.scan.finding_count == 0 and clean.scan.posture_score == 100
    assert clean.scan.resolved_count == 90


def test_scan_roundtrips_through_sqlite(db):
    run_scan(MockCollector("insecure"), db)
    second = run_scan(MockCollector("partially_remediated"), db)
    loaded = db.get_scan(second.scan.scan_id)
    assert loaded.scan == second.scan
    assert [f.fingerprint for f in loaded.findings] == [f.fingerprint for f in second.findings]
    assert len(loaded.resolved) == 46 and len(loaded.resources) == 47
    assert [s.scan_id for s in db.list_scans()] == [2, 1]


def test_mock_and_live_histories_are_not_mixed(db, monkeypatch):
    run_scan(MockCollector("insecure"), db)
    other = MockCollector("insecure")
    other_raw = other.collect_raw

    def as_other_account():
        raw = other_raw()
        raw["account_id"] = "999988887777"
        return raw

    monkeypatch.setattr(other, "collect_raw", as_other_account)
    r = run_scan(other, db)
    assert r.scan.previous_scan_id is None and r.scan.new_count == r.scan.finding_count


def test_scan_without_db_is_stateless():
    r = run_scan(MockCollector("insecure"))
    assert r.scan.scan_id is None and r.scan.finding_count == 90


def test_collection_failure_gives_unverified_not_resolved(db):
    """If a service could not be read in the rescan, its old findings must not be reported as fixed."""
    run_scan(MockCollector("insecure"), db)
    c = MockCollector("insecure")
    orig = c.collect_raw

    def broken():
        raw = orig()
        raw["s3"] = {}
        raw["issues"] = [{"service": "S3", "operation": "ListBuckets", "kind": "permission_denied", "message": "AccessDenied"}]
        return raw

    c.collect_raw = broken
    r = run_scan(c, db)
    assert r.scan.unverified_count > 0
    assert not any(x.service == "S3" for x in r.resolved)
    assert {x.state for x in r.unverified} == {"UNVERIFIED"}
    assert r.scan.collection_issues


def test_dataset_file_with_custom_data(db, tmp_path):
    raw = json.loads(MockCollector("hardened").collect_raw.__self__._read_text())
    raw["ec2"]["security_groups"][0]["IpPermissions"].append(
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})
    p = tmp_path / "mine.json"
    p.write_text(json.dumps(raw))
    r = run_scan(MockCollector(path=p), db)
    assert [(f.rule_id) for f in r.findings] == ["NET-001"]
    assert r.scan.dataset == "mock:mine"


def test_bad_datasets_are_rejected(tmp_path):
    from cloudscan.exceptions import ConfigurationError, DatasetError

    with pytest.raises(DatasetError):
        MockCollector("nope").collect()
    with pytest.raises(ConfigurationError):
        MockCollector("../../etc/passwd")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(DatasetError):
        MockCollector(path=bad).collect()
    bad.write_text('{"no_account": 1}')
    with pytest.raises(DatasetError):
        MockCollector(path=bad).collect()
    with pytest.raises(DatasetError):
        MockCollector(path=tmp_path / "missing.json").collect()


def test_delete_scan_cascades(db):
    r = run_scan(MockCollector("insecure"), db)
    assert db.delete_scan(r.scan.scan_id) and db.get_scan(r.scan.scan_id) is None
    with db._conn() as c:
        assert c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_narrower_region_scope_does_not_fake_resolutions(db):
    """Security groups in a region that was not scanned this time are 'could not verify', never 'resolved'."""
    run_scan(MockCollector("insecure"), db)
    c = MockCollector("insecure")
    orig = c.collect_raw

    def other_region():
        raw = orig()
        raw["regions"] = ["eu-west-1"]
        raw["ec2"]["security_groups"] = []
        return raw

    c.collect_raw = other_region
    r = run_scan(c, db)
    assert not any(x.rule_id.startswith("NET") for x in r.resolved)
    net = [x for x in r.unverified if x.rule_id.startswith("NET")]
    assert net and all("not part of this scan" in x.reason for x in net)
