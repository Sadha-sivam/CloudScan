"""Regression tests for the lifecycle defects found in the audit (each was reproduced against v1 first)."""
import copy

import pytest

from cloudscan.collectors.base import BaseCollector
from cloudscan.rules import RuleEngine
from cloudscan.rules.config import RuleConfig
from cloudscan.scanner import run_scan
from cloudscan.storage import Database

PUB = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::pubb/*"}]}
ALL_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


class Raw(BaseCollector):
    source = "mock"

    def __init__(self, raw):
        self.raw = raw

    def describe(self):
        return "mock:probe"

    def collect_raw(self):
        r = copy.deepcopy(self.raw)
        r.setdefault("issues", [])
        r.setdefault("regions", ["us-east-1"])
        return r


def bucket(name="pubb", **kw):
    b = {"Name": name, "Region": "us-east-1", "PublicAccessBlock": None, "Policy": PUB, "PolicyStatus": {"IsPublic": True}, "Acl": {"Grants": []}}
    b.update(kw)
    return b


def acct(buckets, account_pab=None, **extra):
    return {"account_id": "111122223333", "s3": {"account_public_access_block": account_pab, "buckets": buckets}, **extra}


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "t.db")


def s3_001(r):
    return [f for f in r.findings if f.rule_id == "S3-001"]


def test_account_level_block_public_access_neutralises_public_policy():  # D4
    r = run_scan(Raw(acct([bucket()], ALL_ON)))
    assert s3_001(r) == []


def test_unverified_finding_keeps_lineage_and_is_not_new_again(db):  # D1
    r1 = run_scan(Raw(acct([bucket()])), db)
    first_seen = s3_001(r1)[0].first_seen_at
    denied = acct([])
    denied["s3"] = {}
    denied["issues"] = [{"service": "s3", "operation": "ListBuckets", "kind": "permission_denied", "message": "AccessDenied"}]
    r2 = run_scan(Raw(denied), db)
    assert not r2.resolved and r2.scan.unverified_count >= 1 and r2.scan.partial
    r3 = run_scan(Raw(acct([bucket()])), db)  # access restored, still public
    f = s3_001(r3)[0]
    assert f.status.value == "OPEN" and f.first_seen_at == first_seen and f.first_seen_scan_id == 1


def test_fix_after_unverified_is_reported_resolved(db):  # D1b
    run_scan(Raw(acct([bucket()])), db)
    denied = acct([])
    denied["s3"] = {}
    denied["issues"] = [{"service": "s3", "operation": "ListBuckets", "kind": "error", "message": "boom"}]
    run_scan(Raw(denied), db)
    fixed = acct([bucket(Policy=None, PolicyStatus=None)])
    r3 = run_scan(Raw(fixed), db)
    assert any(x.rule_id == "S3-001" and x.state == "RESOLVED" for x in r3.resolved)


def test_failed_s3control_read_blocks_s3_findings_not_resolves_them(db):  # D2
    run_scan(Raw(acct([bucket(PublicAccessBlock=None, Policy=None, PolicyStatus=None)])), db)
    again = acct([])
    again["s3"] = {"buckets": []}  # bucket list empty AND the account PAB read failed
    again["issues"] = [{"service": "s3control", "operation": "GetPublicAccessBlock", "kind": "permission_denied", "message": "denied"}]
    r = run_scan(Raw(again), db)
    assert not any(x.rule_id == "S3-002" for x in r.resolved)
    assert any(x.rule_id == "S3-002" for x in r.unverified)


def test_unknown_account_pab_does_not_raise_s3_002():  # D3
    raw = acct([bucket(Policy=None, PolicyStatus=None)])
    del raw["s3"]["account_public_access_block"]
    raw["issues"] = [{"service": "s3control", "operation": "GetPublicAccessBlock", "kind": "permission_denied", "message": "denied"}]
    r = run_scan(Raw(raw))
    assert not [f for f in r.findings if f.rule_id == "S3-002"]


def test_per_bucket_failure_only_blocks_that_bucket(db):
    run_scan(Raw(acct([bucket("a", Policy=None, PolicyStatus=None, Encryption=None), bucket("b", Policy=None, PolicyStatus=None, Encryption=None)])), db)
    raw = acct([bucket("a", Policy=None, PolicyStatus=None, Encryption=None), bucket("b", Policy=None, PolicyStatus=None)])  # b: encryption unknown
    raw["issues"] = [{"service": "s3", "operation": "GetBucketEncryption", "kind": "permission_denied", "message": "x", "resource": "b", "scope": "resource"}]
    r = run_scan(Raw(raw), db)
    s3_003 = [f for f in r.findings if f.rule_id == "S3-003"]
    assert [f.resource_name for f in s3_003] == ["a"]  # still open
    assert [x.resource_name for x in r.unverified if x.rule_id == "S3-003"] == ["b"]
    assert not [x for x in r.resolved if x.rule_id == "S3-003"]


def test_regional_failure_blocks_only_that_region(db):
    def sgs(*regions):
        return [{"GroupId": f"sg-{i}", "GroupName": "w", "Region": rg, "VpcId": "v", "InUse": True,
                 "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]} for i, rg in enumerate(regions)]
    base = {"account_id": "111122223333", "regions": ["us-east-1", "eu-west-1"], "ec2": {"security_groups": sgs("us-east-1", "eu-west-1")}}
    run_scan(Raw(base), db)
    raw = copy.deepcopy(base)
    raw["ec2"]["security_groups"] = sgs("us-east-1")
    raw["ec2"]["security_groups"][0]["IpPermissions"] = []  # fixed in us-east-1
    raw["issues"] = [{"service": "ec2", "operation": "DescribeSecurityGroups", "kind": "error", "message": "x", "region": "eu-west-1", "scope": "region"}]
    r = run_scan(Raw(raw), db)
    assert [x.region for x in r.resolved if x.rule_id == "NET-001"] == ["us-east-1"]
    assert [x.region for x in r.unverified if x.rule_id == "NET-001"] == ["eu-west-1"]


def test_narrower_region_scan_marks_other_regions_unverified(db):
    raw = {"account_id": "111122223333", "regions": ["us-east-1", "eu-west-1"], "ec2": {"security_groups": [
        {"GroupId": "sg-9", "GroupName": "w", "Region": "eu-west-1", "VpcId": "v", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}}
    run_scan(Raw(raw), db)
    narrow = {"account_id": "111122223333", "regions": ["us-east-1"], "ec2": {"security_groups": []}}
    r = run_scan(Raw(narrow), db)
    assert not r.resolved and any(x.rule_id == "NET-001" for x in r.unverified)


def test_disabled_rule_leaves_findings_unverified_not_resolved(db):
    run_scan(Raw(acct([bucket()])), db)
    eng = RuleEngine(config=RuleConfig(disabled_rules=["S3-001"]))
    r = run_scan(Raw(acct([bucket()])), db, engine=eng)
    assert not r.resolved and any(x.rule_id == "S3-001" for x in r.unverified)


def test_exclusion_suppresses_and_is_never_counted_as_resolved(db):
    run_scan(Raw(acct([bucket()])), db)
    cfg = RuleConfig.model_validate({"exclusions": [{"rule_id": "S3-001", "resource_name": "pubb", "reason": "intentional public website bucket"}]})
    r = run_scan(Raw(acct([bucket()])), db, engine=RuleEngine(config=cfg))
    assert not s3_001(r) and r.scan.suppressed_count == 1 and not any(x.rule_id == "S3-001" for x in r.resolved + r.unverified)
    r2 = run_scan(Raw(acct([bucket()])), db)  # exclusion removed: finding returns as still open, not new
    assert s3_001(r2)[0].status.value == "OPEN"


def test_expired_exclusion_does_not_apply():
    cfg = RuleConfig.model_validate({"exclusions": [{"rule_id": "S3-001", "resource_name": "pubb", "reason": "temporary exception", "expires": "2020-01-01"}]})
    assert s3_001(run_scan(Raw(acct([bucket()])), engine=RuleEngine(config=cfg)))


def test_exclusion_requires_a_reason_and_a_selector():
    with pytest.raises(ValueError):
        RuleConfig.model_validate({"exclusions": [{"rule_id": "S3-001", "resource_name": "x", "reason": ""}]})
    cfg = RuleConfig.model_validate({"exclusions": [{"reason": "matches nothing specific"}]})
    assert not s3_001(run_scan(Raw(acct([bucket()])), engine=RuleEngine(config=cfg))) == []  # bare exclusion hides nothing


def test_resolved_then_reopened_keeps_original_first_seen(db):
    r1 = run_scan(Raw(acct([bucket()])), db)
    fs = s3_001(r1)[0].first_seen_at
    run_scan(Raw(acct([bucket(Policy=None, PolicyStatus=None)])), db)
    r3 = run_scan(Raw(acct([bucket()])), db)
    f = s3_001(r3)[0]
    assert f.status.value == "REOPENED" and f.first_seen_at == fs and f.reopened_count == 1 and r3.scan.reopened_count == 1


def test_v1_database_is_migrated_without_losing_state(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    db = Database(p)
    run_scan(Raw(acct([bucket()])), db)
    with sqlite3.connect(p) as c:
        c.execute("DELETE FROM finding_state")  # simulate a v1 database that has scans but no state table content
    r = run_scan(Raw(acct([bucket()])), Database(p))
    assert s3_001(r)[0].status.value == "OPEN"
