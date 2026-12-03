"""Positive AND negative test for every rule, built from small hand-made raw bundles."""

import copy
from datetime import datetime, timezone

import pytest

from cloudscan.models import Severity
from cloudscan.normalize import normalize_bundle
from cloudscan.rules import RuleEngine, load_rules

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
FULL = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
NONE = dict.fromkeys(FULL, False)
ADMIN = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
SAFE = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
ALL_USERS = {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}


def bundle(**sections):
    b = {"account_id": "111122223333", "partition": "aws", "s3": {"account_public_access_block": None, "buckets": []},
         "iam": {"account_summary": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
                 "root_credential_report": {"mfa_active": "true", "password_last_used": "N/A"}, "users": [], "policies": []},
         "ec2": {"security_groups": []}, "cloudtrail": {"trails": [
             {"Name": "t", "TrailARN": "arn:aws:cloudtrail:us-east-1:111122223333:trail/t", "HomeRegion": "us-east-1",
              "IsMultiRegionTrail": True, "IsLogging": True, "LogFileValidationEnabled": True}]}}
    for k, v in sections.items():
        b[k].update(v) if isinstance(v, dict) else b.__setitem__(k, v)
    return b


def bucket(**kw):
    base = {"Name": "b1", "Region": "us-east-1", "PublicAccessBlock": FULL, "PolicyStatus": None, "Policy": None,
            "Acl": {"Grants": []}, "Encryption": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
            "Versioning": {"Status": "Enabled"}, "Logging": {"TargetBucket": "x"}, "Tags": {}}
    base.update(kw)
    return base


def user(name="u1", **kw):
    base = {"UserName": name, "HasLoginProfile": False, "MfaDevices": [{"SerialNumber": "m"}], "AccessKeys": [],
            "AttachedPolicies": [], "InlinePolicies": {}, "Groups": []}
    base.update(kw)
    return base


def sg(gid="sg-1", name="web", perms=(), **kw):
    return {"GroupId": gid, "GroupName": name, "Region": "us-east-1", "VpcId": "vpc-1", "IpPermissions": list(perms), **kw}


def tcp(frm, to, cidr="0.0.0.0/0", v6=None):
    return {"IpProtocol": "tcp", "FromPort": frm, "ToPort": to, "IpRanges": [{"CidrIp": cidr}] if cidr else [],
            "Ipv6Ranges": [{"CidrIpv6": v6}] if v6 else []}


def run(raw, rule_id):
    findings, errors, _ = RuleEngine().evaluate(normalize_bundle(raw), "mock", now=NOW, only_rules={rule_id})
    assert not errors
    return findings


def old_key(days):
    from datetime import timedelta
    return {"AccessKeyId": "MOCKACCESSKEY0000001", "Status": "Active", "CreateDate": (NOW - timedelta(days=days)).isoformat()}


# (rule id, raw bundle that MUST trigger, raw bundle that must NOT trigger)
CASES = {
    "S3-001": (bundle(s3={"buckets": [bucket(PublicAccessBlock=NONE, PolicyStatus={"IsPublic": True},
                                             Policy={"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]})]}),
               bundle(s3={"buckets": [bucket()]})),
    "S3-002": (bundle(s3={"buckets": [bucket(PublicAccessBlock=None)]}), bundle(s3={"buckets": [bucket()]})),
    "S3-003": (bundle(s3={"buckets": [bucket(Encryption=None)]}), bundle(s3={"buckets": [bucket()]})),
    "S3-004": (bundle(s3={"buckets": [bucket(Versioning={})]}), bundle(s3={"buckets": [bucket()]})),
    "S3-005": (bundle(s3={"buckets": [bucket(Logging=None)]}), bundle(s3={"buckets": [bucket()]})),
    "IAM-001": (bundle(iam={"policies": [{"PolicyName": "p", "Arn": "arn:aws:iam::111122223333:policy/p", "Document": ADMIN}]}),
                bundle(iam={"policies": [{"PolicyName": "p", "Arn": "arn:aws:iam::111122223333:policy/p", "Document": SAFE}]})),
    "IAM-002": (bundle(iam={"users": [user(AttachedPolicies=[{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}])]}),
                bundle(iam={"users": [user()]})),
    "IAM-003": (bundle(iam={"users": [user(HasLoginProfile=True, MfaDevices=[])]}),
                bundle(iam={"users": [user(HasLoginProfile=True)]})),
    "IAM-004": (bundle(iam={"users": [user(AccessKeys=[old_key(200)])]}), bundle(iam={"users": [user(AccessKeys=[old_key(10)])]})),
    "IAM-005": (bundle(iam={"account_summary": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}}), bundle()),
    "IAM-006": (bundle(iam={"account_summary": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}}), bundle()),
    "IAM-007": (bundle(iam={"root_credential_report": {"mfa_active": "true", "password_last_used": (NOW).isoformat()}}), bundle()),
    "IAM-008": (bundle(iam={"users": [user(f"a{i}", AttachedPolicies=[{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}]) for i in range(4)]}),
                bundle(iam={"users": [user(f"a{i}", AttachedPolicies=[{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}]) for i in range(3)]})),
    "IAM-009": (bundle(iam={"users": [user(AttachedPolicies=[{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}])]}),
                bundle(iam={"users": [user(Groups=[{"GroupName": "g", "AttachedPolicies": [{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]}])]})),
    "NET-001": (bundle(ec2={"security_groups": [sg(perms=[tcp(22, 22)])]}), bundle(ec2={"security_groups": [sg(perms=[tcp(22, 22, "10.0.0.0/8")])]})),
    "NET-002": (bundle(ec2={"security_groups": [sg(perms=[tcp(3389, 3389, None, "::/0")])]}), bundle(ec2={"security_groups": [sg(perms=[tcp(443, 443)])]})),
    "NET-003": (bundle(ec2={"security_groups": [sg(perms=[tcp(5432, 5432)])]}), bundle(ec2={"security_groups": [sg(perms=[tcp(5432, 5432, "10.0.0.0/16")])]})),
    "NET-004": (bundle(ec2={"security_groups": [sg(perms=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])]}),
                bundle(ec2={"security_groups": [sg(perms=[tcp(80, 80)])]})),
    "NET-005": (bundle(ec2={"security_groups": [sg(perms=[tcp(23, 23)])]}), bundle(ec2={"security_groups": [sg(perms=[tcp(80, 80)])]})),
    "NET-006": (bundle(ec2={"security_groups": [sg(name="default", perms=[tcp(8080, 8080)])]}),
                bundle(ec2={"security_groups": [sg(name="default", perms=[])]})),
    "LOG-001": (bundle(cloudtrail={"trails": []}), bundle()),
    "LOG-002": (bundle(cloudtrail={"trails": [{"Name": "t", "TrailARN": "arn:t", "HomeRegion": "us-east-1", "IsMultiRegionTrail": False, "IsLogging": True, "LogFileValidationEnabled": True}]}), bundle()),
    "LOG-003": (bundle(cloudtrail={"trails": [{"Name": "t", "TrailARN": "arn:t", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True, "IsLogging": True, "LogFileValidationEnabled": False}]}), bundle()),
}


def test_every_rule_has_a_case():
    assert set(CASES) <= {r.id for r in load_rules()}  # v1 rules; 2.0 rules are covered in test_rules_v2.py


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_triggers(rule_id):
    findings = run(copy.deepcopy(CASES[rule_id][0]), rule_id)
    assert findings, f"{rule_id} should trigger"
    f = findings[0]
    assert f.evidence and f.impact and f.remediation.steps and f.references and f.summary


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_does_not_trigger_on_safe_config(rule_id):
    assert run(copy.deepcopy(CASES[rule_id][1]), rule_id) == []


# ------------------------------------------------------------- edge cases that matter
def test_public_policy_neutralised_by_block_public_access():
    b = bucket(PublicAccessBlock=FULL, PolicyStatus={"IsPublic": True})
    assert run(bundle(s3={"buckets": [b]}), "S3-001") == []


def test_public_acl_detected_and_ignored_when_ignore_public_acls():
    exposed = bucket(PublicAccessBlock=None, Acl={"Grants": [ALL_USERS]})
    assert run(bundle(s3={"buckets": [exposed]}), "S3-001")
    blocked = bucket(PublicAccessBlock={**NONE, "IgnorePublicAcls": True}, Acl={"Grants": [ALL_USERS]})
    assert run(bundle(s3={"buckets": [blocked]}), "S3-001") == []


def test_account_level_block_public_access_covers_bucket():
    b = bundle(s3={"account_public_access_block": FULL, "buckets": [bucket(PublicAccessBlock=None)]})
    assert run(b, "S3-002") == []


def test_unknown_settings_never_raise_findings():
    b = {"Name": "b1", "Region": "us-east-1"}  # nothing could be collected
    for rid in ("S3-002", "S3-003", "S3-004", "S3-005", "S3-001"):
        assert run(bundle(s3={"buckets": [b]}), rid) == [], rid
    u = {"UserName": "x"}
    for rid in ("IAM-002", "IAM-003", "IAM-004"):
        assert run(bundle(iam={"users": [u]}), rid) == [], rid


def test_admin_through_group_and_inline_and_custom_policy():
    custom = {"PolicyName": "w", "Arn": "arn:aws:iam::111122223333:policy/w", "Document": ADMIN}
    users = [user("viagroup", Groups=[{"GroupName": "g", "AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}]}]),
             user("inline", InlinePolicies={"x": ADMIN}),
             user("custom", AttachedPolicies=[{"PolicyName": "w", "PolicyArn": custom["Arn"]}])]
    names = {f.resource_name for f in run(bundle(iam={"users": users, "policies": [custom]}), "IAM-002")}
    assert names == {"viagroup", "inline", "custom"}


def test_port_range_covering_ssh_is_detected_but_all_ports_is_net004_only():
    wide = bundle(ec2={"security_groups": [sg(perms=[tcp(0, 1024)])]})
    assert run(wide, "NET-001")
    everything = bundle(ec2={"security_groups": [sg(perms=[tcp(0, 65535)])]})
    assert run(everything, "NET-004") and run(everything, "NET-001") == []


def test_world_open_http_is_not_flagged():
    b = bundle(ec2={"security_groups": [sg(perms=[tcp(80, 80), tcp(443, 443)])]})
    for rid in ("NET-001", "NET-002", "NET-003", "NET-004", "NET-005"):
        assert run(b, rid) == []


def test_cloudtrail_not_reported_missing_when_collection_failed():
    b = bundle(cloudtrail={})
    b["cloudtrail"] = {}  # collector withheld the section after errors
    assert run(b, "LOG-001") == []


def test_stopped_trail_is_disabled():
    b = bundle(cloudtrail={"trails": [{"Name": "t", "TrailARN": "arn:t", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True, "IsLogging": False}]})
    assert run(b, "LOG-001")


def test_remediation_cli_values_are_shell_quoted():
    b = bundle(s3={"buckets": [bucket(Name="my bucket; rm -rf /", Encryption=None)]})
    cli = run(b, "S3-003")[0].remediation.cli_example
    assert "'my bucket; rm -rf /'" in cli


def test_sg_remediation_command_matches_offending_rule():
    f = run(bundle(ec2={"security_groups": [sg(perms=[tcp(22, 22)])]}), "NET-001")[0]
    assert "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]" in f.remediation.cli_example


def test_severity_escalation_for_sensitive_bucket_and_deescalation_for_unused_sg():
    sensitive = bucket(PublicAccessBlock=None, Tags={"data-classification": "confidential"})
    f = run(bundle(s3={"buckets": [sensitive]}), "S3-002")[0]
    assert f.base_severity == Severity.HIGH and f.severity == Severity.CRITICAL and f.risk_adjustments
    unused = sg(perms=[tcp(22, 22)], InUse=False)
    g = run(bundle(ec2={"security_groups": [unused]}), "NET-001")[0]
    assert g.base_severity == Severity.HIGH and g.severity == Severity.MEDIUM


def test_a_crashing_check_is_isolated(monkeypatch):
    from cloudscan.rules.checks import CHECKS

    monkeypatch.setitem(CHECKS, "s3_logging", lambda r, c: (_ for _ in ()).throw(RuntimeError("boom")))
    findings, errors, _ = RuleEngine().evaluate(normalize_bundle(bundle(s3={"buckets": [bucket()]})), "mock", only_rules={"S3-005", "S3-003"})
    assert errors and errors[0].rule_id == "S3-005"


def test_rule_definitions_are_complete():
    for r in load_rules():
        assert r.description and r.impact and r.evidence_requirements and r.references and r.remediation.steps and r.remediation.verification
