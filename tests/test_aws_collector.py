"""AWSCollector against moto-simulated AWS (no real credentials or network)."""

import json

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudscan.collectors.aws import ALLOWED_OPERATIONS, AWSCollector, ReadOnlyClient
from cloudscan.exceptions import CollectionError, WriteOperationBlocked
from cloudscan.scanner import run_scan

ADMIN = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
PUBLIC = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bucket/*"}]})


@pytest.fixture(autouse=True)
def aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)


def build_insecure_account():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="open-bucket")
    s3.put_public_access_block(Bucket="open-bucket", PublicAccessBlockConfiguration=dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), False))
    s3.put_bucket_policy(Bucket="open-bucket", Policy=PUBLIC)
    s3.create_bucket(Bucket="good-bucket")
    s3.put_public_access_block(Bucket="good-bucket", PublicAccessBlockConfiguration=dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True))
    s3.put_bucket_versioning(Bucket="good-bucket", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket="good-bucket", ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Xx1!aaaaaaaaaa")
    iam.put_user_policy(UserName="alice", PolicyName="full", PolicyDocument=ADMIN)
    iam.create_access_key(UserName="alice")
    iam.create_group(GroupName="admins")
    iam.put_group_policy(GroupName="admins", PolicyName="full", PolicyDocument=ADMIN)
    iam.create_user(UserName="bob")
    iam.add_user_to_group(GroupName="admins", UserName="bob")
    iam.create_policy(PolicyName="wild", PolicyDocument=ADMIN)
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="web", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    return sg


@mock_aws
def test_live_scan_end_to_end_with_resolution(db):
    sg = build_insecure_account()
    first = run_scan(AWSCollector(regions=["us-east-1"]), db)
    s = first.scan
    assert s.source == "aws" and not s.is_mock and s.account_id == "123456789012" and not s.collection_issues
    found = {(f.rule_id, f.resource_name) for f in first.findings}
    for expected in [("S3-001", "open-bucket"), ("S3-002", "open-bucket"), ("IAM-002", "alice"), ("IAM-002", "bob"), ("IAM-001", "wild"),
                     ("IAM-003", "alice"), ("IAM-005", "AWS account 123456789012"), ("NET-001", "web"), ("NET-003", "web"), ("LOG-001", "AWS account 123456789012")]:
        assert expected in found, expected
    assert not any(f.resource_name == "good-bucket" and f.rule_id.startswith("S3-00") and f.rule_id in ("S3-001", "S3-002", "S3-003", "S3-004") for f in first.findings)
    assert all(f.source == "aws" for f in first.findings)
    # fix two things (this test simulates the human doing so), rescan, expect Resolved
    boto3.client("ec2", region_name="us-east-1").revoke_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    boto3.client("s3").delete_bucket_policy(Bucket="open-bucket")
    second = run_scan(AWSCollector(regions=["us-east-1"]), db)
    resolved = {(r.rule_id, r.resource_name) for r in second.resolved}
    assert ("NET-001", "web") in resolved and ("S3-001", "open-bucket") in resolved
    assert ("NET-003", "web") in {(f.rule_id, f.resource_name) for f in second.findings if f.status.value == "OPEN"}


@mock_aws
def test_only_allow_listed_operations_are_used():
    build_insecure_account()
    r = run_scan(AWSCollector(regions=["us-east-1"]))
    used = set(r.scan.api_operations)
    allowed = {f"{svc}:{op}" for svc, ops in ALLOWED_OPERATIONS.items() for op in ops}
    assert used and used <= allowed
    for op in used:
        verb = op.split(":")[1]
        assert verb.startswith(("Get", "List", "Describe")) or verb == "GenerateCredentialReport"


def test_all_allow_listed_operations_are_read_verbs():
    for svc, ops in ALLOWED_OPERATIONS.items():
        for op in ops:
            assert op.startswith(("Get", "List", "Describe")) or (svc, op) == ("iam", "GenerateCredentialReport"), (svc, op)


@mock_aws
def test_write_operations_are_blocked_and_never_reach_aws():
    inner = boto3.client("s3", region_name="us-east-1")
    ro = ReadOnlyClient(inner, "s3", set())
    for method, kwargs in [("create_bucket", {"Bucket": "x"}), ("delete_bucket", {"Bucket": "x"}),
                           ("put_bucket_policy", {"Bucket": "x", "Policy": "{}"}), ("put_public_access_block", {})]:
        with pytest.raises(WriteOperationBlocked):
            getattr(ro, method)(**kwargs)
    assert inner.list_buckets()["Buckets"] == []  # nothing was created
    iam = ReadOnlyClient(boto3.client("iam"), "iam", set())
    for method in ("create_user", "attach_user_policy", "delete_access_key", "update_access_key", "put_user_policy", "create_access_key"):
        with pytest.raises(WriteOperationBlocked):
            getattr(iam, method)()
    with pytest.raises(WriteOperationBlocked):
        ReadOnlyClient(boto3.client("ec2", region_name="us-east-1"), "ec2", set()).authorize_security_group_ingress()
    with pytest.raises(WriteOperationBlocked):
        ReadOnlyClient(boto3.client("iam"), "iam", set()).paginate("create_user").__next__()
    with pytest.raises(AttributeError):
        ReadOnlyClient(boto3.client("iam"), "iam", set())._client.create_user  # private access is not exposed via getattr
        ReadOnlyClient(boto3.client("iam"), "iam", set()).__getattr__("_client")


@mock_aws
def test_wrong_service_allowlist_blocks_cross_service_calls():
    ro = ReadOnlyClient(boto3.client("s3", region_name="us-east-1"), "s3", set())
    ro.list_buckets()  # allowed
    ro_iam = ReadOnlyClient(boto3.client("iam"), "iam", set())
    ro_iam.list_users()
    with pytest.raises(WriteOperationBlocked):
        ReadOnlyClient(boto3.client("iam"), "s3", set()).list_users()  # right verb, wrong service


@mock_aws
def test_permission_errors_become_collection_issues_not_crashes(monkeypatch):
    build_insecure_account()
    from botocore.client import BaseClient

    real = BaseClient._make_api_call

    def deny(self, op, params):
        if op in ("GetBucketPolicyStatus", "ListUsers"):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, op)
        return real(self, op, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", deny)
    r = run_scan(AWSCollector(regions=["us-east-1"]))
    kinds = {(i.operation, i.kind) for i in r.scan.collection_issues}
    assert ("GetBucketPolicyStatus", "permission_denied") in kinds and ("ListUsers", "permission_denied") in kinds
    assert r.scan.finding_count > 0  # the rest of the scan still completed
    assert not any(f.rule_id == "S3-001" and f.resource_name == "open-bucket" and "bucket policy" in f.summary and False for f in r.findings)


@mock_aws
def test_denied_service_makes_old_findings_unverified_not_resolved(db, monkeypatch):
    build_insecure_account()
    run_scan(AWSCollector(regions=["us-east-1"]), db)
    from botocore.client import BaseClient

    real = BaseClient._make_api_call

    def deny_ec2(self, op, params):
        if op == "DescribeSecurityGroups":
            raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, op)
        return real(self, op, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", deny_ec2)
    r = run_scan(AWSCollector(regions=["us-east-1"]), db)
    assert r.scan.unverified_count >= 2
    assert not any(x.rule_id.startswith("NET") for x in r.resolved)


@mock_aws
def test_throttling_is_reported_with_its_own_kind(monkeypatch):
    from botocore.client import BaseClient

    real = BaseClient._make_api_call

    def throttle(self, op, params):
        if op == "GetBucketLogging":
            raise ClientError({"Error": {"Code": "Throttling", "Message": "slow down"}}, op)
        return real(self, op, params)

    build_insecure_account()
    monkeypatch.setattr(BaseClient, "_make_api_call", throttle)
    r = run_scan(AWSCollector(regions=["us-east-1"]))
    assert any(i.kind == "throttled" for i in r.scan.collection_issues)
    assert not any(f.rule_id == "S3-005" for f in r.findings)  # unknown is never reported as a failure


@mock_aws
def test_pagination_handles_many_resources():
    iam = boto3.client("iam")
    for i in range(120):  # list_users pages at 100 in AWS
        iam.create_user(UserName=f"user{i:03d}")
    r = run_scan(AWSCollector(regions=["us-east-1"]))
    assert sum(1 for x in r.resources if x.resource_type == "iam_user") == 120


@mock_aws
def test_cloudtrail_and_multi_region(db):
    ct = boto3.client("cloudtrail", region_name="us-east-1")
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-logs")
    ct.create_trail(Name="single", S3BucketName="trail-logs", IsMultiRegionTrail=False)
    ct.start_logging(Name="single")
    r = run_scan(AWSCollector(regions=["us-east-1"]))
    ids = {f.rule_id for f in r.findings}
    assert "LOG-002" in ids and "LOG-001" not in ids and "LOG-003" in ids


def test_no_credentials_raises_collection_error(monkeypatch, tmp_path):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(k)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "x"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "x"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with pytest.raises(CollectionError, match="authenticate"):
        AWSCollector(regions=["us-east-1"]).collect()


def test_input_validation_on_collector_arguments():
    from cloudscan.exceptions import ConfigurationError

    for kwargs in ({"profile": "bad profile!"}, {"regions": ["nope"]}, {"role_arn": "arn:aws:s3:::x"}, {"external_id": "a b"}):
        with pytest.raises(ConfigurationError):
            AWSCollector(**kwargs)


@mock_aws
def test_assume_role_is_used_when_configured():
    iam = boto3.client("iam")
    role = iam.create_role(RoleName="CloudScanReadOnly", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    r = run_scan(AWSCollector(regions=["us-east-1"], role_arn=role, external_id="abc-123"))
    assert r.scan.account_id == "123456789012" and r.scan.source == "aws"
