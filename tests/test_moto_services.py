"""Real AWSCollector + boto3 against moto-simulated AWS for the 2.0 services (no network, no real credentials)."""
import io
import json
import zipfile

import boto3
import pytest
from botocore.stub import Stubber
from moto import mock_aws

from cloudscan.collectors.aws import ALLOWED_OPERATIONS, AWSCollector
from cloudscan.exceptions import CollectionError
from cloudscan.scanner import run_scan

R = "us-east-1"
PUB = lambda action, res="*": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": action, "Resource": res}]})  # noqa: E731
ADMIN = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
CANARY = "hunter2-CANARY-secret-value"


@pytest.fixture(autouse=True)
def aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": R}.items():
        monkeypatch.setenv(k, v)


def c(svc):
    return boto3.client(svc, region_name=R)


def lambda_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def build():
    """A deliberately misconfigured account, created only inside moto's in-memory simulation."""
    c("s3").create_bucket(Bucket="logs-bucket")
    iam = c("iam")
    trust_pub = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})
    trust_lambda = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName="public-role", AssumeRolePolicyDocument=trust_pub)
    role = iam.create_role(RoleName="fn-admin", AssumeRolePolicyDocument=trust_lambda)["Role"]["Arn"]
    iam.put_role_policy(RoleName="fn-admin", PolicyName="all", PolicyDocument=ADMIN)
    iam.create_role(RoleName="escalator", AssumeRolePolicyDocument=trust_lambda)
    iam.put_role_policy(RoleName="escalator", PolicyName="p", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}]}))
    ec2 = c("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=f"{R}a")["Subnet"]["SubnetId"]
    subnet2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.2.0/24", AvailabilityZone=f"{R}b")["Subnet"]["SubnetId"]
    ec2.create_volume(AvailabilityZone=f"{R}a", Size=8, Encrypted=False)
    c("rds").create_db_instance(DBInstanceIdentifier="db1", DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="u", MasterUserPassword="Passw0rd!xyz",
                                AllocatedStorage=20, PubliclyAccessible=True, StorageEncrypted=False, BackupRetentionPeriod=0)
    lam = c("lambda")
    lam.create_function(FunctionName="api", Runtime="python3.8", Role=role, Handler="index.handler", Code={"ZipFile": lambda_zip()},
                        Environment={"Variables": {"DB_PASSWORD": CANARY, "STAGE": "prod"}})
    lam.create_function_url_config(FunctionName="api", AuthType="NONE")
    kms = c("kms")
    kms.create_key(Description="no rotation")
    doomed = kms.create_key(Description="doomed")["KeyMetadata"]["KeyId"]
    kms.schedule_key_deletion(KeyId=doomed, PendingWindowInDays=7)
    sm = c("secretsmanager")
    arn = sm.create_secret(Name="prod/db", SecretString=CANARY)["ARN"]
    sm.put_resource_policy(SecretId=arn, ResourcePolicy=PUB("secretsmanager:GetSecretValue"))
    c("ssm").put_parameter(Name="/prod/db/password", Value=CANARY, Type="String")
    c("ecr").create_repository(repositoryName="orders", imageScanningConfiguration={"scanOnPush": False})
    c("ecs").register_task_definition(family="orders", containerDefinitions=[{"name": "app", "image": "x", "memory": 128, "privileged": True,
                                       "environment": [{"name": "API_TOKEN", "value": CANARY}]}])
    c("eks").create_cluster(name="prod", roleArn="arn:aws:iam::123456789012:role/eks", resourcesVpcConfig={"subnetIds": [subnet, subnet2]})
    elb = c("elbv2")
    lb = elb.create_load_balancer(Name="web", Subnets=[subnet, subnet2], Scheme="internet-facing")["LoadBalancers"][0]["LoadBalancerArn"]
    tg = elb.create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
    elb.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=80, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])
    topic = c("sns").create_topic(Name="alerts")["TopicArn"]
    c("sns").set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=PUB("sns:Publish", topic))
    c("sqs").create_queue(QueueName="jobs", Attributes={"Policy": PUB("sqs:SendMessage")})
    c("cloudtrail").create_trail(Name="main-trail", S3BucketName="logs-bucket")
    c("cloudtrail").start_logging(Name="main-trail")


@mock_aws
def test_new_services_are_collected_and_detected_through_boto3(tmp_path):
    build()
    r = run_scan(AWSCollector(regions=[R]))
    issues = [(i.service, i.operation, i.kind, i.message[:90]) for i in r.scan.collection_issues]
    found = {(f.rule_id, f.resource_name) for f in r.findings}
    expected_rules = {"IAM-016", "IAM-018", "IAM-014", "EC2-002", "EC2-003", "RDS-001", "RDS-002", "RDS-003", "LAM-005", "LAM-007", "KMS-001", "KMS-002",
                      "SEC-002", "SSM-001", "ECR-001", "ECS-002", "ECS-003", "EKS-004" if False else "EKS-003", "ELB-001", "MSG-001", "SVC-001", "LOG-004", "IAM-010"}
    got = {x[0] for x in found}
    missing = expected_rules - got
    assert not missing, f"not detected: {sorted(missing)}; collection issues: {issues}"
    assert not [i for i in issues if i[2] in ("permission_denied", "error") and i[:2] != ("lambda", "ListFunctionUrlConfigs")], issues  # moto lacks ListFunctionUrlConfigs
    # evidence correctness, not just presence
    by = {(f.rule_id, f.resource_name): f for f in r.findings}
    assert ("LAM-005", "api") in by and by[("LAM-005", "api")].evidence["variables"][0]["name"] == "DB_PASSWORD"
    assert ("RDS-003", "db1") in by and by[("RDS-003", "db1")].evidence["backup_retention_days"] == 0
    assert ("SEC-002", "prod/db") in by and ("SSM-001", "/prod/db/password") in by
    assert ("IAM-016", "public-role") in by and ("IAM-018", "fn-admin") in by
    # Secret VALUES must never reach findings, resources or reports
    blob = r.model_dump_json()
    assert CANARY not in blob and "hunter2" not in blob


@mock_aws
def test_secret_values_are_not_persisted_in_the_database(tmp_path):
    from cloudscan.storage import Database
    build()
    db = Database(tmp_path / "s.db")
    run_scan(AWSCollector(regions=[R]), db)
    import sqlite3
    dump = "\n".join(sqlite3.connect(db.path).iterdump())
    assert "hunter2" not in dump and "DB_PASSWORD" in dump  # the NAME is recorded, the value never is


@mock_aws
def test_only_allow_listed_read_operations_are_used():
    build()
    col = AWSCollector(regions=[R])
    run_scan(col)
    used = set(col.api_operations())
    allowed = {f"{s}:{o}" for s, ops in ALLOWED_OPERATIONS.items() for o in ops}
    assert used <= allowed and len(used) > 40
    assert not any(op.split(":")[1].startswith(("Put", "Create", "Delete", "Update", "Modify")) for op in used)
    assert col.api_stats() and sum(col.api_stats().values()) >= len(used)


@mock_aws
def test_services_filter_skips_and_records_it_so_findings_cannot_resolve(tmp_path):
    from cloudscan.storage import Database
    build()
    db = Database(tmp_path / "f.db")
    full = run_scan(AWSCollector(regions=[R]), db)
    assert any(f.rule_id == "RDS-001" for f in full.findings)
    partial = run_scan(AWSCollector(regions=[R], services=["s3"]), db)
    assert partial.scan.partial and not partial.resolved
    assert any(x.rule_id == "RDS-001" and x.state == "UNVERIFIED" for x in partial.unverified)
    assert any(i.kind == "skipped" and i.service == "rds" for i in partial.scan.collection_issues)


@mock_aws
def test_account_mismatch_aborts_before_any_resource_read():
    col = AWSCollector(regions=[R], expected_account_id="999999999999")
    with pytest.raises(CollectionError, match="mismatch"):
        col.collect()
    assert col.api_operations() == ["sts:GetCallerIdentity"]


def test_root_credentials_are_refused_before_any_resource_read():
    sess = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name=R)
    real = sess.client

    class S(boto3.Session):
        def client(self, name, *a, **k):
            cl = real(name, *a, **k)
            if name == "sts":
                st = Stubber(cl)
                st.add_response("get_caller_identity", {"UserId": "u", "Account": "123456789012", "Arn": "arn:aws:iam::123456789012:root"})
                st.activate()
            return cl

    s = S(aws_access_key_id="x", aws_secret_access_key="y", region_name=R)
    col = AWSCollector(session=s, regions=[R])
    with pytest.raises(CollectionError, match="root"):
        col.collect()
    assert col.api_operations() == ["sts:GetCallerIdentity"]


@mock_aws
def test_clean_account_has_no_new_service_findings():
    r = run_scan(AWSCollector(regions=[R]))
    assert not [f for f in r.findings if f.rule_id.split("-")[0] in {"RDS", "LAM", "KMS", "SEC", "SSM", "ECR", "ECS", "EKS", "ELB", "MSG"}]
