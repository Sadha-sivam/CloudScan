"""Positive + negative test for every 2.0 rule, plus boundary and false-positive-control tests.

Each case is (bundle that MUST trigger, bundle that must NOT). Results are checked for evidence quality, and many
tests assert the *content* of the evidence, not just that something fired.
"""
import copy
from datetime import timedelta

import pytest

from cloudscan.normalize import normalize_bundle
from cloudscan.rules import RuleEngine, load_rules
from cloudscan.rules.config import RuleConfig
from tests.test_rules import ADMIN_ARN, NOW, bucket, bundle, sg, tcp, user
from tests.test_rules import CASES as V1_CASES

R, ACC = "us-east-1", "111122223333"
PUBP = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}
EXT = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "*", "Resource": "*"}]}
SAME = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACC}:root"}, "Action": "*", "Resource": "*"}]}


def B(**sections):
    b = bundle()
    b.update({k: v for k, v in sections.items() if k not in b or not isinstance(b[k], dict)})
    for k, v in sections.items():
        if k in b and isinstance(b[k], dict) and isinstance(v, dict):
            b[k].update(v)
    return b


def run(raw, rule_id, config=None, enable=False):
    rules = load_rules()
    if enable:
        for r in rules:
            r.enabled = True
    findings, errors, _ = RuleEngine(rules, config=config).evaluate(normalize_bundle(copy.deepcopy(raw)), "mock", now=NOW, only_rules={rule_id})
    assert not errors, errors
    return findings


def role(name="r1", trust=None, attached=(), inline=None):
    t = trust or {"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    return {"RoleName": name, "Arn": f"arn:aws:iam::{ACC}:role/{name}", "AssumeRolePolicyDocument": t,
            "AttachedPolicies": [{"PolicyName": "p", "PolicyArn": a} for a in attached], "InlinePolicies": inline or {}}


def inl(*actions, effect="Allow", res="*"):
    return {"p": {"Statement": [{"Effect": effect, "Action": list(actions), "Resource": res}]}}


def trust_acct(acct, **cond):
    s = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "sts:AssumeRole"}
    if cond:
        s["Condition"] = cond
    return {"Statement": [s]}


def key(days, status="Active", used=None):
    k = {"AccessKeyId": "MOCKACCESSKEY0000001", "Status": status, "CreateDate": (NOW - timedelta(days=days)).isoformat()}
    if used is not None:
        k["LastUsedDate"] = (NOW - timedelta(days=used)).isoformat()
    return k


def inst(**kw):
    b = {"InstanceId": "i-1", "Region": R, "State": "running", "PublicIpAddress": None, "SecurityGroupIds": ["sg-1"], "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"}}
    b.update(kw)
    return b


def trail(**kw):
    t = {"Name": "t", "TrailARN": f"arn:aws:cloudtrail:{R}:{ACC}:trail/t", "HomeRegion": R, "IsMultiRegionTrail": True, "IsLogging": True,
         "LogFileValidationEnabled": True, "KmsKeyId": "k", "CloudWatchLogsLogGroupArn": "arn:lg", "S3BucketName": "tb"}
    t.update(kw)
    return t


def rds(**kw):
    d = {"DBInstanceIdentifier": "db1", "Region": R, "Engine": "postgres", "PubliclyAccessible": False, "StorageEncrypted": True,
         "BackupRetentionPeriod": 7, "DeletionProtection": True, "EnabledCloudwatchLogsExports": ["postgresql"], "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}],
         "Endpoint": {"Port": 5432}}
    d.update(kw)
    return d


def fn(**kw):
    d = {"FunctionName": "f", "FunctionArn": f"arn:aws:lambda:{R}:{ACC}:function:f", "Region": R, "Runtime": "python3.12", "Role": f"arn:aws:iam::{ACC}:role/r1",
         "EnvVarNames": [], "SecretLikeEnv": [], "UrlAuthTypes": [], "Policy": None}
    d.update(kw)
    return d


def kms(**kw):
    d = {"KeyId": "k1", "Arn": f"arn:aws:kms:{R}:{ACC}:key/k1", "Region": R, "KeyState": "Enabled", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS",
         "KeySpec": "SYMMETRIC_DEFAULT", "RotationEnabled": True, "Policy": SAME, "Grants": []}
    d.update(kw)
    return d


def secret(**kw):
    d = {"Name": "s", "ARN": f"arn:aws:secretsmanager:{R}:{ACC}:secret:s-AbCdEf", "Region": R, "RotationEnabled": True, "Policy": None}
    d.update(kw)
    return d


def repo(**kw):
    d = {"repositoryName": "r", "repositoryArn": f"arn:aws:ecr:{R}:{ACC}:repository/r", "Region": R, "imageScanningConfiguration": {"scanOnPush": True}, "Policy": None}
    d.update(kw)
    return d


def eks(**kw):
    d = {"name": "c", "arn": f"arn:aws:eks:{R}:{ACC}:cluster/c", "Region": R, "resourcesVpcConfig": {"endpointPublicAccess": False, "endpointPrivateAccess": True, "publicAccessCidrs": []},
         "logging": {"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]}, "encryptionConfig": [{"resources": ["secrets"]}], "accessConfig": {"authenticationMode": "API"}}
    d.update(kw)
    return d


def lb(listeners, scheme="internet-facing"):
    return {"load_balancers": [{"LoadBalancerArn": f"arn:aws:elasticloadbalancing:{R}:{ACC}:loadbalancer/app/w/1", "LoadBalancerName": "w", "Type": "application", "Scheme": scheme,
            "SecurityGroups": [], "Region": R, "Listeners": listeners}],
            "ssl_policies": {R: {"OLD": ["TLSv1", "TLSv1.1", "TLSv1.2"], "NEW": ["TLSv1.2", "TLSv1.3"]}}}


def setting(name, enabled, **extra):
    return {name: {R: {"enabled": enabled, **extra}}}


def mon(filters=(), alarms=()):
    return {"log_group_arn": "arn:lg", "trail_name": "t", "filters": list(filters), "alarms": list(alarms)}


PW_OK = {"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True, "PasswordReusePrevention": 24}
TLS_DENY = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": ["arn:aws:s3:::b1", "arn:aws:s3:::b1/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
OPEN_SG = {"sg-1": None}


def sgrp(perms=(), egress=()):
    return sg("sg-1", "web", perms, IpPermissionsEgress=list(egress))


CASES = {
    "S3-006": (B(s3={"buckets": [bucket(Policy=None)]}), B(s3={"buckets": [bucket(Policy=TLS_DENY)]})),
    "S3-007": (B(s3={"buckets": [bucket(Policy=EXT)]}), B(s3={"buckets": [bucket(Policy=SAME)]})),
    "S3-008": (B(s3={"buckets": [bucket(Name="tb", ObjectLock=None)]}, cloudtrail={"trails": [trail()]}),
               B(s3={"buckets": [bucket(Name="tb", ObjectLock={"ObjectLockEnabled": "Enabled"})]}, cloudtrail={"trails": [trail()]})),
    "IAM-010": (B(iam={"password_policy": None}), B(iam={"password_policy": PW_OK})),
    "IAM-011": (B(iam={"users": [user(HasLoginProfile=True, CreateDate=(NOW - timedelta(days=400)).isoformat(), PasswordLastUsed=(NOW - timedelta(days=120)).isoformat())]}),
                B(iam={"users": [user(HasLoginProfile=True, CreateDate=(NOW - timedelta(days=400)).isoformat(), PasswordLastUsed=(NOW - timedelta(days=5)).isoformat())]})),
    "IAM-012": (B(iam={"users": [user(AccessKeys=[key(300, used=100)])]}), B(iam={"users": [user(AccessKeys=[key(300, used=10)])]})),
    "IAM-013": (B(iam={"users": [user(AccessKeys=[key(10, "Inactive")])]}), B(iam={"users": [user(AccessKeys=[key(10)])]})),
    "IAM-014": (B(iam={"users": [user(InlinePolicies=inl("iam:CreatePolicyVersion"))]}), B(iam={"users": [user(InlinePolicies=inl("iam:CreatePolicyVersion", res="arn:aws:iam::1:policy/x"))]})),
    "IAM-015": (B(iam={"users": [user(InlinePolicies=inl("s3:*"))]}), B(iam={"users": [user(InlinePolicies=inl("s3:GetObject"))]})),
    "IAM-016": (B(iam={"roles": [role(trust=PUBP)]}), B(iam={"roles": [role(trust=trust_acct(ACC))]})),
    "IAM-017": (B(iam={"roles": [role(trust=trust_acct("999988887777"))]}), B(iam={"roles": [role(trust=trust_acct("999988887777", StringEquals={"sts:ExternalId": "abc"}))]})),
    "IAM-018": (B(iam={"roles": [role(attached=[ADMIN_ARN])]}), B(iam={"roles": [role(inline=inl("s3:GetObject"))]})),
    "IAM-019": (B(iam={"users": [user(InlinePolicies=inl("secretsmanager:GetSecretValue"))]}), B(iam={"users": [user(InlinePolicies=inl("secretsmanager:GetSecretValue", res="arn:aws:secretsmanager:*:*:secret:one-*"))]})),
    "NET-007": (B(ec2={"security_groups": [sgrp(egress=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])]}), B(ec2={"security_groups": [sgrp(egress=[tcp(443, 443)])]})),
    "NET-008": (B(ec2={"instances": [inst(PublicIpAddress="203.0.113.5")]}), B(ec2={"instances": [inst()]})),
    "NET-009": (B(ec2={"vpcs": [{"VpcId": "vpc-1", "Region": R, "FlowLogsEnabled": False}]}), B(ec2={"vpcs": [{"VpcId": "vpc-1", "Region": R, "FlowLogsEnabled": True}]})),
    "EC2-001": (B(ec2={"instances": [inst(MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})]}), B(ec2={"instances": [inst()]})),
    "EC2-002": (B(ec2={"volumes": [{"VolumeId": "v1", "Region": R, "Encrypted": False, "State": "in-use"}]}), B(ec2={"volumes": [{"VolumeId": "v1", "Region": R, "Encrypted": True, "State": "in-use"}]})),
    "EC2-003": (B(ec2={"volumes": [{"VolumeId": "v1", "Region": R, "Encrypted": True, "State": "available"}]}), B(ec2={"volumes": [{"VolumeId": "v1", "Region": R, "Encrypted": True, "State": "in-use"}]})),
    "EC2-004": (B(ec2={"ebs_default_encryption": {R: False}}), B(ec2={"ebs_default_encryption": {R: True}})),
    "EC2-005": (B(ec2={"public_artifacts": [{"Kind": "snapshot", "Id": "snap-1", "Region": R}]}), B(ec2={"public_artifacts": [{"Kind": "ami", "Id": "ami-1", "Region": R}]})),
    "EC2-006": (B(ec2={"public_artifacts": [{"Kind": "ami", "Id": "ami-1", "Region": R}]}), B(ec2={"public_artifacts": [{"Kind": "snapshot", "Id": "snap-1", "Region": R}]})),
    "LOG-004": (B(cloudtrail={"trails": [trail(KmsKeyId=None)]}), B(cloudtrail={"trails": [trail()]})),
    "LOG-005": (B(s3={"buckets": [bucket(Name="tb", PublicAccessBlock=None, PolicyStatus={"IsPublic": True}, Policy=PUBP)]}, cloudtrail={"trails": [trail()]}),
                B(s3={"buckets": [bucket(Name="tb")]}, cloudtrail={"trails": [trail()]})),
    "LOG-006": (B(s3={"buckets": [bucket(Name="tb", Logging=None)]}, cloudtrail={"trails": [trail()]}), B(s3={"buckets": [bucket(Name="tb")]}, cloudtrail={"trails": [trail()]})),
    "LOG-007": (B(cloudtrail={"trails": [trail(CloudWatchLogsLogGroupArn=None)]}), B(cloudtrail={"trails": [trail()]})),
    "LOG-008": (B(monitoring=mon()), B(monitoring=mon(filters=[])) if False else None),
    "LOG-009": (None, None),
    "LOG-010": (B(cloudtrail={"trails": [trail(LatestDeliveryError="AccessDenied")]}), B(cloudtrail={"trails": [trail()]})),
    "RDS-001": (B(rds={"instances": [rds(PubliclyAccessible=True)]}), B(rds={"instances": [rds()]})),
    "RDS-002": (B(rds={"instances": [rds(StorageEncrypted=False)]}), B(rds={"instances": [rds()]})),
    "RDS-003": (B(rds={"instances": [rds(BackupRetentionPeriod=6)]}), B(rds={"instances": [rds(BackupRetentionPeriod=7)]})),
    "RDS-004": (B(rds={"instances": [rds(DeletionProtection=False)]}), B(rds={"instances": [rds()]})),
    "RDS-005": (B(rds={"snapshots": [{"Identifier": "s", "Region": R, "Encrypted": False, "SnapshotType": "manual"}]}), B(rds={"snapshots": [{"Identifier": "s", "Region": R, "Encrypted": True}]})),
    "RDS-006": (B(rds={"snapshots": [{"Identifier": "s", "Region": R, "Public": True}]}), B(rds={"snapshots": [{"Identifier": "s", "Region": R, "Public": False}]})),
    "RDS-007": (B(rds={"instances": [rds()]}, ec2={"security_groups": [sgrp([tcp(5432, 5432)])]}), B(rds={"instances": [rds()]}, ec2={"security_groups": [sgrp([tcp(5432, 5432, "10.0.0.0/8")])]})),
    "RDS-008": (B(rds={"instances": [rds(EnabledCloudwatchLogsExports=[])]}), B(rds={"instances": [rds()]})),
    "LAM-001": (B(**{"lambda": {"functions": [fn(UrlAuthTypes=["NONE"])]}}), B(**{"lambda": {"functions": [fn(UrlAuthTypes=["AWS_IAM"])]}})),
    "LAM-002": (B(**{"lambda": {"functions": [fn(Policy=PUBP)]}}), B(**{"lambda": {"functions": [fn(Policy={"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction", "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::b"}}}]})]}})),
    "LAM-003": (B(**{"lambda": {"functions": [fn(Policy=EXT)]}}), B(**{"lambda": {"functions": [fn(Policy=SAME)]}})),
    "LAM-004": (B(iam={"roles": [role(attached=[ADMIN_ARN])]}, **{"lambda": {"functions": [fn()]}}), B(iam={"roles": [role(inline=inl("logs:*"))]}, **{"lambda": {"functions": [fn()]}})),
    "LAM-005": (B(**{"lambda": {"functions": [fn(SecretLikeEnv=[{"name": "DB_PASSWORD", "reason": "x"}])]}}), B(**{"lambda": {"functions": [fn()]}})),
    "LAM-006": (B(**{"lambda": {"functions": [fn(EnvVarNames=["A"])]}}), B(**{"lambda": {"functions": [fn(EnvVarNames=["A"], KMSKeyArn="arn:k")]}})),
    "LAM-007": (B(**{"lambda": {"functions": [fn(Runtime="python3.8")]}}), B(**{"lambda": {"functions": [fn(Runtime="python3.12")]}})),
    "KMS-001": (B(kms={"keys": [kms(KeyState="PendingDeletion")]}), B(kms={"keys": [kms()]})),
    "KMS-002": (B(kms={"keys": [kms(RotationEnabled=False)]}), B(kms={"keys": [kms(RotationEnabled=False, KeySpec="RSA_2048")]})),
    "KMS-003": (B(kms={"keys": [kms(Policy=PUBP)]}), B(kms={"keys": [kms()]})),
    "KMS-004": (B(kms={"keys": [kms(Policy=EXT)]}), B(kms={"keys": [kms()]})),
    "KMS-005": (B(kms={"keys": [kms(Grants=[{"GrantId": "g", "GranteePrincipal": "arn:aws:iam::999988887777:role/x", "Operations": ["Decrypt"]}])]}), B(kms={"keys": [kms(Grants=[{"GrantId": "g", "GranteePrincipal": f"arn:aws:iam::{ACC}:role/x", "Operations": ["Decrypt"]}])]})),
    "SEC-001": (B(secrets={"secrets": [secret(RotationEnabled=False)]}), B(secrets={"secrets": [secret(RotationEnabled=False, OwningService="rds")]})),
    "SEC-002": (B(secrets={"secrets": [secret(Policy=PUBP)]}), B(secrets={"secrets": [secret()]})),
    "SEC-003": (B(secrets={"secrets": [secret(Policy=EXT)]}), B(secrets={"secrets": [secret(Policy=SAME)]})),
    "SSM-001": (B(ssm={"parameters": [{"Name": "/prod/db/password", "Type": "String", "Region": R}]}), B(ssm={"parameters": [{"Name": "/prod/db/password", "Type": "SecureString", "Region": R}]})),
    "ECR-001": (B(ecr={"repositories": [repo(imageScanningConfiguration={"scanOnPush": False})], "registry_scanning": {R: {"rules": []}}}), B(ecr={"repositories": [repo(imageScanningConfiguration={"scanOnPush": False})], "registry_scanning": {R: {"rules": [{"repositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}]}]}}})),
    "ECR-002": (B(ecr={"repositories": [repo(LatestImage={"imageDigest": "d", "imageScanFindingsSummary": {"findingSeverityCounts": {"CRITICAL": 1}}})]}), B(ecr={"repositories": [repo(LatestImage={"imageDigest": "d", "imageScanFindingsSummary": {"findingSeverityCounts": {"MEDIUM": 9}}})]})),
    "ECR-003": (B(ecr={"repositories": [repo(Policy=PUBP)]}), B(ecr={"repositories": [repo()]})),
    "ECS-001": (B(iam={"roles": [role(attached=[ADMIN_ARN])]}, ecs={"task_definitions": [{"taskDefinitionArn": f"arn:aws:ecs:{R}:{ACC}:task-definition/t:1", "family": "t", "Region": R, "taskRoleArn": f"arn:aws:iam::{ACC}:role/r1", "containerDefinitions": []}]}),
                B(iam={"roles": [role(inline=inl("s3:GetObject"))]}, ecs={"task_definitions": [{"taskDefinitionArn": f"arn:aws:ecs:{R}:{ACC}:task-definition/t:1", "family": "t", "Region": R, "taskRoleArn": f"arn:aws:iam::{ACC}:role/r1", "containerDefinitions": []}]})),
    "ECS-002": (B(ecs={"task_definitions": [{"taskDefinitionArn": "arn:td", "family": "t", "Region": R, "containerDefinitions": [{"name": "c", "EnvSecretLike": [{"name": "API_TOKEN", "reason": "x"}]}]}]}), B(ecs={"task_definitions": [{"taskDefinitionArn": "arn:td", "family": "t", "Region": R, "containerDefinitions": [{"name": "c"}]}]})),
    "ECS-003": (B(ecs={"task_definitions": [{"taskDefinitionArn": "arn:td", "family": "t", "Region": R, "containerDefinitions": [{"name": "c", "privileged": True}]}]}), B(ecs={"task_definitions": [{"taskDefinitionArn": "arn:td", "family": "t", "Region": R, "containerDefinitions": [{"name": "c", "privileged": False}]}]})),
    "ECS-004": (B(ecs={"services": [{"serviceArn": "arn:svc", "serviceName": "s", "clusterArn": "arn:c/x", "Region": R, "networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "ENABLED", "securityGroups": ["sg-1"]}}}]}, ec2={"security_groups": [sgrp([tcp(80, 80)])]}),
                B(ecs={"services": [{"serviceArn": "arn:svc", "serviceName": "s", "clusterArn": "arn:c/x", "Region": R, "networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "ENABLED", "securityGroups": ["sg-1"]}}}]}, ec2={"security_groups": [sgrp([tcp(80, 80, "10.0.0.0/8")])]})),
    "EKS-001": (B(eks={"clusters": [eks(resourcesVpcConfig={"endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]})]}), B(eks={"clusters": [eks(resourcesVpcConfig={"endpointPublicAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]})]})),
    "EKS-002": (B(eks={"clusters": [eks(logging={"clusterLogging": [{"types": ["api"], "enabled": True}]})]}), B(eks={"clusters": [eks()]})),
    "EKS-003": (B(eks={"clusters": [eks(encryptionConfig=[])]}), B(eks={"clusters": [eks()]})),
    "EKS-004": (B(eks={"clusters": [eks(accessConfig={"authenticationMode": "CONFIG_MAP"})]}), B(eks={"clusters": [eks()]})),
    "ELB-001": (B(elbv2=lb([{"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]}])), B(elbv2=lb([{"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}]))),
    "ELB-002": (B(elbv2=lb([{"Port": 443, "Protocol": "HTTPS", "SslPolicy": "OLD", "DefaultActions": []}])), B(elbv2=lb([{"Port": 443, "Protocol": "HTTPS", "SslPolicy": "NEW", "DefaultActions": []}]))),
    "ELB-003": (B(elbv2=lb([{"Port": 3306, "Protocol": "TCP", "DefaultActions": []}])), B(elbv2=lb([{"Port": 3306, "Protocol": "TCP", "DefaultActions": []}], scheme="internal"))),
    "MSG-001": (B(sns={"topics": [{"TopicArn": f"arn:aws:sns:{R}:{ACC}:t", "Region": R, "Policy": PUBP}]}), B(sns={"topics": [{"TopicArn": f"arn:aws:sns:{R}:{ACC}:t", "Region": R, "Policy": SAME}]})),
    "MSG-002": (B(sqs={"queues": [{"QueueArn": f"arn:aws:sqs:{R}:{ACC}:q", "Region": R, "Policy": EXT}]}), B(sqs={"queues": [{"QueueArn": f"arn:aws:sqs:{R}:{ACC}:q", "Region": R, "Policy": SAME}]})),
    "SVC-001": (B(regional=setting("guardduty", False)), B(regional=setting("guardduty", True))),
    "SVC-002": (B(regional=setting("securityhub", False)), B(regional=setting("securityhub", True))),
    "SVC-003": (B(regional=setting("config", False)), B(regional=setting("config", True))),
    "BKP-001": (B(regional=setting("backup", False), rds={"instances": [rds()]}), B(regional=setting("backup", False))),
}
CIS_PATTERN = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
CASES["LOG-008"] = (B(monitoring=mon()), B(monitoring=mon(filters=[{"name": "ua", "pattern": CIS_PATTERN, "metric_name": "m", "namespace": "n"}]), cloudtrail={"trails": [trail()]}))
# LOG-008 reports one finding per missing control; the negative case must have ALL 14 controls -> built below
CASES["LOG-009"] = (B(monitoring=mon(filters=[{"name": "ua", "pattern": CIS_PATTERN, "metric_name": "m", "namespace": "n"}])),
                    B(monitoring=mon(filters=[{"name": "ua", "pattern": CIS_PATTERN, "metric_name": "m", "namespace": "n"}], alarms=[{"name": "a", "metric_name": "m", "namespace": "n", "has_actions": True}])))


def _full_monitoring():
    from cloudscan.rules.checks.monitoring import CIS_FILTERS
    return mon(filters=[{"name": k, "pattern": "{ " + " ".join(t) + " }", "metric_name": k, "namespace": "n"} for k, (_, t) in CIS_FILTERS.items()])


CASES["LOG-008"] = (B(monitoring=mon()), B(monitoring=_full_monitoring()))
CASES = {k: v for k, v in CASES.items() if v[0] is not None}


def test_every_rule_in_the_catalogue_has_a_positive_and_a_negative_case():
    assert set(V1_CASES) | set(CASES) == {r.id for r in load_rules()}


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_positive_insecure_configuration_is_detected(rule_id):
    findings = run(CASES[rule_id][0], rule_id, enable=True)
    assert findings, f"{rule_id} should trigger"
    f = findings[0]
    assert f.evidence and f.impact and f.remediation.steps and f.references and f.summary
    assert all(r.url.startswith("https://docs.aws.amazon.com/") for r in f.references)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_negative_secure_configuration_is_not_flagged(rule_id):
    assert run(CASES[rule_id][1], rule_id, enable=True) == []


# ------------------------------------------------------------------ boundaries
@pytest.mark.parametrize("length,flagged", [(13, True), (14, False)])
def test_password_length_boundary(length, flagged):
    pol = {**PW_OK, "MinimumPasswordLength": length}
    assert bool(run(B(iam={"password_policy": pol}), "IAM-010")) is flagged


@pytest.mark.parametrize("days,flagged", [(90, False), (91, True)])
def test_unused_key_boundary(days, flagged):
    assert bool(run(B(iam={"users": [user(AccessKeys=[key(400, used=days)])]}), "IAM-012")) is flagged


@pytest.mark.parametrize("days,flagged", [(0, True), (6, True), (7, False), (35, False)])
def test_rds_backup_retention_boundary(days, flagged):
    assert bool(run(B(rds={"instances": [rds(BackupRetentionPeriod=days)]}), "RDS-003")) is flagged


def test_rds_backups_disabled_raises_severity():
    f = run(B(rds={"instances": [rds(BackupRetentionPeriod=0)]}), "RDS-003")[0]
    assert f.severity.value == "HIGH" and f.base_severity.value == "MEDIUM"


# ------------------------------------------------------------------ false-positive / unknown handling
def test_unknown_values_never_create_findings():
    raw = B(rds={"instances": [{"DBInstanceIdentifier": "d", "Region": R}]}, ec2={"volumes": [{"VolumeId": "v", "Region": R}], "instances": [{"InstanceId": "i", "Region": R}]},
            kms={"keys": [{"KeyId": "k", "Region": R, "KeyManager": "CUSTOMER", "KeyState": "Enabled"}]}, secrets={"secrets": [{"Name": "s", "ARN": "arn:s", "Region": R}]},
            **{"lambda": {"functions": [{"FunctionName": "f", "FunctionArn": "arn:f", "Region": R}]}})
    ids = [f"RDS-00{i}" for i in (1, 2, 3, 4, 8)] + ["EC2-001", "EC2-002", "KMS-002", "SEC-001", "LAM-001", "LAM-002"]
    for rid in ids:
        assert run(raw, rid) == [], rid


def test_aurora_cluster_member_instance_is_not_flagged_for_cluster_owned_settings():
    inst_ = rds(DBClusterIdentifier="c", StorageEncrypted=False, BackupRetentionPeriod=1, DeletionProtection=False)
    for rid in ("RDS-002", "RDS-003", "RDS-004"):
        assert run(B(rds={"instances": [inst_]}), rid) == []
    cluster = {"DBClusterIdentifier": "c", "Region": R, "StorageEncrypted": False, "BackupRetentionPeriod": 1, "DeletionProtection": False}
    assert run(B(rds={"clusters": [cluster]}), "RDS-002")


def test_trusted_account_suppresses_cross_account_findings():
    cfg = RuleConfig(trusted_account_ids=["999988887777"])
    assert run(B(s3={"buckets": [bucket(Policy=EXT)]}), "S3-007", cfg) == []
    assert run(B(iam={"roles": [role(trust=trust_acct("999988887777"))]}), "IAM-017", cfg) == []


def test_org_restricted_policy_is_not_cross_account_risk():
    pol = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}]}
    assert run(B(s3={"buckets": [bucket(Policy=pol)]}), "S3-007") == []


def test_severity_override_and_rule_params_apply():
    cfg = RuleConfig.model_validate({"severity_overrides": {"S3-006": "HIGH"}, "rule_params": {"RDS-003": {"min_days": 14}}})
    assert run(B(s3={"buckets": [bucket(Policy=None)]}), "S3-006", cfg)[0].severity.value == "HIGH"
    assert run(B(rds={"instances": [rds(BackupRetentionPeriod=10)]}), "RDS-003", cfg)


def test_privesc_requires_actions_across_policies_and_respects_deny():
    u = user(InlinePolicies={"a": {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}, "b": {"Statement": [{"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}]}})
    f = run(B(iam={"users": [u]}), "IAM-014")[0]
    assert "iam:PassRole+ec2:RunInstances" in f.evidence["methods"]
    u["InlinePolicies"]["c"] = {"Statement": [{"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "*"}]}
    assert run(B(iam={"users": [u]}), "IAM-014") == []


def test_full_admin_is_not_double_reported_as_privesc():
    assert run(B(iam={"users": [user(AttachedPolicies=[{"PolicyName": "A", "PolicyArn": ADMIN_ARN}])]}), "IAM-014") == []


def test_lambda_env_values_are_never_stored():
    from cloudscan.sensitive import classify_env
    assert classify_env("DB_PASSWORD", "hunter2-canary") and "hunter2" not in str(classify_env("DB_PASSWORD", "hunter2-canary"))
    f = run(B(**{"lambda": {"functions": [fn(SecretLikeEnv=[{"name": "DB_PASSWORD", "reason": "x"}])]}}), "LAM-005")[0]
    assert "hunter2" not in f.model_dump_json()


def test_public_instance_raises_severity_of_open_security_group():
    raw = B(ec2={"security_groups": [sgrp([tcp(22, 22)])], "instances": [inst(PublicIpAddress="203.0.113.5")]})
    f = run(raw, "NET-001")[0]
    assert f.severity.value == "CRITICAL" and any("public IP" in a.reason for a in f.risk_adjustments)
