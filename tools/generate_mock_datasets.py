"""Generate the three bundled mock datasets (AWS-API-shaped JSON).

    python tools/generate_mock_datasets.py

insecure              - deliberately misconfigured environment
partially_remediated  - same account after some fixes, plus one new mistake (history demos)
hardened              - a clean environment (should produce zero findings)
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src" / "cloudscan" / "data" / "mock"
ACCOUNT = "123456789012"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
READONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
FULL_PAB = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
NO_PAB = dict.fromkeys(FULL_PAB, False)
ENC_S3 = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
ENC_KMS = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/1111aaaa-22bb-33cc-44dd-5555eeee6666"}}]}
OWNER_GRANT = {"Grantee": {"Type": "CanonicalUser", "ID": "owner"}, "Permission": "FULL_CONTROL"}
WORLD_READ = {"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "READ"}
ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def bucket(name, *, pab=FULL_PAB, policy=None, public_policy=False, grants=(OWNER_GRANT,), enc=ENC_KMS,
           versioning="Enabled", logging=True, tags=None, days=800):
    return {
        "Name": name, "Region": "us-east-1", "CreationDate": f"{{{{days_ago:{days}}}}}", "Tags": tags or {},
        "PublicAccessBlock": pab, "PolicyStatus": {"IsPublic": True} if public_policy else None,
        "Policy": policy, "Acl": {"Owner": {"ID": "owner"}, "Grants": list(grants)}, "Encryption": enc,
        "Versioning": {"Status": versioning} if versioning else {},
        "Logging": {"TargetBucket": "acme-access-logs", "TargetPrefix": f"{name}/"} if logging else None,
    }


def user(name, *, console=True, mfa=True, keys=(), attached=(), inline=None, groups=(), tags=None):
    return {
        "UserName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "UserId": "AIDAEXAMPLE" + name[:6].upper().replace(".", "X"),
        "CreateDate": "{{days_ago:900}}", "Tags": tags or {}, "HasLoginProfile": console,
        "MfaDevices": [{"SerialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/{name}", "EnableDate": "{{days_ago:700}}"}] if mfa else [],
        "AccessKeys": [{"AccessKeyId": k[0], "Status": "Active", "CreateDate": f"{{{{days_ago:{k[1]}}}}}",
                        "LastUsedDate": "{{days_ago:3}}", "LastUsedService": "s3"} for k in keys],
        "AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached],
        "InlinePolicies": inline or {}, "Groups": list(groups),
    }


def group(name, attached=()):
    return {"GroupName": name, "AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached], "InlinePolicies": {}}


def perm(proto, frm, to, *, v4=(), v6=(), groups=()):
    p = {"IpProtocol": proto, "IpRanges": [{"CidrIp": c} for c in v4], "Ipv6Ranges": [{"CidrIpv6": c} for c in v6],
         "UserIdGroupPairs": [{"GroupId": g} for g in groups], "PrefixListIds": []}
    if frm is not None:
        p["FromPort"], p["ToPort"] = frm, to
    return p


def sg(gid, name, perms, *, in_use=True, vpc="vpc-0abc123def4567890"):
    return {"GroupId": gid, "GroupName": name, "Description": f"{name} security group", "VpcId": vpc,
            "IpPermissions": perms, "Region": "us-east-1", "InUse": in_use}


def trail(*, logging, multi, validation):
    return {"Name": "main-trail", "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main-trail",
            "HomeRegion": "us-east-1", "S3BucketName": "acme-cloudtrail-logs", "IsMultiRegionTrail": multi,
            "IsOrganizationTrail": False, "LogFileValidationEnabled": validation, "IsLogging": logging}


def root_row(last_used_days, mfa, key):
    return {"user": "<root_account>", "password_last_used": f"{{{{days_ago:{last_used_days}}}}}",
            "mfa_active": "true" if mfa else "false", "access_key_1_active": "true" if key else "false",
            "access_key_1_last_used_date": "N/A", "access_key_2_active": "false", "access_key_2_last_used_date": "N/A"}


SG_WEB, SG_WIN, SG_DB, SG_ALL, SG_FTP, SG_DEF, SG_APP = (f"sg-0a1b2c3d4e5f6{i:04d}" for i in range(1, 8))


def insecure():
    return {
        "_meta": {"name": "insecure", "description": "Deliberately misconfigured sample AWS account used for demos and tests."},
        "account_id": ACCOUNT, "partition": "aws", "regions": ["us-east-1"],
        "s3": {
            "account_public_access_block": None,
            "buckets": [
                bucket("acme-customer-exports", pab=NO_PAB, public_policy=True, enc=None, versioning=None, logging=False,
                       tags={"data-classification": "confidential", "team": "data"},
                       policy={"Version": "2012-10-17", "Statement": [{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
                               "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-customer-exports/*"}]}),
                bucket("acme-public-assets", pab=None, grants=(OWNER_GRANT, WORLD_READ), enc=ENC_S3, tags={"team": "web"}),
                bucket("acme-app-logs", versioning="Suspended", logging=False, enc=ENC_S3),
                bucket("acme-secure-data", tags={"data-classification": "restricted"}),
            ],
        },
        "iam": {
            "account_summary": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1, "Users": 5},
            "root_credential_report": root_row(10, False, True),
            "policies": [
                {"PolicyName": "ci-wildcard-policy", "Arn": f"arn:aws:iam::{ACCOUNT}:policy/ci-wildcard-policy", "AttachmentCount": 1, "IsAwsManaged": False, "Document": ADMIN_DOC},
                {"PolicyName": "readonly-analytics", "Arn": f"arn:aws:iam::{ACCOUNT}:policy/readonly-analytics", "AttachmentCount": 1, "IsAwsManaged": False,
                 "Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["athena:Get*", "s3:GetObject"], "Resource": "*"}]}},
            ],
            "users": [
                user("alice.admin", mfa=False, keys=[("MOCKACCESSALICE0001", 400)], attached=[ADMIN_ARN], tags={"team": "platform"}),
                user("bob.devops", keys=[("MOCKACCESSBOB000002", 150)], groups=[group("PowerAdmins", [ADMIN_ARN])]),
                user("ci-deployer", console=False, mfa=False, keys=[("MOCKACCESSCI00000003", 200)], attached=[f"arn:aws:iam::{ACCOUNT}:policy/ci-wildcard-policy"]),
                user("carol.analyst", keys=[("MOCKACCESSCAROL0004", 20)], groups=[group("Analysts", [READONLY_ARN])]),
                user("legacy-admin", mfa=False, inline={"full-access": ADMIN_DOC}),
            ],
        },
        "ec2": {"security_groups": [
            sg(SG_WEB, "web-sg", [perm("tcp", 22, 22, v4=["0.0.0.0/0"]), perm("tcp", 80, 80, v4=["0.0.0.0/0"]), perm("tcp", 443, 443, v4=["0.0.0.0/0"])]),
            sg(SG_WIN, "windows-sg", [perm("tcp", 3389, 3389, v4=["0.0.0.0/0"], v6=["::/0"])]),
            sg(SG_DB, "db-sg", [perm("tcp", 3306, 3306, v4=["0.0.0.0/0"]), perm("tcp", 5432, 5432, v4=["0.0.0.0/0"])]),
            sg(SG_ALL, "debug-all", [perm("-1", None, None, v4=["0.0.0.0/0"])], in_use=False),
            sg(SG_FTP, "legacy-ftp", [perm("tcp", 21, 21, v4=["0.0.0.0/0"]), perm("tcp", 23, 23, v4=["0.0.0.0/0"])]),
            sg(SG_DEF, "default", [perm("tcp", 8080, 8080, v4=["0.0.0.0/0"])]),
            sg(SG_APP, "app-internal", [perm("tcp", 8080, 8080, groups=[SG_WEB]), perm("tcp", 22, 22, v4=["10.0.0.0/8"])]),
        ]},
        "cloudtrail": {"trails": [trail(logging=False, multi=False, validation=False)]},
    }


def partially_remediated():
    d = copy.deepcopy(insecure())
    d["_meta"] = {"name": "partially_remediated", "description": "The insecure account after some fixes, with one new public bucket introduced."}
    b = {x["Name"]: x for x in d["s3"]["buckets"]}["acme-customer-exports"]
    b.update(PublicAccessBlock=FULL_PAB, PolicyStatus=None, Policy=None, Encryption=ENC_KMS)
    d["s3"]["buckets"].append(bucket("acme-new-analytics", pab=None, grants=(OWNER_GRANT, WORLD_READ), enc=None, versioning=None, logging=False, days=5))
    users = {u["UserName"]: u for u in d["iam"]["users"]}
    users["alice.admin"]["MfaDevices"] = [{"SerialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/alice.admin", "EnableDate": "{{days_ago:2}}"}]
    users["alice.admin"]["AccessKeys"] = [{"AccessKeyId": "MOCKACCESSALICE0009", "Status": "Active", "CreateDate": "{{days_ago:10}}", "LastUsedDate": "{{days_ago:1}}", "LastUsedService": "s3"}]
    d["iam"]["account_summary"]["AccountMFAEnabled"] = 1
    d["iam"]["root_credential_report"]["mfa_active"] = "true"
    sgs = {x["GroupId"]: x for x in d["ec2"]["security_groups"]}
    sgs[SG_WEB]["IpPermissions"][0] = perm("tcp", 22, 22, v4=["203.0.113.0/24"])
    d["ec2"]["security_groups"] = [x for x in d["ec2"]["security_groups"] if x["GroupId"] != SG_ALL]
    d["cloudtrail"]["trails"] = [trail(logging=True, multi=False, validation=False)]
    return d


def hardened():
    return {
        "_meta": {"name": "hardened", "description": "A clean sample AWS account that follows the rules CloudScan checks."},
        "account_id": ACCOUNT, "partition": "aws", "regions": ["us-east-1"],
        "s3": {"account_public_access_block": FULL_PAB, "buckets": [
            bucket("acme-customer-exports", tags={"data-classification": "confidential"}),
            bucket("acme-public-assets", tags={"team": "web"}),
            bucket("acme-app-logs"), bucket("acme-secure-data", tags={"data-classification": "restricted"})]},
        "iam": {
            "account_summary": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0, "Users": 2},
            "root_credential_report": root_row(400, True, False),
            "policies": [{"PolicyName": "readonly-analytics", "Arn": f"arn:aws:iam::{ACCOUNT}:policy/readonly-analytics", "AttachmentCount": 1, "IsAwsManaged": False,
                          "Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["athena:Get*"], "Resource": "*"}]}}],
            "users": [user("carol.analyst", keys=[("MOCKACCESSCAROL0004", 20)], groups=[group("Analysts", [READONLY_ARN])]),
                      user("dave.dev", groups=[group("Developers", [f"arn:aws:iam::{ACCOUNT}:policy/readonly-analytics"])])],
        },
        "ec2": {"security_groups": [
            sg(SG_WEB, "web-sg", [perm("tcp", 80, 80, v4=["0.0.0.0/0"]), perm("tcp", 443, 443, v4=["0.0.0.0/0"])]),
            sg(SG_DB, "db-sg", [perm("tcp", 5432, 5432, groups=[SG_APP])]),
            sg(SG_DEF, "default", []),
            sg(SG_APP, "app-internal", [perm("tcp", 8080, 8080, groups=[SG_WEB]), perm("tcp", 22, 22, v4=["10.0.0.0/8"])]),
        ]},
        "cloudtrail": {"trails": [trail(logging=True, multi=True, validation=True)]},
    }


# ----------------------------------------------------------------------------- 2.0 services
R = "us-east-1"
SECURE_TLS = {"Version": "2012-10-17", "Statement": [{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
              "Resource": ["arn:aws:s3:::{b}", "arn:aws:s3:::{b}/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
CIS_TOKENS = {
    "unauthorized-api-calls": "unauthorizedoperation accessdenied", "console-login-without-mfa": "consolelogin mfaused != \"Yes\"",
    "root-account-usage": "\\$.userIdentity.type = \"Root\" && $.eventType != \"AwsServiceEvent\"", "iam-policy-changes": "DeleteUserPolicy PutRolePolicy CreatePolicy AttachUserPolicy",
    "cloudtrail-config-changes": "CreateTrail UpdateTrail DeleteTrail StopLogging", "console-auth-failures": "ConsoleLogin Failed authentication",
    "cmk-disable-or-deletion": "DisableKey ScheduleKeyDeletion", "s3-bucket-policy-changes": "PutBucketAcl PutBucketPolicy DeleteBucketPolicy",
    "config-changes": "StopConfigurationRecorder DeleteConfigurationRecorder",
    "security-group-changes": "AuthorizeSecurityGroupIngress RevokeSecurityGroupIngress CreateSecurityGroup",
    "nacl-changes": "CreateNetworkAcl ReplaceNetworkAclEntry DeleteNetworkAcl", "network-gateway-changes": "CreateCustomerGateway AttachInternetGateway DeleteInternetGateway",
    "route-table-changes": "CreateRouteTable ReplaceRoute DeleteRouteTable", "vpc-changes": "CreateVpc DeleteVpc ModifyVpcAttribute"}


def arn(svc, res, region=R):
    return f"arn:aws:{svc}:{region}:{ACCOUNT}:{res}"


def role(name, trust, attached=(), inline=None):
    return {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}", "Path": "/", "AssumeRolePolicyDocument": trust,
            "AttachedPolicies": [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached], "InlinePolicies": inline or {}}


def svc_trust(svc):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": svc}, "Action": "sts:AssumeRole"}]}


def extend(d, level):
    """Add the 2.0 service sections. level: insecure | partial | hardened."""
    bad = level == "insecure"
    mid = level == "partial"
    good = level == "hardened"
    iam = d["iam"]
    for u in iam["users"]:
        if u.get("HasLoginProfile"):
            u["PasswordLastUsed"] = "{{days_ago:3}}"
    if bad:
        for u in iam["users"]:
            if u["UserName"] == "legacy-admin":
                u["PasswordLastUsed"] = None
    iam["password_policy"] = (None if bad else {"MinimumPasswordLength": 10, "RequireSymbols": False, "RequireNumbers": True, "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True, "PasswordReusePrevention": 5} if mid else {"MinimumPasswordLength": 14, "RequireSymbols": True,
        "RequireNumbers": True, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True, "PasswordReusePrevention": 24})
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    fn_role = role("fn-role", svc_trust("lambda.amazonaws.com"), [admin] if not good else [], {"logs": {"Statement": [{"Effect": "Allow", "Action": "logs:*", "Resource": f"arn:aws:logs:{R}:{ACCOUNT}:*"}]}} if good else {})
    roles = [fn_role]
    if not good:
        roles += [
            role("public-trust-role", {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}),
            role("vendor-access", {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]}),
            role("ci-deployer", svc_trust("ec2.amazonaws.com"), inline={"deploy": {"Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "secretsmanager:GetSecretValue"], "Resource": "*"}]}}),
        ]
    iam["roles"] = roles

    fn_arn = arn("lambda", "function:orders-api")
    sg_db, sg_web = SG_DB, SG_WEB
    ec2 = d["ec2"]
    ec2["instances"] = [{"InstanceId": "i-0aaa111122223333", "Region": R, "State": "running", "PublicIpAddress": None if good else "203.0.113.10", "VpcId": "vpc-0abc123def4567890",
                          "SecurityGroupIds": [sg_web], "MetadataOptions": {"HttpTokens": "required" if good or mid else "optional", "HttpEndpoint": "enabled"},
                          "Tags": [{"Key": "Name", "Value": "web-1"}]}]
    ec2["volumes"] = [{"VolumeId": "vol-0aaa111122223333", "Region": R, "Encrypted": not bad, "State": "in-use", "Attachments": ["i-0aaa111122223333"], "Size": 50}]
    if not good:
        ec2["volumes"].append({"VolumeId": "vol-0bbb111122223333", "Region": R, "Encrypted": mid, "State": "available", "Attachments": [], "Size": 20})
    ec2["vpcs"] = [{"VpcId": "vpc-0abc123def4567890", "Region": R, "IsDefault": False, "FlowLogsEnabled": not bad}]
    ec2["public_artifacts"] = [{"Kind": "snapshot", "Id": "snap-0aaa111122223333", "Region": R}] if bad else []
    ec2["ebs_default_encryption"] = {R: not bad}

    for b in d["s3"]["buckets"]:
        if good or b["Name"] == "acme-secure-data":
            b["Policy"] = json.loads(json.dumps(SECURE_TLS).replace("{b}", b["Name"]))
            b["PolicyStatus"] = {"IsPublic": False}
    if good:
        t = d["cloudtrail"]["trails"][0]
        t["KmsKeyId"] = arn("kms", "key/1111aaaa-22bb-33cc-44dd-555555555555")
        t["CloudWatchLogsLogGroupArn"] = f"arn:aws:logs:{R}:{ACCOUNT}:log-group:cloudtrail:*"
        d["monitoring"] = {"log_group_arn": t["CloudWatchLogsLogGroupArn"], "trail_name": t["Name"],
            "filters": [{"name": k, "pattern": "{ " + v + " }", "metric_name": k, "namespace": "CISBenchmark"} for k, v in CIS_TOKENS.items()],
            "alarms": [{"name": k, "metric_name": k, "namespace": "CISBenchmark", "has_actions": True} for k in CIS_TOKENS]}

    d["rds"] = {"instances": [{"DBInstanceIdentifier": "orders-db", "DBInstanceArn": arn("rds", "db:orders-db"), "Region": R, "Engine": "postgres",
        "PubliclyAccessible": bad, "StorageEncrypted": not bad, "BackupRetentionPeriod": 0 if bad else 3 if mid else 14, "DeletionProtection": good,
        "EnabledCloudwatchLogsExports": [] if bad else ["postgresql"], "VpcSecurityGroups": [{"VpcSecurityGroupId": sg_db}],
        "DBSubnetGroup": {"VpcId": "vpc-0abc123def4567890"}, "Endpoint": {"Port": 5432}}],
        "clusters": [],
        "snapshots": [{"Kind": "instance", "Region": R, "Identifier": "orders-db-manual", "Arn": arn("rds", "snapshot:orders-db-manual"), "SourceIdentifier": "orders-db",
                       "SnapshotType": "manual", "Encrypted": not bad, "Public": bad}]}
    d["lambda"] = {"functions": [{"FunctionName": "orders-api", "FunctionArn": fn_arn, "Region": R, "Runtime": "python3.8" if bad else "python3.12",
        "PackageType": "Zip", "Role": f"arn:aws:iam::{ACCOUNT}:role/fn-role", "KMSKeyArn": arn("kms", "key/1111aaaa-22bb-33cc-44dd-555555555555") if good else None,
        "EnvVarNames": ["DB_PASSWORD", "STAGE"] if not good else ["STAGE"],
        "SecretLikeEnv": [{"name": "DB_PASSWORD", "reason": "variable name suggests a secret and it holds a literal value"}] if not good else [],
        "UrlAuthTypes": ["NONE"] if bad else ["AWS_IAM"] if mid else [],
        "Policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]} if bad else None}]}
    d["kms"] = {"keys": [{"KeyId": "1111aaaa-22bb-33cc-44dd-555555555555", "Arn": arn("kms", "key/1111aaaa-22bb-33cc-44dd-555555555555"), "Region": R,
        "KeyState": "Enabled", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS", "KeySpec": "SYMMETRIC_DEFAULT", "RotationEnabled": not bad,
        "Policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*" if bad else {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "kms:*", "Resource": "*"}]},
        "Grants": []}]}
    if bad:
        d["kms"]["keys"].append({"KeyId": "2222bbbb-22bb-33cc-44dd-555555555555", "Arn": arn("kms", "key/2222bbbb-22bb-33cc-44dd-555555555555"), "Region": R,
            "KeyState": "PendingDeletion", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS", "KeySpec": "SYMMETRIC_DEFAULT", "DeletionDate": "{{days_ago:-7}}"})
    d["secrets"] = {"secrets": [{"Name": "prod/db", "ARN": arn("secretsmanager", "secret:prod/db-AbCdEf"), "Region": R, "RotationEnabled": not bad,
        "Policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]} if bad else None}]}
    d["ssm"] = {"parameters": [{"Name": "/prod/db/password", "Type": "SecureString" if not bad else "String", "Region": R}, {"Name": "/prod/app/color", "Type": "String", "Region": R}]}
    d["ecr"] = {"repositories": [{"repositoryName": "orders", "repositoryArn": arn("ecr", "repository/orders"), "Region": R,
        "imageScanningConfiguration": {"scanOnPush": not bad}, "Policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "ecr:BatchGetImage"}]} if bad else None,
        "LatestImage": {"imageDigest": "sha256:abc", "imageTags": ["latest"], "imageScanStatus": {"status": "COMPLETE"},
                        "imageScanFindingsSummary": {"findingSeverityCounts": {"CRITICAL": 2, "HIGH": 5} if bad else {"MEDIUM": 3}}}}],
        "registry_scanning": {R: {"scanType": "BASIC", "rules": []}}}
    d["ecs"] = {"task_definitions": [{"taskDefinitionArn": arn("ecs", "task-definition/orders:1"), "family": "orders", "Region": R,
        "taskRoleArn": f"arn:aws:iam::{ACCOUNT}:role/ci-deployer" if bad else None, "networkMode": "awsvpc",
        "containerDefinitions": [{"name": "app", "privileged": bad, "EnvSecretLike": [{"name": "API_TOKEN", "reason": "variable name suggests a secret and it holds a literal value"}] if bad else []}]}],
        "services": [{"serviceArn": arn("ecs", "service/prod/orders"), "serviceName": "orders", "clusterArn": arn("ecs", "cluster/prod"), "Region": R, "launchType": "FARGATE",
        "networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "ENABLED" if bad else "DISABLED", "securityGroups": [sg_web if bad else sg_db]}}}]}
    d["eks"] = {"clusters": [{"name": "prod", "arn": arn("eks", "cluster/prod"), "Region": R, "version": "1.30",
        "resourcesVpcConfig": {"endpointPublicAccess": bad, "endpointPrivateAccess": True, "publicAccessCidrs": ["0.0.0.0/0"] if bad else []},
        "logging": {"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": not bad}]},
        "encryptionConfig": [] if bad else [{"resources": ["secrets"], "provider": {"keyArn": "arn"}}], "accessConfig": {"authenticationMode": "CONFIG_MAP" if bad else "API"}}]}
    d["elbv2"] = {"load_balancers": [{"LoadBalancerArn": arn("elasticloadbalancing", "loadbalancer/app/web/50dc6c495c0c9188"), "LoadBalancerName": "web", "Type": "application",
        "Scheme": "internet-facing", "SecurityGroups": [sg_web], "VpcId": "vpc-0abc123def4567890", "Region": R,
        "Listeners": ([{"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]}, {"Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08", "DefaultActions": [{"Type": "forward"}]}]
                      if bad else [{"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]},
                                   {"Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06", "DefaultActions": [{"Type": "forward"}]}])}],
        "ssl_policies": {R: {"ELBSecurityPolicy-2016-08": ["TLSv1", "TLSv1.1", "TLSv1.2"], "ELBSecurityPolicy-TLS13-1-2-2021-06": ["TLSv1.2", "TLSv1.3"]}}}
    open_pol = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": ["sns:Publish"], "Resource": "*"}]}
    d["sns"] = {"topics": [{"TopicArn": arn("sns", "alerts"), "Region": R, "Policy": open_pol if bad else None}]}
    d["sqs"] = {"queues": [{"QueueArn": arn("sqs", "jobs"), "Region": R, "Policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"}]} if bad else None}]}
    on = good
    d["regional"] = {"guardduty": {R: {"enabled": on or mid}}, "securityhub": {R: {"enabled": on}}, "config": {R: {"enabled": on}}, "backup": {R: {"enabled": on, "plans": 1 if on else 0}}}
    return d


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in (("insecure", lambda: extend(insecure(), "insecure")), ("partially_remediated", lambda: extend(partially_remediated(), "partial")), ("hardened", lambda: extend(hardened(), "hardened"))):
        (OUT / f"{name}.json").write_text(json.dumps(fn(), indent=2) + "\n", encoding="utf-8")
        print("wrote", OUT / f"{name}.json")
