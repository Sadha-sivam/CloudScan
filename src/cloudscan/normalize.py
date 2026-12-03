"""Convert a raw bundle (AWS API-shaped dicts) into normalized resources.

Both MockCollector (JSON) and AWSCollector (boto3) produce the same raw bundle, so everything downstream is
identical. Convention used throughout:

* a *missing* key means "unknown / not collected" (a read failed or was skipped);
* a key present with ``null`` means "collected, and the feature is not configured".

Rules must never raise a finding from an unknown value.
"""

from __future__ import annotations

import fnmatch
from datetime import datetime, timezone
from typing import Any

from .models import (
    AccessKey,
    AnyResource,
    AwsAccount,
    CloudTrailTrail,
    EbsVolume,
    Ec2Instance,
    EcrRepository,
    EcsService,
    EcsTaskDefinition,
    EksCluster,
    IamPolicy,
    IamRole,
    IamUser,
    KmsKey,
    LambdaFunction,
    LoadBalancer,
    MessagingResource,
    PolicyGrant,
    PublicAccessBlock,
    PublicEc2Artifact,
    PublicGrant,
    RdsDatabase,
    RdsSnapshot,
    RegionalSetting,
    S3Bucket,
    Secret,
    SecurityGroup,
    SecurityMonitoring,
    SgPermission,
    SsmParameter,
    Vpc,
)
from .policy_analysis import (
    ADMIN_POLICY_ARN,
    PrincipalInfo,
    analyze_principal,
    condition_keys,
    enforces_secure_transport,
    external_statements,
    iter_statements,
    policy_is_admin,
    principal_info,
    public_statements,
)
from .sensitive import sensitive_parameter_terms

_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}
_PROTO_ALIASES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
_NO_DATE = {"", "n/a", "no_information", "not_supported", "none"}
_AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


def parse_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text.lower() in _NO_DATE:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _tags(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    out: dict[str, str] = {}
    for t in raw or []:
        if isinstance(t, dict):
            k = t.get("Key", t.get("key"))
            if k is not None:
                out[str(k)] = str(t.get("Value", t.get("value", "")))
    return out


def _pab(raw: dict[str, Any] | None) -> PublicAccessBlock | None:
    if raw is None:
        return None
    return PublicAccessBlock(
        block_public_acls=bool(raw.get("BlockPublicAcls")),
        ignore_public_acls=bool(raw.get("IgnorePublicAcls")),
        block_public_policy=bool(raw.get("BlockPublicPolicy")),
        restrict_public_buckets=bool(raw.get("RestrictPublicBuckets")),
    )


def _arn(partition: str, service: str, region: str | None, account: str | None, resource: str) -> str:
    return f"arn:{partition}:{service}:{region or ''}:{account or ''}:{resource}"


# ----------------------------------------------------------------------------- S3
def _s3_bucket(raw: dict[str, Any], account_id: str | None, partition: str, account_pab: PublicAccessBlock | None, pab_known: bool) -> S3Bucket:
    name = raw["Name"]
    data: dict[str, Any] = {
        "resource_id": f"arn:{partition}:s3:::{name}",
        "name": name,
        "region": raw.get("Region") or "us-east-1",
        "account_id": account_id,
        "tags": _tags(raw.get("Tags")),
        "creation_date": parse_dt(raw.get("CreationDate")),
        "public_access_block_known": "PublicAccessBlock" in raw,
        "public_access_block": _pab(raw.get("PublicAccessBlock")),
        "account_public_access_block": account_pab,
        "account_pab_known": pab_known,
    }
    policy = raw.get("Policy")
    stmts = public_statements(policy) if isinstance(policy, dict) else []
    data["public_policy_statements"] = stmts
    status = raw.get("PolicyStatus", "__missing__")
    if isinstance(status, dict):
        data["policy_allows_public"] = bool(status.get("IsPublic"))
    elif status is None:
        data["policy_allows_public"] = False
    elif "Policy" in raw:
        data["policy_allows_public"] = any(not s["has_condition"] for s in stmts)
    else:
        data["policy_allows_public"] = None
    if "Policy" in raw:
        data["secure_transport_enforced"] = enforces_secure_transport(policy) if isinstance(policy, dict) else False
        data["external_policy_statements"] = external_statements(policy, account_id) if isinstance(policy, dict) else []

    data["acl_known"] = "Acl" in raw
    grants = []
    for g in (raw.get("Acl") or {}).get("Grants", []):
        grantee = _ACL_URIS.get((g.get("Grantee") or {}).get("URI", ""))
        if grantee:
            grants.append(PublicGrant(grantee=grantee, permission=g.get("Permission", "")))
    data["acl_public_grants"] = grants

    if "Encryption" in raw:
        enc = raw["Encryption"]
        if enc is None:
            data["encryption_enabled"] = False
        else:
            rules = enc.get("Rules") or []
            default = (rules[0].get("ApplyServerSideEncryptionByDefault") or {}) if rules else {}
            data["encryption_enabled"] = bool(default.get("SSEAlgorithm"))
            data["encryption_algorithm"] = default.get("SSEAlgorithm")
            data["kms_key_id"] = default.get("KMSMasterKeyID")
    if "Versioning" in raw:
        v = (raw["Versioning"] or {}).get("Status")
        data["versioning_status"] = v if v in ("Enabled", "Suspended") else "Disabled"
    if "Logging" in raw:
        data["logging_enabled"] = bool(raw["Logging"])
    if "ObjectLock" in raw:
        ol = raw["ObjectLock"]
        data["object_lock_enabled"] = bool(ol) and ol.get("ObjectLockEnabled") == "Enabled"
    return S3Bucket(**data)


# ----------------------------------------------------------------------------- IAM
def _grant(att: dict[str, Any], source: str, docs: dict[str, Any]) -> PolicyGrant:
    arn = att.get("PolicyArn")
    name = att.get("PolicyName", arn or "unknown")
    if arn == ADMIN_POLICY_ARN:
        return PolicyGrant(policy_name=name, policy_arn=arn, source=source, is_admin=True)
    doc = docs.get(arn) if arn else None
    aws_managed = bool(arn and arn.startswith(_AWS_MANAGED_PREFIX))
    return PolicyGrant(
        policy_name=name, policy_arn=arn, source=source,
        is_admin=policy_is_admin(doc) if doc else False,
        document_available=doc is not None or aws_managed,
    )


def _inline_grants(inline: dict[str, Any] | None, source: str) -> list[PolicyGrant]:
    return [PolicyGrant(policy_name=n, source=source, is_admin=policy_is_admin(d)) for n, d in (inline or {}).items()]


def _principal_docs(raw: dict[str, Any], docs: dict[str, Any]) -> list[tuple[str, Any]]:
    """(name, document) for every policy attached to or embedded in a user/role, including via groups."""
    out: list[tuple[str, Any]] = []

    def add_attached(items: list[dict[str, Any]]) -> None:
        for a in items or []:
            doc = docs.get(a.get("PolicyArn"))
            if doc:
                out.append((a.get("PolicyName", a.get("PolicyArn", "?")), doc))

    add_attached(raw.get("AttachedPolicies", []))
    out.extend((n, d) for n, d in (raw.get("InlinePolicies") or {}).items())
    for grp in raw.get("Groups", []):
        add_attached(grp.get("AttachedPolicies", []))
        out.extend((f"{grp.get('GroupName', 'group')}/{n}", d) for n, d in (grp.get("InlinePolicies") or {}).items())
    return out


def _analysis_fields(raw: dict[str, Any], docs: dict[str, Any], grants: list[PolicyGrant]) -> dict[str, Any]:
    if any(g.is_admin for g in grants):
        return {}  # already full administrators: every escalation path is trivially available, reported by IAM-002
    a = analyze_principal(_principal_docs(raw, docs))
    return {"privesc_methods": a.privesc, "service_wildcards": a.service_wildcards, "secrets_read_via": a.secrets_read_via}


def _iam_user(raw: dict[str, Any], account_id: str | None, docs: dict[str, Any], partition: str) -> IamUser:
    grants: list[PolicyGrant] = [_grant(a, "attached", docs) for a in raw.get("AttachedPolicies", [])]
    grants.extend(_inline_grants(raw.get("InlinePolicies"), "inline"))
    groups: list[str] = []
    for grp in raw.get("Groups", []):
        gname = grp.get("GroupName", "unknown")
        groups.append(gname)
        grants.extend(_grant(a, f"group:{gname}", docs) for a in grp.get("AttachedPolicies", []))
        grants.extend(_inline_grants(grp.get("InlinePolicies"), f"group:{gname}"))
    keys = [
        AccessKey(
            access_key_id=k["AccessKeyId"], status=k.get("Status", "Active"),
            created_at=parse_dt(k.get("CreateDate")), last_used_at=parse_dt(k.get("LastUsedDate")),
            last_used_service=k.get("LastUsedService"),
        )
        for k in raw.get("AccessKeys", [])
    ]
    if "MfaDevices" in raw:
        mfa: bool | None = bool(raw["MfaDevices"])
    else:
        mfa = bool(raw["MfaActive"]) if "MfaActive" in raw else None
    return IamUser(
        resource_id=raw.get("Arn") or f"arn:{partition}:iam::{account_id}:user/{raw['UserName']}",
        name=raw["UserName"], account_id=account_id, tags=_tags(raw.get("Tags")),
        user_id=raw.get("UserId"), created_at=parse_dt(raw.get("CreateDate")),
        password_enabled=bool(raw["HasLoginProfile"]) if "HasLoginProfile" in raw else None,
        password_last_used=parse_dt(raw.get("PasswordLastUsed")),
        mfa_enabled=mfa, access_keys=keys, keys_known="AccessKeys" in raw, groups=groups, policy_grants=grants,
        **_analysis_fields(raw, docs, grants),
    )


def _trust(doc: Any, account_id: str | None) -> dict[str, Any]:
    public = public_cond = False
    ext: list[dict[str, Any]] = []
    services: set[str] = set()
    federated: set[str] = set()
    for stmt in iter_statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        info: PrincipalInfo = principal_info(stmt)
        keys = condition_keys(stmt)
        if info.public:
            if stmt.get("Condition"):
                public_cond = True
            else:
                public = True
        services |= info.services
        federated |= info.federated
        for acct in sorted(info.accounts):
            if acct == account_id:
                continue
            ext.append({
                "account": acct, "has_external_id": "sts:externalid" in keys,
                "org_restricted": bool(keys & {"aws:principalorgid", "aws:principalorgpaths"}),
                "mfa_required": "aws:multifactorauthpresent" in keys or "aws:multifactorauthage" in keys,
                "has_condition": bool(stmt.get("Condition")),
            })
    return {"trusts_public": public, "trusts_public_conditioned": public_cond, "external_trusts": ext,
            "service_principals": sorted(services), "federated_principals": sorted(federated)}


def _iam_role(raw: dict[str, Any], account_id: str | None, docs: dict[str, Any], partition: str) -> IamRole:
    grants: list[PolicyGrant] = [_grant(a, "attached", docs) for a in raw.get("AttachedPolicies", [])]
    grants.extend(_inline_grants(raw.get("InlinePolicies"), "inline"))
    trust_doc = raw.get("AssumeRolePolicyDocument")
    trust = _trust(trust_doc, account_id) if isinstance(trust_doc, dict) else {}
    return IamRole(
        resource_id=raw.get("Arn") or f"arn:{partition}:iam::{account_id}:role/{raw['RoleName']}",
        name=raw["RoleName"], account_id=account_id, tags=_tags(raw.get("Tags")), path=raw.get("Path", "/"),
        policy_grants=grants, trust_known=isinstance(trust_doc, dict), **trust,
        **_analysis_fields(raw, docs, grants),
    )


def _account(raw: dict[str, Any], account_id: str | None, partition: str) -> AwsAccount:
    iam = raw.get("iam") or {}
    summary = iam.get("account_summary")
    root = iam.get("root_credential_report")
    root_mfa = bool(summary.get("AccountMFAEnabled")) if isinstance(summary, dict) else None
    root_keys = bool(summary.get("AccountAccessKeysPresent")) if isinstance(summary, dict) else None
    last_used = None
    if isinstance(root, dict):
        if root_mfa is None:
            root_mfa = str(root.get("mfa_active", "")).lower() == "true"
        cands = [parse_dt(root.get(k)) for k in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")]
        cands = [c for c in cands if c]
        last_used = max(cands) if cands else None
    s3 = raw.get("s3") or {}
    return AwsAccount(
        resource_id=f"arn:{partition}:iam::{account_id}:root",
        name=f"AWS account {account_id}", account_id=account_id,
        root_mfa_enabled=root_mfa, root_access_keys_present=root_keys, root_last_used_at=last_used,
        root_credential_report_available=isinstance(root, dict),
        s3_account_public_access_block=_pab(s3.get("account_public_access_block")),
        s3_account_pab_known="account_public_access_block" in s3,
        cloudtrail_collected=isinstance((raw.get("cloudtrail") or {}).get("trails"), list),
        password_policy_known="password_policy" in iam, password_policy=iam.get("password_policy"),
    )


# ----------------------------------------------------------------------------- EC2 / network
def _perms(items: list[dict[str, Any]] | None) -> list[SgPermission]:
    return [
        SgPermission(
            protocol=_PROTO_ALIASES.get(str(p.get("IpProtocol", "-1")), str(p.get("IpProtocol", "-1")).lower()),
            from_port=p.get("FromPort"), to_port=p.get("ToPort"),
            ipv4_cidrs=[r["CidrIp"] for r in p.get("IpRanges", []) if "CidrIp" in r],
            ipv6_cidrs=[r["CidrIpv6"] for r in p.get("Ipv6Ranges", []) if "CidrIpv6" in r],
            referenced_groups=[g["GroupId"] for g in p.get("UserIdGroupPairs", []) if "GroupId" in g],
        )
        for p in items or []
    ]


def _security_group(raw: dict[str, Any], account_id: str | None, partition: str) -> SecurityGroup:
    region = raw.get("Region") or "us-east-1"
    gid = raw["GroupId"]
    return SecurityGroup(
        resource_id=f"arn:{partition}:ec2:{region}:{account_id}:security-group/{gid}",
        name=raw.get("GroupName", gid), region=region, account_id=account_id, tags=_tags(raw.get("Tags")),
        group_id=gid, vpc_id=raw.get("VpcId"), description=raw.get("Description"),
        is_default=raw.get("GroupName") == "default", in_use=raw.get("InUse"),
        ingress=_perms(raw.get("IpPermissions")), egress=_perms(raw.get("IpPermissionsEgress")),
    )


def _instance(raw: dict[str, Any], account_id: str | None, partition: str) -> Ec2Instance:
    region = raw.get("Region") or "us-east-1"
    iid = raw["InstanceId"]
    meta = raw.get("MetadataOptions")
    tags = _tags(raw.get("Tags"))
    return Ec2Instance(
        resource_id=_arn(partition, "ec2", region, account_id, f"instance/{iid}"),
        name=tags.get("Name") or iid, region=region, account_id=account_id, tags=tags, instance_id=iid,
        state=raw.get("State"), public_ip=raw.get("PublicIpAddress") or None, vpc_id=raw.get("VpcId"),
        security_group_ids=list(raw.get("SecurityGroupIds", [])),
        imds_v2_required=(meta.get("HttpTokens") == "required") if isinstance(meta, dict) and "HttpTokens" in meta else None,
        imds_endpoint_enabled=(meta.get("HttpEndpoint", "enabled") == "enabled") if isinstance(meta, dict) else None,
        iam_instance_profile_arn=raw.get("IamInstanceProfileArn"),
    )


def _volume(raw: dict[str, Any], account_id: str | None, partition: str) -> EbsVolume:
    region = raw.get("Region") or "us-east-1"
    vid = raw["VolumeId"]
    tags = _tags(raw.get("Tags"))
    return EbsVolume(
        resource_id=_arn(partition, "ec2", region, account_id, f"volume/{vid}"), name=tags.get("Name") or vid,
        region=region, account_id=account_id, tags=tags, volume_id=vid,
        encrypted=raw.get("Encrypted"), kms_key_id=raw.get("KmsKeyId"), state=raw.get("State"),
        attached_instance_ids=list(raw.get("Attachments", [])), size_gb=raw.get("Size"),
    )


def _vpc(raw: dict[str, Any], account_id: str | None, partition: str) -> Vpc:
    region = raw.get("Region") or "us-east-1"
    vid = raw["VpcId"]
    tags = _tags(raw.get("Tags"))
    return Vpc(
        resource_id=_arn(partition, "ec2", region, account_id, f"vpc/{vid}"), name=tags.get("Name") or vid,
        region=region, account_id=account_id, tags=tags, vpc_id=vid, is_default=bool(raw.get("IsDefault")),
        flow_logs_enabled=raw.get("FlowLogsEnabled"),
    )


# ----------------------------------------------------------------------------- CloudTrail / monitoring
def _trail(raw: dict[str, Any], account_id: str | None) -> CloudTrailTrail:
    return CloudTrailTrail(
        resource_id=raw.get("TrailARN") or raw["Name"], name=raw["Name"], region=raw.get("HomeRegion"),
        account_id=account_id, home_region=raw.get("HomeRegion"),
        is_multi_region=bool(raw.get("IsMultiRegionTrail")),
        is_organization_trail=bool(raw.get("IsOrganizationTrail")),
        is_logging=raw.get("IsLogging") if "IsLogging" in raw else None,
        log_file_validation_enabled=bool(raw.get("LogFileValidationEnabled")),
        s3_bucket=raw.get("S3BucketName"), latest_delivery_error=raw.get("LatestDeliveryError"),
        kms_key_id=raw.get("KmsKeyId"), cloudwatch_log_group_arn=raw.get("CloudWatchLogsLogGroupArn"),
    )


# ----------------------------------------------------------------------------- policies on resources
def _resource_policy_fields(raw: dict[str, Any], account_id: str | None) -> dict[str, Any]:
    if "Policy" not in raw:
        return {"policy_known": False}
    doc = raw["Policy"]
    if not isinstance(doc, dict):
        return {"policy_known": True}
    return {"policy_known": True, "policy_public_statements": public_statements(doc),
            "policy_external_statements": external_statements(doc, account_id)}


def _name_from_arn(arn: str) -> str:
    return arn.rsplit(":", 1)[-1].rsplit("/", 1)[-1]


# ----------------------------------------------------------------------------- entry point
def normalize_bundle(raw: dict[str, Any]) -> list[AnyResource]:
    account_id = raw.get("account_id")
    partition = raw.get("partition", "aws")
    resources: list[AnyResource] = [_account(raw, account_id, partition)]
    acct = resources[0]
    if not isinstance(acct, AwsAccount):  # pragma: no cover - defensive
        raise TypeError("account resource must be an AwsAccount")

    # ---- S3
    s3 = raw.get("s3") or {}
    buckets = [
        _s3_bucket(b, account_id, partition, acct.s3_account_public_access_block, acct.s3_account_pab_known)
        for b in s3.get("buckets", [])
    ]
    resources.extend(buckets)

    # ---- IAM
    iam = raw.get("iam") or {}
    docs: dict[str, Any] = dict(iam.get("managed_policy_documents") or {})
    for p in iam.get("policies", []):
        docs[p["Arn"]] = p.get("Document")
        resources.append(IamPolicy(
            resource_id=p["Arn"], name=p["PolicyName"], account_id=account_id, arn=p["Arn"],
            attachment_count=int(p.get("AttachmentCount", 0)), is_aws_managed=bool(p.get("IsAwsManaged", False)),
            document=p.get("Document"),
        ))
    resources.extend(_iam_user(u, account_id, docs, partition) for u in iam.get("users", []))
    resources.extend(_iam_role(r, account_id, docs, partition) for r in iam.get("roles", []))

    # ---- EC2 / VPC
    ec2 = raw.get("ec2") or {}
    sgs = [_security_group(sg, account_id, partition) for sg in ec2.get("security_groups", [])]
    instances = [_instance(i, account_id, partition) for i in ec2.get("instances", [])]
    pub_by_sg: dict[tuple[str | None, str], list[str]] = {}
    for inst in instances:
        if inst.public_ip and inst.state in (None, "running", "pending"):
            for gid in inst.security_group_ids:
                pub_by_sg.setdefault((inst.region, gid), []).append(inst.instance_id)
    for sg in sgs:
        sg.public_instance_ids = sorted(pub_by_sg.get((sg.region, sg.group_id), []))
    resources.extend(sgs)
    resources.extend(instances)
    resources.extend(_volume(v, account_id, partition) for v in ec2.get("volumes", []))
    resources.extend(_vpc(v, account_id, partition) for v in ec2.get("vpcs", []))
    for a in ec2.get("public_artifacts", []):
        region = a.get("Region") or "us-east-1"
        path = "snapshot" if a["Kind"] == "snapshot" else "image"
        resources.append(PublicEc2Artifact(
            resource_id=_arn(partition, "ec2", region, None if a["Kind"] == "ami" else account_id, f"{path}/{a['Id']}"),
            name=a["Id"], region=region, account_id=account_id, kind=a["Kind"], artifact_id=a["Id"]))
    for region, enabled in (ec2.get("ebs_default_encryption") or {}).items():
        resources.append(RegionalSetting(
            resource_id=_arn(partition, "cloudscan", region, account_id, "ebs-default-encryption"),
            name=f"EBS default encryption ({region})", region=region, account_id=account_id,
            setting="ebs_default_encryption", enabled=bool(enabled)))

    # ---- CloudTrail (+ link trails to their S3 bucket)
    trails = [_trail(t, account_id) for t in (raw.get("cloudtrail") or {}).get("trails") or []]
    resources.extend(trails)
    by_name = {b.name: b for b in buckets}
    for t in trails:
        if t.s3_bucket and t.s3_bucket in by_name:
            by_name[t.s3_bucket].cloudtrail_trails.append(t.name)
    mon = raw.get("monitoring")
    if isinstance(mon, dict):
        resources.append(SecurityMonitoring(
            resource_id=_arn(partition, "cloudscan", None, account_id, "security-monitoring"),
            name="CloudTrail security monitoring", account_id=account_id, log_group_arn=mon.get("log_group_arn"),
            trail_name=mon.get("trail_name"), filters=list(mon.get("filters", [])), alarms=list(mon.get("alarms", []))))

    # ---- RDS
    rds = raw.get("rds") or {}
    for i in rds.get("instances", []):
        region = i.get("Region") or "us-east-1"
        member = bool(i.get("DBClusterIdentifier"))
        resources.append(RdsDatabase(
            resource_id=i.get("DBInstanceArn") or _arn(partition, "rds", region, account_id, f"db:{i['DBInstanceIdentifier']}"),
            name=i["DBInstanceIdentifier"], region=region, account_id=account_id, tags=_tags(i.get("TagList")),
            kind="instance", identifier=i["DBInstanceIdentifier"], engine=i.get("Engine"),
            publicly_accessible=i.get("PubliclyAccessible"),
            storage_encrypted=None if member else i.get("StorageEncrypted"),
            backup_retention=None if member else i.get("BackupRetentionPeriod"),
            deletion_protection=None if member else i.get("DeletionProtection"),
            log_exports=i.get("EnabledCloudwatchLogsExports", []) if "EnabledCloudwatchLogsExports" in i else None,
            security_group_ids=[g["VpcSecurityGroupId"] for g in i.get("VpcSecurityGroups", []) if "VpcSecurityGroupId" in g],
            vpc_id=(i.get("DBSubnetGroup") or {}).get("VpcId"), port=(i.get("Endpoint") or {}).get("Port"),
            cluster_member=member))
    for c in rds.get("clusters", []):
        region = c.get("Region") or "us-east-1"
        resources.append(RdsDatabase(
            resource_id=c.get("DBClusterArn") or _arn(partition, "rds", region, account_id, f"cluster:{c['DBClusterIdentifier']}"),
            name=c["DBClusterIdentifier"], region=region, account_id=account_id, tags=_tags(c.get("TagList")),
            kind="cluster", identifier=c["DBClusterIdentifier"], engine=c.get("Engine"),
            storage_encrypted=c.get("StorageEncrypted"), backup_retention=c.get("BackupRetentionPeriod"),
            deletion_protection=c.get("DeletionProtection"),
            log_exports=c.get("EnabledCloudwatchLogsExports", []) if "EnabledCloudwatchLogsExports" in c else None,
            security_group_ids=[g["VpcSecurityGroupId"] for g in c.get("VpcSecurityGroups", []) if "VpcSecurityGroupId" in g],
            port=c.get("Port")))
    for sn in rds.get("snapshots", []):
        region = sn.get("Region") or "us-east-1"
        resources.append(RdsSnapshot(
            resource_id=sn.get("Arn") or _arn(partition, "rds", region, account_id, f"snapshot:{sn['Identifier']}"),
            name=sn["Identifier"], region=region, account_id=account_id, kind=sn.get("Kind", "instance"),
            identifier=sn["Identifier"], source_identifier=sn.get("SourceIdentifier"), snapshot_type=sn.get("SnapshotType"),
            encrypted=sn.get("Encrypted"), public=sn.get("Public") if "Public" in sn else None))

    # ---- Lambda
    for f in (raw.get("lambda") or {}).get("functions", []):
        region = f.get("Region") or "us-east-1"
        resources.append(LambdaFunction(
            resource_id=f["FunctionArn"], name=f["FunctionName"], region=region, account_id=account_id, tags=_tags(f.get("Tags")),
            arn=f["FunctionArn"], runtime=f.get("Runtime"), package_type=f.get("PackageType"), role_arn=f.get("Role"),
            kms_key_arn=f.get("KMSKeyArn"), env_var_names=list(f.get("EnvVarNames", [])),
            secret_like_env=[{"name": e["name"], "reason": e["reason"]} for e in f.get("SecretLikeEnv", [])],
            url_auth_types=list(f["UrlAuthTypes"]) if "UrlAuthTypes" in f else None,
            **_resource_policy_fields(f, account_id)))

    # ---- KMS
    for k in (raw.get("kms") or {}).get("keys", []):
        region = k.get("Region") or "us-east-1"
        spec = k.get("KeySpec") or "SYMMETRIC_DEFAULT"
        applicable = (k.get("KeyManager") == "CUSTOMER" and spec == "SYMMETRIC_DEFAULT" and k.get("Origin", "AWS_KMS") == "AWS_KMS"
                      and k.get("KeyState") == "Enabled")
        pol = _resource_policy_fields(k, account_id)
        grants_known = "Grants" in k
        ext_grants = []
        for g in k.get("Grants", []) or []:
            from .policy_analysis import account_of
            ga = account_of(str(g.get("GranteePrincipal", "")))
            if ga and ga != account_id:
                ext_grants.append({"grant_id": g.get("GrantId"), "grantee": g.get("GranteePrincipal"), "account": ga,
                                   "operations": list(g.get("Operations", [])), "has_constraints": bool(g.get("Constraints"))})
        resources.append(KmsKey(
            resource_id=k.get("Arn") or _arn(partition, "kms", region, account_id, f"key/{k['KeyId']}"),
            name=k.get("Alias") or k["KeyId"], region=region, account_id=account_id, tags=_tags(k.get("Tags")),
            key_id=k["KeyId"], state=k.get("KeyState"), manager=k.get("KeyManager"), origin=k.get("Origin"), key_spec=spec,
            deletion_date=parse_dt(k.get("DeletionDate")), rotation_applicable=applicable,
            rotation_enabled=k.get("RotationEnabled") if "RotationEnabled" in k else None,
            grants_known=grants_known, external_grants=ext_grants, **pol))

    # ---- Secrets Manager / SSM
    for s in (raw.get("secrets") or {}).get("secrets", []):
        region = s.get("Region") or "us-east-1"
        resources.append(Secret(
            resource_id=s["ARN"], name=s["Name"], region=region, account_id=account_id, tags=_tags(s.get("Tags")), arn=s["ARN"],
            rotation_enabled=bool(s.get("RotationEnabled", False)) if "RotationEnabled" in s else None,
            owning_service=s.get("OwningService"), is_replica=bool(s.get("PrimaryRegion")),
            last_accessed=parse_dt(s.get("LastAccessedDate")), **_resource_policy_fields(s, account_id)))
    for p in (raw.get("ssm") or {}).get("parameters", []):
        region = p.get("Region") or "us-east-1"
        terms = sensitive_parameter_terms(p["Name"])
        resources.append(SsmParameter(
            resource_id=_arn(partition, "ssm", region, account_id, f"parameter/{p['Name'].lstrip('/')}"), name=p["Name"],
            region=region, account_id=account_id, parameter_type=p.get("Type", "String"),
            sensitive_name=bool(terms), matched_terms=terms))

    # ---- ECR / ECS / EKS
    ecr = raw.get("ecr") or {}
    reg_scan = ecr.get("registry_scanning") or {}
    for r in ecr.get("repositories", []):
        region = r.get("Region") or "us-east-1"
        name = r["repositoryName"]
        covers: bool | None = None
        rs = reg_scan.get(region)
        if isinstance(rs, dict):
            covers = False
            for rule in rs.get("rules", []):
                for flt in rule.get("repositoryFilters", []):
                    pat = str(flt.get("filter", ""))
                    if (flt.get("filterType", "WILDCARD") == "WILDCARD") and fnmatch.fnmatchcase(name, pat.replace("*", "*")):
                        covers = True
        latest = r.get("LatestImage") or {}
        sev = (latest.get("imageScanFindingsSummary") or {}).get("findingSeverityCounts")
        resources.append(EcrRepository(
            resource_id=r["repositoryArn"], name=name, region=region, account_id=account_id, tags=_tags(r.get("Tags")),
            arn=r["repositoryArn"], scan_on_push=(r.get("imageScanningConfiguration") or {}).get("scanOnPush") if "imageScanningConfiguration" in r else None,
            registry_scanning_covers=covers, policy_known="Policy" in r,
            policy_public_statements=public_statements(r.get("Policy")) if isinstance(r.get("Policy"), dict) else [],
            latest_image_digest=latest.get("imageDigest"), latest_image_tags=list(latest.get("imageTags", [])),
            latest_image_scan_status=(latest.get("imageScanStatus") or {}).get("status"),
            latest_image_severity_counts={k.upper(): int(v) for k, v in sev.items()} if isinstance(sev, dict) else None))
    ecs = raw.get("ecs") or {}
    for t in ecs.get("task_definitions", []):
        region = t.get("Region") or "us-east-1"
        privileged, secrets = [], []
        for c in t.get("containerDefinitions", []):
            if c.get("privileged"):
                privileged.append(c.get("name", "container"))
            secrets.extend({"container": c.get("name", "container"), "name": e["name"], "reason": e["reason"]} for e in c.get("EnvSecretLike", []))
        resources.append(EcsTaskDefinition(
            resource_id=t["taskDefinitionArn"], name=t.get("family") or _name_from_arn(t["taskDefinitionArn"]), region=region,
            account_id=account_id, arn=t["taskDefinitionArn"], family=t.get("family", ""), task_role_arn=t.get("taskRoleArn"),
            execution_role_arn=t.get("executionRoleArn"), network_mode=t.get("networkMode"),
            privileged_containers=privileged, secret_like_env=secrets))
    for s in ecs.get("services", []):
        region = s.get("Region") or "us-east-1"
        vpc = (s.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
        assign = vpc.get("assignPublicIp")
        resources.append(EcsService(
            resource_id=s["serviceArn"], name=s.get("serviceName") or _name_from_arn(s["serviceArn"]), region=region,
            account_id=account_id, arn=s["serviceArn"], cluster=_name_from_arn(s.get("clusterArn", "")),
            assign_public_ip=(assign == "ENABLED") if assign else (False if vpc else None),
            security_group_ids=list(vpc.get("securityGroups", [])), task_definition=s.get("taskDefinition"),
            launch_type=s.get("launchType")))
    for c in (raw.get("eks") or {}).get("clusters", []):
        region = c.get("Region") or "us-east-1"
        vc = c.get("resourcesVpcConfig") or {}
        logs = None
        if "logging" in c:
            logs = sorted({t for entry in (c["logging"] or {}).get("clusterLogging", []) if entry.get("enabled") for t in entry.get("types", [])})
        resources.append(EksCluster(
            resource_id=c["arn"], name=c["name"], region=region, account_id=account_id, tags=_tags(c.get("tags")), arn=c["arn"],
            version=c.get("version"), endpoint_public=vc.get("endpointPublicAccess") if "endpointPublicAccess" in vc else None,
            endpoint_private=vc.get("endpointPrivateAccess") if "endpointPrivateAccess" in vc else None,
            public_access_cidrs=list(vc.get("publicAccessCidrs", [])), enabled_log_types=logs,
            secrets_encryption=any("secrets" in (e.get("resources") or []) for e in c.get("encryptionConfig", []) or []) if "encryptionConfig" in c else None,
            auth_mode=(c.get("accessConfig") or {}).get("authenticationMode")))

    # ---- load balancers, SNS, SQS
    elb = raw.get("elbv2") or {}
    tls_by_region = elb.get("ssl_policies") or {}
    for lb in elb.get("load_balancers", []):
        region = lb.get("Region") or "us-east-1"
        listeners = None
        if "Listeners" in lb:
            listeners = []
            for ln in lb["Listeners"]:
                actions = ln.get("DefaultActions", [])
                redirect = any(a.get("Type") == "redirect" and (a.get("RedirectConfig") or {}).get("Protocol") == "HTTPS" for a in actions)
                pol = ln.get("SslPolicy")
                protos = (tls_by_region.get(region) or {}).get(pol) if pol else None
                listeners.append({"port": ln.get("Port"), "protocol": ln.get("Protocol"), "ssl_policy": pol,
                                  "redirects_to_https": redirect, "tls_protocols": protos})
        resources.append(LoadBalancer(
            resource_id=lb["LoadBalancerArn"], name=lb["LoadBalancerName"], region=region, account_id=account_id,
            arn=lb["LoadBalancerArn"], lb_type=lb.get("Type"), scheme=lb.get("Scheme"),
            security_group_ids=list(lb.get("SecurityGroups", [])), vpc_id=lb.get("VpcId"), listeners=listeners))
    for t in (raw.get("sns") or {}).get("topics", []):
        region = t.get("Region") or "us-east-1"
        resources.append(MessagingResource(
            resource_id=t["TopicArn"], name=_name_from_arn(t["TopicArn"]), region=region, account_id=account_id,
            kind="sns_topic", arn=t["TopicArn"], **_resource_policy_fields(t, account_id)))
    for q in (raw.get("sqs") or {}).get("queues", []):
        region = q.get("Region") or "us-east-1"
        resources.append(MessagingResource(
            resource_id=q["QueueArn"], name=_name_from_arn(q["QueueArn"]), region=region, account_id=account_id,
            kind="sqs_queue", arn=q["QueueArn"], **_resource_policy_fields(q, account_id)))

    # ---- regional security services
    labels = {"guardduty": "GuardDuty", "securityhub": "Security Hub", "config": "AWS Config", "backup": "AWS Backup"}
    for setting, by_region in (raw.get("regional") or {}).items():
        for region, info in (by_region or {}).items():
            resources.append(RegionalSetting(
                resource_id=_arn(partition, "cloudscan", region, account_id, setting),
                name=f"{labels.get(setting, setting)} ({region})", region=region, account_id=account_id, setting=setting,
                enabled=info.get("enabled"), details={k: v for k, v in info.items() if k != "enabled"}))
    return resources
