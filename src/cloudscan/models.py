"""Normalized, provider-agnostic Pydantic models.

Tri-state booleans use ``None`` for "unknown" (collector could not read the setting);
checks must never raise a finding on an unknown value.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field

WORLD_CIDRS = ("0.0.0.0/0", "::/0")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Provider(str, Enum):
    AWS = "aws"
    AZURE = "azure"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFORMATIONAL"

    @property
    def rank(self) -> int:
        """Higher = more severe (CRITICAL=4 ... INFO=0)."""
        return len(SEVERITY_ORDER) - 1 - SEVERITY_ORDER.index(self)

    @property
    def label(self) -> str:
        return self.value.capitalize()

    def shifted(self, delta: int) -> Severity:
        idx = SEVERITY_ORDER.index(self) - delta
        return SEVERITY_ORDER[max(0, min(len(SEVERITY_ORDER) - 1, idx))]

    @classmethod
    def parse(cls, text: str) -> Severity:
        t = str(text).strip().upper()
        if t == "INFO":
            t = "INFORMATIONAL"
        try:
            return cls(t)
        except ValueError as exc:
            raise ValueError(f"Unknown severity: {text!r}") from exc


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class FindingStatus(str, Enum):
    """Per-scan status of a finding that is present in this scan.

    NEW       first time this finding was ever detected for the account
    OPEN      detected in an earlier scan and still present ("still open")
    REOPENED  had been resolved, and has come back
    Findings that are no longer present are reported separately as RESOLVED or UNVERIFIED ("unable to verify").
    """

    NEW = "NEW"
    OPEN = "OPEN"
    REOPENED = "REOPENED"

    @property
    def label(self) -> str:
        return {"NEW": "New", "OPEN": "Still open", "REOPENED": "Reopened"}[self.value]


class ResourceBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # "regional": the resource is only collected for the scanned regions (a narrower scan cannot verify it);
    # "global":   collected regardless of region selection (S3 buckets, IAM, the account itself).
    scope: ClassVar[str] = "global"

    provider: Provider = Provider.AWS
    resource_id: str
    name: str
    region: str | None = None
    account_id: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)

    def template_context(self) -> dict[str, str]:
        return {
            "resource_name": self.name,
            "resource_id": self.resource_id,
            "region": self.region or "us-east-1",
            "account_id": self.account_id or "",
        }


class PublicAccessBlock(BaseModel):
    block_public_acls: bool = False
    ignore_public_acls: bool = False
    block_public_policy: bool = False
    restrict_public_buckets: bool = False

    @property
    def missing_settings(self) -> list[str]:
        return [k for k, v in self.model_dump().items() if not v]

    @property
    def fully_enabled(self) -> bool:
        return not self.missing_settings

    def merged_with(self, other: PublicAccessBlock | None) -> PublicAccessBlock:
        """AWS evaluates each Block Public Access setting as the OR of the bucket and account levels."""
        if other is None:
            return self
        return PublicAccessBlock(
            block_public_acls=self.block_public_acls or other.block_public_acls,
            ignore_public_acls=self.ignore_public_acls or other.ignore_public_acls,
            block_public_policy=self.block_public_policy or other.block_public_policy,
            restrict_public_buckets=self.restrict_public_buckets or other.restrict_public_buckets,
        )


class PublicGrant(BaseModel):
    grantee: Literal["AllUsers", "AuthenticatedUsers"]
    permission: str


class S3Bucket(ResourceBase):
    resource_type: Literal["s3_bucket"] = "s3_bucket"
    creation_date: datetime | None = None
    public_access_block: PublicAccessBlock | None = None
    public_access_block_known: bool = True
    policy_allows_public: bool | None = None
    public_policy_statements: list[dict[str, Any]] = Field(default_factory=list)
    acl_public_grants: list[PublicGrant] = Field(default_factory=list)
    acl_known: bool = True
    encryption_enabled: bool | None = None
    encryption_algorithm: str | None = None
    kms_key_id: str | None = None
    versioning_status: str | None = None
    logging_enabled: bool | None = None
    # --- added in 2.0
    account_public_access_block: PublicAccessBlock | None = None  # filled in by normalize_bundle
    account_pab_known: bool = False
    secure_transport_enforced: bool | None = None  # None = bucket policy could not be read
    external_policy_statements: list[dict[str, Any]] = Field(default_factory=list)
    object_lock_enabled: bool | None = None
    cloudtrail_trails: list[str] = Field(default_factory=list)  # trails that deliver logs to this bucket

    @property
    def bucket_pab(self) -> PublicAccessBlock:
        return self.public_access_block or PublicAccessBlock()

    @property
    def effective_pab(self) -> PublicAccessBlock:
        """Bucket-level OR account-level Block Public Access (what AWS actually enforces)."""
        return self.bucket_pab.merged_with(self.account_public_access_block)

    @property
    def public_via_policy(self) -> bool:
        return self.policy_allows_public is True and not self.effective_pab.restrict_public_buckets

    @property
    def public_via_acl(self) -> bool:
        return bool(self.acl_public_grants) and not self.effective_pab.ignore_public_acls

    @property
    def public_write(self) -> bool:
        acl_w = any(g.permission in ("WRITE", "WRITE_ACP", "FULL_CONTROL") for g in self.acl_public_grants)
        pol_w = any(s.get("write") for s in self.public_policy_statements if not s.get("has_condition"))
        return (self.public_via_acl and acl_w) or (self.public_via_policy and pol_w)

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["bucket"] = self.name
        return ctx


class AccessKey(BaseModel):
    access_key_id: str
    status: str
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    last_used_service: str | None = None

    @property
    def active(self) -> bool:
        return self.status.lower() == "active"


class PolicyGrant(BaseModel):
    policy_name: str
    policy_arn: str | None = None
    source: str  # attached | inline | group:<name>
    is_admin: bool = False
    document_available: bool = True


class IamUser(ResourceBase):
    resource_type: Literal["iam_user"] = "iam_user"
    user_id: str | None = None
    created_at: datetime | None = None
    password_enabled: bool | None = None
    password_last_used: datetime | None = None
    mfa_enabled: bool | None = None
    access_keys: list[AccessKey] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    policy_grants: list[PolicyGrant] = Field(default_factory=list)
    keys_known: bool = True
    # static analysis of the union of all the user's policies (see policy_analysis.analyze_principal)
    privesc_methods: dict[str, list[str]] = Field(default_factory=dict)  # method -> policies that grant it
    service_wildcards: dict[str, list[str]] = Field(default_factory=dict)  # "iam:*" -> policies
    secrets_read_via: list[str] = Field(default_factory=list)  # policies allowing reads of all secret values

    @property
    def admin_grants(self) -> list[PolicyGrant]:
        return [g for g in self.policy_grants if g.is_admin]

    @property
    def is_admin(self) -> bool:
        return bool(self.admin_grants)

    @property
    def console_without_mfa(self) -> bool:
        return self.password_enabled is True and self.mfa_enabled is False

    @property
    def direct_grants(self) -> list[PolicyGrant]:
        return [g for g in self.policy_grants if g.source in ("attached", "inline")]

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["user_name"] = self.name
        return ctx


class IamPolicy(ResourceBase):
    resource_type: Literal["iam_policy"] = "iam_policy"
    arn: str
    attachment_count: int = 0
    is_aws_managed: bool = False
    document: dict[str, Any] | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["policy_arn"] = self.arn
        ctx["policy_name"] = self.name
        return ctx


class AwsAccount(ResourceBase):
    resource_type: Literal["aws_account"] = "aws_account"
    root_mfa_enabled: bool | None = None
    root_access_keys_present: bool | None = None
    root_last_used_at: datetime | None = None
    root_credential_report_available: bool = False
    s3_account_public_access_block: PublicAccessBlock | None = None
    s3_account_pab_known: bool = False
    cloudtrail_collected: bool = False
    password_policy_known: bool = False
    password_policy: dict[str, Any] | None = None  # None with known=True means "no custom policy is set"

    @property
    def s3_account_pab_fully_enabled(self) -> bool:
        return (
            self.s3_account_pab_known
            and self.s3_account_public_access_block is not None
            and self.s3_account_public_access_block.fully_enabled
        )


class CloudTrailTrail(ResourceBase):
    resource_type: Literal["cloudtrail_trail"] = "cloudtrail_trail"
    home_region: str | None = None
    is_multi_region: bool = False
    is_organization_trail: bool = False
    is_logging: bool | None = None
    log_file_validation_enabled: bool = False
    s3_bucket: str | None = None
    latest_delivery_error: str | None = None
    kms_key_id: str | None = None
    cloudwatch_log_group_arn: str | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["trail_name"] = self.name
        ctx["trail_bucket"] = self.s3_bucket or "<bucket>"
        return ctx


class SgPermission(BaseModel):
    protocol: str
    from_port: int | None = None
    to_port: int | None = None
    ipv4_cidrs: list[str] = Field(default_factory=list)
    ipv6_cidrs: list[str] = Field(default_factory=list)
    referenced_groups: list[str] = Field(default_factory=list)

    @property
    def all_ports(self) -> bool:
        if self.protocol == "-1":
            return True
        return self.protocol in ("tcp", "udp") and self.from_port in (0, None) and self.to_port in (65535, None)

    def world_sources(self) -> list[str]:
        return [c for c in (*self.ipv4_cidrs, *self.ipv6_cidrs) if c in WORLD_CIDRS]

    def covers_port(self, port: int, protocol: str = "tcp") -> bool:
        if self.protocol == "-1":
            return True
        if self.protocol != protocol or self.from_port is None or self.to_port is None:
            return False
        return self.from_port <= port <= self.to_port

    @property
    def port_label(self) -> str:
        if self.protocol == "-1" or self.from_port is None or self.to_port is None:
            return "all"
        return str(self.from_port) if self.from_port == self.to_port else f"{self.from_port}-{self.to_port}"

    def shorthand(self, source: str) -> str:
        """AWS CLI --ip-permissions shorthand for exactly this permission and one source."""
        ranges = f"Ipv6Ranges=[{{CidrIpv6={source}}}]" if ":" in source else f"IpRanges=[{{CidrIp={source}}}]"
        if self.protocol == "-1" or self.from_port is None or self.to_port is None:
            return f"IpProtocol={self.protocol},{ranges}"
        return f"IpProtocol={self.protocol},FromPort={self.from_port},ToPort={self.to_port},{ranges}"


class SecurityGroup(ResourceBase):
    resource_type: Literal["security_group"] = "security_group"
    group_id: str
    vpc_id: str | None = None
    description: str | None = None
    is_default: bool = False
    in_use: bool | None = None
    ingress: list[SgPermission] = Field(default_factory=list)
    egress: list[SgPermission] = Field(default_factory=list)
    public_instance_ids: list[str] = Field(default_factory=list)  # attached instances that have a public IP (filled in by normalize_bundle)
    scope: ClassVar[str] = "regional"

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["group_id"] = self.group_id
        return ctx


# ============================================================================ 2.0 resources
class IamRole(ResourceBase):
    resource_type: Literal["iam_role"] = "iam_role"
    path: str = "/"
    policy_grants: list[PolicyGrant] = Field(default_factory=list)
    # trust policy summary (the document itself is not stored)
    trusts_public: bool = False  # an Allow statement whose Principal is "*"
    trusts_public_conditioned: bool = False  # ... but with a Condition
    external_trusts: list[dict[str, Any]] = Field(default_factory=list)  # {account, has_external_id, org_restricted, mfa_required, has_condition}
    service_principals: list[str] = Field(default_factory=list)
    federated_principals: list[str] = Field(default_factory=list)
    trust_known: bool = True
    privesc_methods: dict[str, list[str]] = Field(default_factory=dict)
    service_wildcards: dict[str, list[str]] = Field(default_factory=dict)
    secrets_read_via: list[str] = Field(default_factory=list)

    @property
    def is_service_role(self) -> bool:
        return bool(self.service_principals)

    @property
    def admin_grants(self) -> list[PolicyGrant]:
        return [g for g in self.policy_grants if g.is_admin]

    @property
    def is_admin(self) -> bool:
        return bool(self.admin_grants)

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["role_name"] = self.name
        return ctx


class Ec2Instance(ResourceBase):
    resource_type: Literal["ec2_instance"] = "ec2_instance"
    scope: ClassVar[str] = "regional"
    instance_id: str
    state: str | None = None
    public_ip: str | None = None
    vpc_id: str | None = None
    security_group_ids: list[str] = Field(default_factory=list)
    imds_v2_required: bool | None = None  # HttpTokens == "required"
    imds_endpoint_enabled: bool | None = None
    iam_instance_profile_arn: str | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["instance_id"] = self.instance_id
        return ctx


class EbsVolume(ResourceBase):
    resource_type: Literal["ebs_volume"] = "ebs_volume"
    scope: ClassVar[str] = "regional"
    volume_id: str
    encrypted: bool | None = None
    kms_key_id: str | None = None
    state: str | None = None
    attached_instance_ids: list[str] = Field(default_factory=list)
    size_gb: int | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["volume_id"] = self.volume_id
        return ctx


class PublicEc2Artifact(ResourceBase):
    """An EBS snapshot or AMI owned by this account that is shared publicly."""

    resource_type: Literal["ec2_public_artifact"] = "ec2_public_artifact"
    scope: ClassVar[str] = "regional"
    kind: Literal["snapshot", "ami"]
    artifact_id: str

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["artifact_id"] = self.artifact_id
        return ctx


class Vpc(ResourceBase):
    resource_type: Literal["vpc"] = "vpc"
    scope: ClassVar[str] = "regional"
    vpc_id: str
    is_default: bool = False
    flow_logs_enabled: bool | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["vpc_id"] = self.vpc_id
        return ctx


class RegionalSetting(ResourceBase):
    """A per-region account setting or security service (GuardDuty, Security Hub, AWS Config, EBS default encryption, AWS Backup)."""

    resource_type: Literal["regional_setting"] = "regional_setting"
    scope: ClassVar[str] = "regional"
    setting: str
    enabled: bool | None = None  # None = could not be determined
    details: dict[str, Any] = Field(default_factory=dict)


class SecurityMonitoring(ResourceBase):
    """CloudTrail -> CloudWatch Logs metric filters and alarms (CIS 4.x)."""

    resource_type: Literal["security_monitoring"] = "security_monitoring"
    log_group_arn: str | None = None
    trail_name: str | None = None
    filters: list[dict[str, Any]] = Field(default_factory=list)  # {name, pattern, metric_name, namespace}
    alarms: list[dict[str, Any]] = Field(default_factory=list)  # {name, metric_name, namespace, has_actions}


class RdsDatabase(ResourceBase):
    resource_type: Literal["rds_database"] = "rds_database"
    scope: ClassVar[str] = "regional"
    kind: Literal["instance", "cluster"] = "instance"
    identifier: str
    engine: str | None = None
    publicly_accessible: bool | None = None
    storage_encrypted: bool | None = None  # None for cluster members (the cluster owns the setting)
    backup_retention: int | None = None
    deletion_protection: bool | None = None
    log_exports: list[str] | None = None
    security_group_ids: list[str] = Field(default_factory=list)
    vpc_id: str | None = None
    port: int | None = None
    cluster_member: bool = False

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["db_identifier"] = self.identifier
        return ctx


class RdsSnapshot(ResourceBase):
    resource_type: Literal["rds_snapshot"] = "rds_snapshot"
    scope: ClassVar[str] = "regional"
    kind: Literal["instance", "cluster"] = "instance"
    identifier: str
    source_identifier: str | None = None
    snapshot_type: str | None = None
    encrypted: bool | None = None
    public: bool | None = None  # None = attribute could not be read

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["snapshot_id"] = self.identifier
        return ctx


class LambdaFunction(ResourceBase):
    resource_type: Literal["lambda_function"] = "lambda_function"
    scope: ClassVar[str] = "regional"
    arn: str
    runtime: str | None = None
    package_type: str | None = None
    role_arn: str | None = None
    kms_key_arn: str | None = None
    env_var_names: list[str] = Field(default_factory=list)  # names only; values are never stored
    secret_like_env: list[dict[str, str]] = Field(default_factory=list)  # {name, reason}
    url_auth_types: list[str] | None = None  # None = function URLs could not be listed
    policy_known: bool = False
    policy_public_statements: list[dict[str, Any]] = Field(default_factory=list)
    policy_external_statements: list[dict[str, Any]] = Field(default_factory=list)

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["function_name"] = self.name
        return ctx


class KmsKey(ResourceBase):
    resource_type: Literal["kms_key"] = "kms_key"
    scope: ClassVar[str] = "regional"
    key_id: str
    state: str | None = None
    manager: str | None = None  # CUSTOMER | AWS
    origin: str | None = None
    key_spec: str | None = None
    deletion_date: datetime | None = None
    rotation_enabled: bool | None = None  # None = not applicable or unknown
    rotation_applicable: bool = False
    policy_known: bool = False
    policy_public_statements: list[dict[str, Any]] = Field(default_factory=list)
    policy_external_statements: list[dict[str, Any]] = Field(default_factory=list)
    grants_known: bool = False
    external_grants: list[dict[str, Any]] = Field(default_factory=list)

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["key_id"] = self.key_id
        return ctx


class Secret(ResourceBase):
    resource_type: Literal["secret"] = "secret"
    scope: ClassVar[str] = "regional"
    arn: str
    rotation_enabled: bool | None = None
    owning_service: str | None = None
    is_replica: bool = False
    last_accessed: datetime | None = None
    policy_known: bool = False
    policy_public_statements: list[dict[str, Any]] = Field(default_factory=list)
    policy_external_statements: list[dict[str, Any]] = Field(default_factory=list)

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["secret_id"] = self.arn
        return ctx


class SsmParameter(ResourceBase):
    resource_type: Literal["ssm_parameter"] = "ssm_parameter"
    scope: ClassVar[str] = "regional"
    parameter_type: str
    sensitive_name: bool = False
    matched_terms: list[str] = Field(default_factory=list)


class EcrRepository(ResourceBase):
    resource_type: Literal["ecr_repository"] = "ecr_repository"
    scope: ClassVar[str] = "regional"
    arn: str
    scan_on_push: bool | None = None
    registry_scanning_covers: bool | None = None  # registry-level scan filters cover this repository
    policy_known: bool = False
    policy_public_statements: list[dict[str, Any]] = Field(default_factory=list)
    latest_image_digest: str | None = None
    latest_image_tags: list[str] = Field(default_factory=list)
    latest_image_scan_status: str | None = None
    latest_image_severity_counts: dict[str, int] | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["repository"] = self.name
        return ctx


class EcsTaskDefinition(ResourceBase):
    resource_type: Literal["ecs_task_definition"] = "ecs_task_definition"
    scope: ClassVar[str] = "regional"
    arn: str
    family: str
    task_role_arn: str | None = None
    execution_role_arn: str | None = None
    network_mode: str | None = None
    privileged_containers: list[str] = Field(default_factory=list)
    secret_like_env: list[dict[str, str]] = Field(default_factory=list)  # {container, name, reason}; values never stored


class EcsService(ResourceBase):
    resource_type: Literal["ecs_service"] = "ecs_service"
    scope: ClassVar[str] = "regional"
    arn: str
    cluster: str
    assign_public_ip: bool | None = None
    security_group_ids: list[str] = Field(default_factory=list)
    task_definition: str | None = None
    launch_type: str | None = None


class EksCluster(ResourceBase):
    resource_type: Literal["eks_cluster"] = "eks_cluster"
    scope: ClassVar[str] = "regional"
    arn: str
    version: str | None = None
    endpoint_public: bool | None = None
    endpoint_private: bool | None = None
    public_access_cidrs: list[str] = Field(default_factory=list)
    enabled_log_types: list[str] | None = None
    secrets_encryption: bool | None = None
    auth_mode: str | None = None

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["cluster_name"] = self.name
        return ctx


class LoadBalancer(ResourceBase):
    resource_type: Literal["load_balancer"] = "load_balancer"
    scope: ClassVar[str] = "regional"
    arn: str
    lb_type: str | None = None  # application | network | gateway
    scheme: str | None = None  # internet-facing | internal
    security_group_ids: list[str] = Field(default_factory=list)
    vpc_id: str | None = None
    listeners: list[dict[str, Any]] | None = None  # {port, protocol, ssl_policy, redirects_to_https, weak_tls_protocols}

    def template_context(self) -> dict[str, str]:
        ctx = super().template_context()
        ctx["lb_arn"] = self.arn
        return ctx


class MessagingResource(ResourceBase):
    """An SNS topic or SQS queue."""

    resource_type: Literal["messaging_resource"] = "messaging_resource"
    scope: ClassVar[str] = "regional"
    kind: Literal["sns_topic", "sqs_queue"]
    arn: str
    policy_known: bool = False
    policy_public_statements: list[dict[str, Any]] = Field(default_factory=list)
    policy_external_statements: list[dict[str, Any]] = Field(default_factory=list)


AnyResource = Annotated[
    S3Bucket | IamUser | IamPolicy | AwsAccount | CloudTrailTrail | SecurityGroup | IamRole | Ec2Instance | EbsVolume
    | PublicEc2Artifact | Vpc | RegionalSetting | SecurityMonitoring | RdsDatabase | RdsSnapshot | LambdaFunction
    | KmsKey | Secret | SsmParameter | EcrRepository | EcsTaskDefinition | EcsService | EksCluster | LoadBalancer
    | MessagingResource,
    Field(discriminator="resource_type"),
]


class CollectionIssue(BaseModel):
    """A read that failed or was skipped. Drives "unable to verify": findings that depend on it are never resolved.

    ``service`` and ``operation`` use boto3 names ("s3", "GetBucketEncryption"); operation "*" means the whole
    service. ``scope`` says how far the damage reaches: only the named resource, only the region, or the account.
    """

    service: str
    operation: str
    kind: str  # permission_denied | throttled | error | timeout | skipped | info
    message: str
    region: str | None = None
    resource: str | None = None
    scope: Literal["account", "region", "resource"] = "account"


class CollectionResult(BaseModel):
    source: Literal["mock", "aws"]
    provider: Provider = Provider.AWS
    account_id: str | None = None
    dataset: str | None = None
    description: str | None = None
    collected_at: datetime = Field(default_factory=utcnow)
    regions: list[str] = Field(default_factory=list)
    resources: list[AnyResource] = Field(default_factory=list)
    issues: list[CollectionIssue] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class Reference(BaseModel):
    title: str
    url: str


class Remediation(BaseModel):
    summary: str
    steps: list[str]
    cli_example: str | None = None
    verification: str
    automated: Literal[False] = False  # CloudScan never applies fixes


class RiskAdjustment(BaseModel):
    reason: str
    delta: int


def make_fingerprint(rule_id: str, resource_id: str, discriminator: str | None = None) -> str:
    """Stable identity of a finding: rule + resource (+ optional sub-item). Unchanged from v1 when there is no discriminator."""
    key = f"{rule_id}|{resource_id}" + (f"|{discriminator}" if discriminator else "")
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class Finding(BaseModel):
    fingerprint: str
    rule_id: str
    title: str
    description: str
    service: str
    category: str
    severity: Severity
    base_severity: Severity
    risk_score: int
    resource_id: str
    resource_type: str
    resource_name: str
    region: str | None = None
    account_id: str | None = None
    source: str
    summary: str
    evidence: dict[str, Any]
    impact: str
    remediation: Remediation
    references: list[Reference] = Field(default_factory=list)
    benchmarks: list[str] = Field(default_factory=list)
    risk_adjustments: list[RiskAdjustment] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.NEW
    first_seen_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    first_seen_scan_id: int | None = None
    confidence: Literal["high", "medium", "low"] = "high"
    cross_account: bool = False
    regional: bool = False  # the resource is region-scoped (a narrower scan cannot verify it)
    reopened_count: int = 0

    @property
    def finding_id(self) -> str:
        return f"F-{self.fingerprint[:10]}"


class ResolvedFinding(BaseModel):
    fingerprint: str
    rule_id: str
    title: str
    service: str
    severity: Severity
    resource_id: str
    resource_name: str
    state: Literal["RESOLVED", "UNVERIFIED"]
    reason: str
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    previous_scan_id: int | None = None
    region: str | None = None
    unverified_since_scan_id: int | None = None


class SuppressedFinding(BaseModel):
    """A finding that matched a configured exclusion. Kept for the audit trail; never silently dropped."""

    fingerprint: str
    rule_id: str
    title: str
    service: str
    severity: Severity
    resource_id: str
    resource_name: str
    reason: str
    exclusion_id: str | None = None
    expires: str | None = None


class RuleExecutionError(BaseModel):
    rule_id: str
    resource_id: str | None = None
    message: str


class ScanRecord(BaseModel):
    scan_id: int | None = None
    scan_uid: str
    source: Literal["mock", "aws"]
    provider: Provider = Provider.AWS
    dataset: str | None = None
    description: str | None = None
    account_id: str | None = None
    regions: list[str] = Field(default_factory=list)
    started_at: datetime
    finished_at: datetime
    tool_version: str
    resource_count: int = 0
    finding_count: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    new_count: int = 0
    open_count: int = 0
    resolved_count: int = 0
    unverified_count: int = 0
    reopened_count: int = 0
    suppressed_count: int = 0
    partial: bool = False  # some reads failed or were skipped: results are incomplete
    services_scanned: list[str] = Field(default_factory=list)
    services_skipped: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    posture_score: int = 100
    previous_scan_id: int | None = None
    rules_evaluated: int = 0
    collection_issues: list[CollectionIssue] = Field(default_factory=list)
    rule_errors: list[RuleExecutionError] = Field(default_factory=list)
    api_operations: list[str] = Field(default_factory=list)

    @property
    def scope_key(self) -> str:
        return f"{self.source}:{self.provider.value}:{self.account_id or 'unknown'}"

    @property
    def is_mock(self) -> bool:
        return self.source == "mock"


class ScanResult(BaseModel):
    scan: ScanRecord
    findings: list[Finding]
    resolved: list[ResolvedFinding] = Field(default_factory=list)
    unverified: list[ResolvedFinding] = Field(default_factory=list)
    suppressed: list[SuppressedFinding] = Field(default_factory=list)
    resources: list[AnyResource] = Field(default_factory=list)
