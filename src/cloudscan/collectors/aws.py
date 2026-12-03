"""AWS collector. STRICTLY READ-ONLY.

Every boto3 client is wrapped in ``ReadOnlyClient`` which refuses any API operation that is not on the
``ALLOWED_OPERATIONS`` allow-list (all are Get*/List*/Describe*, plus iam:GenerateCredentialReport, which only
asks AWS to prepare a read-only report). Credentials come from the standard boto3 chain (profile, SSO, instance
role, environment) and are never read from, written to, or logged by CloudScan.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import time
from collections.abc import Callable, Iterator
from datetime import datetime
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ..exceptions import CollectionError, WriteOperationBlocked
from ..validation import validate_external_id, validate_profile, validate_regions, validate_role_arn
from .aws_services import ServiceCollectors
from .base import BaseCollector

log = logging.getLogger(__name__)

ALLOWED_OPERATIONS: dict[str, frozenset[str]] = {
    "sts": frozenset({"GetCallerIdentity"}),
    "s3": frozenset({
        "ListBuckets", "GetBucketLocation", "GetPublicAccessBlock", "GetBucketPolicy", "GetBucketPolicyStatus",
        "GetBucketAcl", "GetBucketEncryption", "GetBucketVersioning", "GetBucketLogging", "GetBucketTagging",
        "GetObjectLockConfiguration",
    }),
    "s3control": frozenset({"GetPublicAccessBlock"}),
    "iam": frozenset({
        "GetAccountSummary", "GenerateCredentialReport", "GetCredentialReport", "ListUsers", "GetLoginProfile",
        "ListMFADevices", "ListAccessKeys", "GetAccessKeyLastUsed", "ListAttachedUserPolicies", "ListUserPolicies",
        "GetUserPolicy", "ListGroupsForUser", "ListAttachedGroupPolicies", "ListGroupPolicies", "GetGroupPolicy",
        "ListPolicies", "GetPolicyVersion", "GetAccountPasswordPolicy", "ListRoles", "ListAttachedRolePolicies",
        "ListRolePolicies", "GetRolePolicy",
    }),
    "ec2": frozenset({
        "DescribeRegions", "DescribeSecurityGroups", "DescribeNetworkInterfaces", "DescribeInstances", "DescribeVolumes",
        "DescribeVpcs", "DescribeFlowLogs", "GetEbsEncryptionByDefault", "DescribeSnapshots", "DescribeSnapshotAttribute",
        "DescribeImages",
    }),
    "cloudtrail": frozenset({"DescribeTrails", "GetTrailStatus"}),
    "logs": frozenset({"DescribeMetricFilters"}),
    "cloudwatch": frozenset({"DescribeAlarms"}),
    "rds": frozenset({
        "DescribeDBInstances", "DescribeDBClusters", "DescribeDBSnapshots", "DescribeDBSnapshotAttributes",
        "DescribeDBClusterSnapshots", "DescribeDBClusterSnapshotAttributes",
    }),
    "lambda": frozenset({"ListFunctions", "GetPolicy", "ListFunctionUrlConfigs"}),
    "kms": frozenset({"ListKeys", "DescribeKey", "GetKeyRotationStatus", "GetKeyPolicy", "ListGrants"}),
    "secretsmanager": frozenset({"ListSecrets", "GetResourcePolicy"}),
    "ssm": frozenset({"DescribeParameters"}),
    "ecr": frozenset({"DescribeRepositories", "GetRepositoryPolicy", "DescribeImages", "GetRegistryScanningConfiguration"}),
    "ecs": frozenset({"ListTaskDefinitionFamilies", "DescribeTaskDefinition", "ListClusters", "ListServices", "DescribeServices"}),
    "eks": frozenset({"ListClusters", "DescribeCluster"}),
    "elbv2": frozenset({"DescribeLoadBalancers", "DescribeListeners", "DescribeSSLPolicies"}),
    "sns": frozenset({"ListTopics", "GetTopicAttributes"}),
    "sqs": frozenset({"ListQueues", "GetQueueAttributes"}),
    "guardduty": frozenset({"ListDetectors", "GetDetector"}),
    "securityhub": frozenset({"DescribeHub"}),
    "config": frozenset({"DescribeConfigurationRecorders", "DescribeConfigurationRecorderStatus"}),
    "backup": frozenset({"ListBackupPlans"}),
}

# boto3 service name -> IAM action prefix, where they differ; and API operations whose IAM action name differs.
IAM_PREFIX = {"elbv2": "elasticloadbalancing", "s3control": "s3", "logs": "logs", "lambda": "lambda"}
IAM_ACTION_OVERRIDES = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
    ("s3", "GetObjectLockConfiguration"): "s3:GetBucketObjectLockConfiguration",
    ("sts", "GetCallerIdentity"): None,  # needs no IAM permission
}


def iam_action(service: str, op: str) -> str | None:
    """IAM action required for a boto3 operation (None if none is required)."""
    if (service, op) in IAM_ACTION_OVERRIDES:
        return IAM_ACTION_OVERRIDES[(service, op)]
    return f"{IAM_PREFIX.get(service, service)}:{op}"


_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError", "UnauthorizedAccess"}
_THROTTLED = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException", "SlowDown", "RequestThrottled"}
_BOTO_CONFIG = Config(
    retries={"max_attempts": 8, "mode": "adaptive"}, connect_timeout=10, read_timeout=30,
    user_agent_extra="cloudscan/2.0 read-only",
)


class ReadOnlyClient:
    """Proxy that only exposes allow-listed read operations of a boto3 client."""

    def __init__(self, client: Any, service: str, record: set[str], stats: dict[str, int] | None = None):
        self._client = client
        self._service = service
        self._record = record
        self._stats = stats if stats is not None else {}
        self._mapping = client.meta.method_to_api_mapping

    def _authorise(self, method: str) -> str:
        op = self._mapping.get(method)
        if op is None or op not in ALLOWED_OPERATIONS.get(self._service, frozenset()):
            raise WriteOperationBlocked(
                f"Blocked: {self._service}.{method} is not on CloudScan's read-only allow-list"
            )
        self._record.add(f"{self._service}:{op}")
        self._stats[f"{self._service}:{op}"] = self._stats.get(f"{self._service}:{op}", 0) + 1
        return op

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)
        self._authorise(name)
        return getattr(self._client, name)

    def paginate(self, method: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
        self._authorise(method)
        if self._client.can_paginate(method):
            yield from self._client.get_paginator(method).paginate(**kwargs)
        else:
            yield getattr(self._client, method)(**kwargs)


def _iso(value: Any) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else (str(value) if value else None)


class _Failed:
    """Sentinel for 'the call failed' (as opposed to a legitimate None result)."""


FAILED = _Failed()


class AWSCollector(ServiceCollectors, BaseCollector):
    source = "aws"
    _FAILED = FAILED

    def __init__(
        self,
        profile: str | None = None,
        regions: list[str] | None = None,
        role_arn: str | None = None,
        external_id: str | None = None,
        session: boto3.Session | None = None,
        expected_account_id: str | None = None,
        services: list[str] | None = None,
    ):
        self.profile = validate_profile(profile) if profile else None
        self.regions = validate_regions(regions) if regions else []
        self.role_arn = validate_role_arn(role_arn) if role_arn else None
        self.external_id = validate_external_id(external_id) if external_id else None
        self._session = session
        self.expected_account_id = expected_account_id
        self.services = {x.strip().lower() for x in services} if services else None
        self._ops: set[str] = set()
        self._stats: dict[str, int] = {}
        self._issues: list[dict[str, Any]] = []
        self._clients: dict[tuple[str, str | None], ReadOnlyClient] = {}
        self.account_id: str | None = None

    # ------------------------------------------------------------------ plumbing
    def describe(self) -> str:
        return f"aws:{self.account_id or 'unauthenticated'}"

    def api_operations(self) -> list[str]:
        return sorted(self._ops)

    def api_stats(self) -> dict[str, int]:
        return dict(sorted(self._stats.items()))

    def _base_session(self) -> boto3.Session:
        if self._session is not None:
            return self._session
        try:
            session = boto3.Session(profile_name=self.profile) if self.profile else boto3.Session()
        except Exception as exc:  # botocore ProfileNotFound etc.
            raise CollectionError(f"Could not create an AWS session: {exc}") from exc
        if self.role_arn:
            session = self._assume_role(session)
        self._session = session
        return session

    def _assume_role(self, session: boto3.Session) -> boto3.Session:
        """Session setup only (obtains temporary credentials); not part of the scan's resource reads."""
        sts = session.client("sts", config=_BOTO_CONFIG)
        args: dict[str, Any] = {"RoleArn": self.role_arn, "RoleSessionName": "cloudscan-readonly", "DurationSeconds": 3600}
        if self.external_id:
            args["ExternalId"] = self.external_id
        try:
            creds = sts.assume_role(**args)["Credentials"]
        except (ClientError, BotoCoreError) as exc:
            raise CollectionError(f"Could not assume the scanning role: {_describe_error(exc)}") from exc
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"], region_name=session.region_name,
        )

    def _client(self, service: str, region: str | None = None) -> ReadOnlyClient:
        key = (service, region)
        if key not in self._clients:
            sess = self._base_session()
            region_name = region or (self.regions[0] if self.regions else None) or sess.region_name or "us-east-1"
            raw = sess.client(service, region_name=region_name, config=_BOTO_CONFIG)
            self._clients[key] = ReadOnlyClient(raw, service, self._ops, self._stats)
        return self._clients[key]

    def _try(
        self, service: str, op: str, thunk: Callable[[], Any], *, region: str | None = None,
        resource: str | None = None, none_codes: tuple[str, ...] = (),
    ) -> Any:
        """Run a read call. Returns the value, None for an 'expected absent' error code, or FAILED."""
        try:
            return thunk()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in none_codes:
                return None
            kind = "permission_denied" if code in _DENIED else "throttled" if code in _THROTTLED else "error"
            self._issue(service, op, kind, f"{code}: {exc.response.get('Error', {}).get('Message', '')}", region, resource)
        except BotoCoreError as exc:
            self._issue(service, op, "timeout" if "imeout" in type(exc).__name__ else "error", _describe_error(exc), region, resource)
        return FAILED

    def _list_all(self, service: str, method: str, key: str, region: str | None = None, **kwargs: Any) -> Any:
        """Paginate a list call; returns the combined items, or FAILED (recorded as an issue) on any error."""
        client = self._client(service, region)
        items: list[Any] = []

        def run() -> list[Any]:
            for page in client.paginate(method, **kwargs):
                items.extend(page.get(key, []))
            return items

        op = client._mapping.get(method, method)  # exact AWS operation name, so issues match rule 'requires'
        return self._try(service, op, run, region=region)

    def _issue(self, service: str, op: str, kind: str, message: str, region: str | None, resource: str | None) -> None:
        log.warning("%s %s: %s %s", service, op, kind, message)
        scope = "resource" if resource and service == "s3" else "region" if region else "account"
        self._issues.append({"service": service, "operation": op, "kind": kind, "message": message[:300], "region": region,
                             "resource": resource, "scope": scope})

    # ------------------------------------------------------------------- collect
    def collect_raw(self) -> dict[str, Any]:
        try:
            ident = self._client("sts").get_caller_identity()
        except (ClientError, BotoCoreError) as exc:
            raise CollectionError(f"Could not authenticate to AWS: {_describe_error(exc)}") from exc
        self.account_id = ident["Account"]
        if ident["Arn"].endswith(":root"):
            raise CollectionError("Refusing to scan with AWS account root credentials. Use an IAM role or user with the read-only policy.")
        if self.expected_account_id and self.expected_account_id != self.account_id:
            raise CollectionError(
                f"Account mismatch: credentials belong to account {self.account_id}, but {self.expected_account_id} was expected. Nothing was scanned.")
        partition = ident["Arn"].split(":")[1]
        regions = self._resolve_regions()
        raw: dict[str, Any] = {
            "_meta": {"description": f"Live read-only scan of AWS account {self.account_id}"},
            "account_id": self.account_id, "partition": partition, "regions": regions,
        }
        # (selectable name, API services it reads, raw key, collector)
        modules: list[tuple[str, tuple[str, ...], str, Callable[[], Any]]] = [
            ("s3", ("s3", "s3control"), "s3", self._collect_s3),
            ("iam", ("iam",), "iam", self._collect_iam),
            ("ec2", ("ec2",), "ec2", lambda: self._collect_ec2(regions)),
            ("cloudtrail", ("cloudtrail", "logs", "cloudwatch"), "cloudtrail", self._collect_cloudtrail),
            ("rds", ("rds",), "rds", lambda: self._collect_rds(regions)),
            ("lambda", ("lambda",), "lambda", lambda: self._collect_lambda(regions)),
            ("kms", ("kms",), "kms", lambda: self._collect_kms(regions)),
            ("secretsmanager", ("secretsmanager",), "secrets", lambda: self._collect_secrets(regions)),
            ("ssm", ("ssm",), "ssm", lambda: self._collect_ssm(regions)),
            ("ecr", ("ecr",), "ecr", lambda: self._collect_ecr(regions)),
            ("ecs", ("ecs",), "ecs", lambda: self._collect_ecs(regions)),
            ("eks", ("eks",), "eks", lambda: self._collect_eks(regions)),
            ("elbv2", ("elbv2",), "elbv2", lambda: self._collect_elbv2(regions)),
            ("sns", ("sns",), "sns", lambda: self._collect_sns(regions)),
            ("sqs", ("sqs",), "sqs", lambda: self._collect_sqs(regions)),
        ]
        for name, api_services, key, fn in modules:
            if self.services is not None and name not in self.services:
                for svc in api_services:
                    self._issue(svc, "*", "skipped", f"Service '{name}' was not selected for this scan", None, None)
                continue
            try:
                raw[key] = fn()
            except Exception as exc:  # one failing service must not abort the whole scan
                log.exception("Collection of %s failed", name)
                self._issue(api_services[0], "collect", "error", str(exc), None, None)
                raw[key] = {}
        regional = {n for n in ("guardduty", "securityhub", "config", "backup") if self.services is None or n in self.services}
        for n in {"guardduty", "securityhub", "config", "backup"} - regional:
            self._issue(n, "*", "skipped", f"Service '{n}' was not selected for this scan", None, None)
        if regional:
            try:
                raw["regional"] = self._collect_regional(regions, regional)
            except Exception as exc:
                log.exception("Collection of regional services failed")
                self._issue("guardduty", "collect", "error", str(exc), None, None)
        if getattr(self, "_monitoring", None):
            raw["monitoring"] = self._monitoring
        raw["issues"] = self._issues
        raw["_collector_metadata"] = {"mode": "aws", "api_operations": self.api_operations()}
        return raw

    def _all_enabled_regions(self) -> list[str] | None:
        res = self._try("ec2", "DescribeRegions", lambda: self._client("ec2").describe_regions(AllRegions=False))
        if res is FAILED or res is None:
            return None
        return sorted(r["RegionName"] for r in res.get("Regions", []))

    def _resolve_regions(self) -> list[str]:
        self._enabled = self._all_enabled_regions()
        if self.regions:
            return self.regions
        return self._enabled or [self._base_session().region_name or "us-east-1"]

    # ------------------------------------------------------------------------ S3
    def _collect_s3(self) -> dict[str, Any]:
        out: dict[str, Any] = {"buckets": []}
        account_pab = self._try(
            "s3control", "GetPublicAccessBlock",
            lambda: self._client("s3control").get_public_access_block(AccountId=self.account_id),
            none_codes=("NoSuchPublicAccessBlockConfiguration",),
        )
        if account_pab is not FAILED:
            out["account_public_access_block"] = account_pab["PublicAccessBlockConfiguration"] if account_pab else None
        buckets = self._list_all("s3", "list_buckets", "Buckets")
        if buckets is FAILED:
            return out
        for b in buckets:
            out["buckets"].append(self._bucket_entry(b))
        return out

    def _bucket_entry(self, b: dict[str, Any]) -> dict[str, Any]:
        """Collect one bucket's security configuration (every call individually error-handled)."""
        name = b["Name"]
        s3 = self._client("s3")
        loc = self._try("s3", "GetBucketLocation", lambda: s3.get_bucket_location(Bucket=name), resource=name)
        region = None
        if loc is not FAILED and loc is not None:
            region = loc.get("LocationConstraint") or "us-east-1"
            region = "eu-west-1" if region == "EU" else region
        c = self._client("s3", region) if region else s3
        entry: dict[str, Any] = {"Name": name, "Region": region or "us-east-1", "CreationDate": _iso(b.get("CreationDate"))}

        def get(op: str, thunk: Callable[[], Any], none: tuple[str, ...] = ()) -> Any:
            return self._try("s3", op, thunk, region=region, resource=name, none_codes=none)

        v = get("GetPublicAccessBlock", lambda: c.get_public_access_block(Bucket=name), ("NoSuchPublicAccessBlockConfiguration",))
        if v is not FAILED:
            entry["PublicAccessBlock"] = v["PublicAccessBlockConfiguration"] if v else None
        v = get("GetBucketPolicy", lambda: c.get_bucket_policy(Bucket=name), ("NoSuchBucketPolicy",))
        if v is not FAILED:
            entry["Policy"] = json.loads(v["Policy"]) if v else None
        v = get("GetBucketPolicyStatus", lambda: c.get_bucket_policy_status(Bucket=name), ("NoSuchBucketPolicy",))
        if v is not FAILED:
            entry["PolicyStatus"] = v["PolicyStatus"] if v else None
        v = get("GetBucketAcl", lambda: c.get_bucket_acl(Bucket=name))
        if v is not FAILED:
            entry["Acl"] = {"Grants": v.get("Grants", [])}
        v = get("GetBucketEncryption", lambda: c.get_bucket_encryption(Bucket=name), ("ServerSideEncryptionConfigurationNotFoundError",))
        if v is not FAILED:
            entry["Encryption"] = v["ServerSideEncryptionConfiguration"] if v else None
        v = get("GetBucketVersioning", lambda: c.get_bucket_versioning(Bucket=name))
        if v is not FAILED:
            entry["Versioning"] = {"Status": v.get("Status")}
        v = get("GetBucketLogging", lambda: c.get_bucket_logging(Bucket=name))
        if v is not FAILED:
            entry["Logging"] = v.get("LoggingEnabled")
        v = get("GetBucketTagging", lambda: c.get_bucket_tagging(Bucket=name), ("NoSuchTagSet",))
        if v is not FAILED:
            entry["Tags"] = {t["Key"]: t["Value"] for t in (v or {}).get("TagSet", [])}
        return entry

    # ----------------------------------------------------------------------- IAM
    def _collect_iam(self) -> dict[str, Any]:
        iam = self._client("iam")
        out: dict[str, Any] = {"users": [], "policies": []}
        summary = self._try("iam", "GetAccountSummary", lambda: iam.get_account_summary())
        if summary is not FAILED:
            out["account_summary"] = summary.get("SummaryMap", {})
        report = self._credential_report(iam)
        if report is not FAILED:
            out["root_credential_report"] = report

        policies = self._list_all("iam", "list_policies", "Policies", Scope="Local")
        for p in [] if policies is FAILED else policies:
            ver = self._try(
                "iam", "GetPolicyVersion",
                lambda p=p: iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"]),
                resource=p["Arn"],
            )
            if ver is FAILED:
                continue
            out["policies"].append({
                "PolicyName": p["PolicyName"], "Arn": p["Arn"], "AttachmentCount": p.get("AttachmentCount", 0),
                "IsAwsManaged": False, "Document": ver["PolicyVersion"]["Document"],
            })

        group_cache: dict[str, dict[str, Any]] = {}
        users = self._list_all("iam", "list_users", "Users")
        for u in [] if users is FAILED else users:
            out["users"].append(self._iam_user(iam, u, group_cache))
        self._collect_iam_extras(iam, out)
        return out

    def _credential_report(self, iam: ReadOnlyClient) -> Any:
        started = self._try("iam", "GenerateCredentialReport", lambda: iam.generate_credential_report())
        if started is FAILED:
            return FAILED
        for _ in range(15):
            res = self._try("iam", "GetCredentialReport", lambda: iam.get_credential_report(),
                            none_codes=("ReportInProgress", "ReportNotPresent", "ReportExpired"))
            if res is FAILED:
                return FAILED
            if res is not None:
                rows = csv.DictReader(io.StringIO(res["Content"].decode("utf-8")))
                for row in rows:
                    if row.get("user") == "<root_account>":
                        return dict(row)
                return FAILED
            time.sleep(1)
        self._issue("iam", "GetCredentialReport", "timeout", "Credential report was not ready in time", None, None)
        return FAILED

    def _iam_user(self, iam: ReadOnlyClient, u: dict[str, Any], group_cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
        name = u["UserName"]
        entry: dict[str, Any] = {"UserName": name, "Arn": u["Arn"], "UserId": u.get("UserId"),
                                 "CreateDate": _iso(u.get("CreateDate")), "PasswordLastUsed": _iso(u.get("PasswordLastUsed"))}

        def get(op: str, thunk: Callable[[], Any], none: tuple[str, ...] = ()) -> Any:
            return self._try("iam", op, thunk, resource=name, none_codes=none)

        profile = get("GetLoginProfile", lambda: iam.get_login_profile(UserName=name), ("NoSuchEntity",))
        if profile is not FAILED:
            entry["HasLoginProfile"] = profile is not None
        mfa = get("ListMFADevices", lambda: iam.list_mfa_devices(UserName=name))
        if mfa is not FAILED:
            entry["MfaDevices"] = mfa.get("MFADevices", [])
        keys = get("ListAccessKeys", lambda: iam.list_access_keys(UserName=name))
        if keys is not FAILED:
            entry["AccessKeys"] = []
            for k in keys.get("AccessKeyMetadata", []):
                last = get("GetAccessKeyLastUsed", lambda k=k: iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]))
                info = {} if last is FAILED else last.get("AccessKeyLastUsed", {})
                entry["AccessKeys"].append({
                    "AccessKeyId": k["AccessKeyId"], "Status": k["Status"], "CreateDate": _iso(k.get("CreateDate")),
                    "LastUsedDate": _iso(info.get("LastUsedDate")), "LastUsedService": info.get("ServiceName"),
                })
        att = get("ListAttachedUserPolicies", lambda: iam.list_attached_user_policies(UserName=name))
        if att is not FAILED:
            entry["AttachedPolicies"] = att.get("AttachedPolicies", [])
        entry["InlinePolicies"] = self._inline_docs(
            iam, "ListUserPolicies", lambda: iam.list_user_policies(UserName=name),
            lambda pn: iam.get_user_policy(UserName=name, PolicyName=pn), name,
        )
        groups = get("ListGroupsForUser", lambda: iam.list_groups_for_user(UserName=name))
        if groups is not FAILED:
            entry["Groups"] = []
            for g in groups.get("Groups", []):
                gname = g["GroupName"]
                if gname not in group_cache:
                    gatt = get("ListAttachedGroupPolicies", lambda gname=gname: iam.list_attached_group_policies(GroupName=gname))
                    group_cache[gname] = {
                        "GroupName": gname,
                        "AttachedPolicies": [] if gatt is FAILED else gatt.get("AttachedPolicies", []),
                        "InlinePolicies": self._inline_docs(
                            iam, "ListGroupPolicies", lambda gname=gname: iam.list_group_policies(GroupName=gname),
                            lambda pn, gname=gname: iam.get_group_policy(GroupName=gname, PolicyName=pn), gname,
                        ),
                    }
                entry["Groups"].append(group_cache[gname])
        return entry

    def _inline_docs(self, iam: ReadOnlyClient, list_op: str, list_call: Callable[[], Any],
                     get_call: Callable[[str], Any], resource: str) -> dict[str, Any]:
        listing = self._try("iam", list_op, list_call, resource=resource)
        docs: dict[str, Any] = {}
        if listing is FAILED:
            return docs
        for pn in listing.get("PolicyNames", []):
            doc = self._try("iam", list_op.replace("List", "Get").replace("Policies", "Policy"), lambda pn=pn: get_call(pn), resource=resource)
            if doc is not FAILED:
                docs[pn] = doc["PolicyDocument"]
        return docs

    # ----------------------------------------------------------------------- EC2
    def _collect_ec2(self, regions: list[str]) -> dict[str, Any]:
        groups: list[dict[str, Any]] = []
        for region in regions:
            ec2 = self._client("ec2", region)
            in_use: set[str] | None = set()
            try:
                for page in ec2.paginate("describe_network_interfaces"):
                    for eni in page.get("NetworkInterfaces", []):
                        in_use.update(g["GroupId"] for g in eni.get("Groups", []))
            except (ClientError, BotoCoreError) as exc:
                in_use = None
                self._issue("ec2", "DescribeNetworkInterfaces", "error", _describe_error(exc), region, None)
            try:
                for page in ec2.paginate("describe_security_groups"):
                    for sg in page.get("SecurityGroups", []):
                        entry = {k: sg.get(k) for k in ("GroupId", "GroupName", "Description", "VpcId", "IpPermissions", "Tags")}
                        entry["IpPermissions"] = sg.get("IpPermissions", [])
                        entry["IpPermissionsEgress"] = sg.get("IpPermissionsEgress", [])
                        entry["Tags"] = sg.get("Tags", [])
                        entry["Region"] = region
                        if in_use is not None:
                            entry["InUse"] = sg["GroupId"] in in_use
                        groups.append(entry)
            except (ClientError, BotoCoreError) as exc:
                kind = "permission_denied" if isinstance(exc, ClientError) and exc.response["Error"]["Code"] in _DENIED else "error"
                self._issue("ec2", "DescribeSecurityGroups", kind, _describe_error(exc), region, None)
        out: dict[str, Any] = {"security_groups": groups}
        self._collect_ec2_extras(regions, out)
        return out

    # ---------------------------------------------------------------- CloudTrail
    def _collect_cloudtrail(self) -> dict[str, Any]:
        """Query every enabled region so single-region trails elsewhere are not missed.
        If any call fails the section is withheld, so rules never claim 'no trail' on partial data."""
        regions = self._enabled or self.regions or [self._base_session().region_name or "us-east-1"]
        trails: dict[str, dict[str, Any]] = {}
        failed = False
        for region in regions:
            ct = self._client("cloudtrail", region)
            res = self._try("cloudtrail", "DescribeTrails", lambda ct=ct: ct.describe_trails(), region=region)
            if res is FAILED:
                failed = True
                continue
            for t in res.get("trailList", []):
                trails.setdefault(t.get("TrailARN", t["Name"]), t)
        if failed:
            return {}
        out = []
        for arn, t in trails.items():
            home = t.get("HomeRegion") or regions[0]
            entry = {k: t.get(k) for k in ("Name", "TrailARN", "HomeRegion", "S3BucketName", "IsMultiRegionTrail", "IsOrganizationTrail",
                                          "LogFileValidationEnabled", "KmsKeyId", "CloudWatchLogsLogGroupArn")}
            owned = f":{self.account_id}:" in arn
            if owned:
                status = self._try("cloudtrail", "GetTrailStatus", lambda arn=arn, home=home: self._client("cloudtrail", home).get_trail_status(Name=arn),
                                   region=home, resource=t["Name"])
                if status is FAILED:
                    return {}
                entry["IsLogging"] = bool(status.get("IsLogging"))
                if status.get("LatestDeliveryError"):
                    entry["LatestDeliveryError"] = status["LatestDeliveryError"]
            out.append(entry)
        self._monitoring = self._collect_monitoring(out)
        return {"trails": out}


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        return f"{err.get('Code', 'Error')}: {err.get('Message', '')}"[:300]
    return f"{type(exc).__name__}: {str(exc)[:200]}"
