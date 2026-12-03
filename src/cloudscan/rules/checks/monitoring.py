from __future__ import annotations

import re

from ...models import CloudTrailTrail, S3Bucket, SecurityMonitoring
from . import CheckResult, RuleContext, check


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text or "").lower()


# CIS AWS Foundations 4.x metric filters: control id -> (title, all of these normalised tokens must appear in the filter pattern)
CIS_FILTERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "unauthorized-api-calls": ("Unauthorized API calls", ("unauthorizedoperation", "accessdenied")),
    "console-login-without-mfa": ("Console sign-in without MFA", ("consolelogin", "mfaused", "!=\"yes\"")),
    "root-account-usage": ("Root account usage", ("useridentity.type", "\"root\"", "awsserviceevent")),
    "iam-policy-changes": ("IAM policy changes", ("deleteuserpolicy", "putrolepolicy", "createpolicy", "attachuserpolicy")),
    "cloudtrail-config-changes": ("CloudTrail configuration changes", ("createtrail", "updatetrail", "deletetrail", "stoplogging")),
    "console-auth-failures": ("Console authentication failures", ("consolelogin", "failedauthentication")),
    "cmk-disable-or-deletion": ("Customer key disabled or scheduled for deletion", ("disablekey", "schedulekeydeletion")),
    "s3-bucket-policy-changes": ("S3 bucket policy changes", ("putbucketacl", "putbucketpolicy", "deletebucketpolicy")),
    "config-changes": ("AWS Config configuration changes", ("stopconfigurationrecorder", "deleteconfigurationrecorder")),
    "security-group-changes": ("Security group changes", ("authorizesecuritygroupingress", "revokesecuritygroupingress", "createsecuritygroup")),
    "nacl-changes": ("Network ACL changes", ("createnetworkacl", "replacenetworkaclentry", "deletenetworkacl")),
    "network-gateway-changes": ("Network gateway changes", ("createcustomergateway", "attachinternetgateway", "deleteinternetgateway")),
    "route-table-changes": ("Route table changes", ("createroutetable", "replaceroute", "deleteroutetable")),
    "vpc-changes": ("VPC changes", ("createvpc", "deletevpc", "modifyvpcattribute")),
}


def _matching_filters(res: SecurityMonitoring, tokens: tuple[str, ...]) -> list[dict]:
    return [f for f in res.filters if all(t in _norm(f.get("pattern", "")) for t in tokens)]


@check("cis_metric_filters_missing")
def cis_metric_filters_missing(res, ctx: RuleContext):
    if not isinstance(res, SecurityMonitoring) or not res.log_group_arn:
        return None
    out = []
    for cid, (title, tokens) in CIS_FILTERS.items():
        if not _matching_filters(res, tokens):
            out.append(CheckResult(
                summary=f"No CloudWatch metric filter for: {title}",
                evidence={"control": cid, "log_group": res.log_group_arn, "filters_inspected": len(res.filters), "expected_pattern_terms": list(tokens)},
                context={"control": cid, "log_group": res.log_group_arn}, discriminator=cid))
    return out or None


@check("cis_metric_alarms_missing")
def cis_metric_alarms_missing(res, ctx: RuleContext):
    if not isinstance(res, SecurityMonitoring) or not res.log_group_arn:
        return None
    out = []
    for cid, (title, tokens) in CIS_FILTERS.items():
        flts = _matching_filters(res, tokens)
        if not flts:
            continue  # reported by the missing-filter rule
        ok = any(a.get("has_actions") and a.get("metric_name") == f.get("metric_name") and a.get("namespace") == f.get("namespace")
                 for f in flts for a in res.alarms)
        if not ok:
            out.append(CheckResult(
                summary=f"Metric filter exists for '{title}' but no CloudWatch alarm with an action is attached to it",
                evidence={"control": cid, "metric_filters": [f.get("name") for f in flts], "alarms_inspected": len(res.alarms)},
                context={"control": cid}, discriminator=cid))
    return out or None


@check("trail_not_encrypted")
def trail_not_encrypted(res, ctx: RuleContext):
    if not isinstance(res, CloudTrailTrail) or res.kms_key_id or res.is_logging is False:
        return None
    return CheckResult(summary="Trail log files are not encrypted with a KMS key (SSE-S3 only)", evidence={"trail": res.name, "kms_key_id": None})


@check("trail_no_cloudwatch")
def trail_no_cloudwatch(res, ctx: RuleContext):
    if not isinstance(res, CloudTrailTrail) or res.cloudwatch_log_group_arn or res.is_logging is False:
        return None
    return CheckResult(summary="Trail does not deliver events to CloudWatch Logs", evidence={"trail": res.name, "cloudwatch_logs": None})


@check("trail_delivery_error")
def trail_delivery_error(res, ctx: RuleContext):
    if not isinstance(res, CloudTrailTrail) or not res.latest_delivery_error:
        return None
    return CheckResult(summary="Trail reports a log delivery error", evidence={"trail": res.name, "latest_delivery_error": res.latest_delivery_error})


def _bucket(res: CloudTrailTrail, ctx: RuleContext) -> S3Bucket | None:
    return ctx.lookup("s3_bucket", "name", region_attr=None).get((None, res.s3_bucket)) if res.s3_bucket else None


@check("trail_bucket_public")
def trail_bucket_public(res, ctx: RuleContext):
    b = _bucket(res, ctx) if isinstance(res, CloudTrailTrail) else None
    if b is None or not (b.public_via_policy or b.public_via_acl):
        return None
    return CheckResult(summary=f"CloudTrail log bucket {b.name} is publicly accessible",
                       evidence={"trail": res.name, "bucket": b.name, "public_via_policy": b.public_via_policy, "public_via_acl": b.public_via_acl})


@check("trail_bucket_no_logging")
def trail_bucket_no_logging(res, ctx: RuleContext):
    b = _bucket(res, ctx) if isinstance(res, CloudTrailTrail) else None
    if b is None or b.logging_enabled is not False:
        return None
    return CheckResult(summary=f"S3 server access logging is disabled on CloudTrail log bucket {b.name}",
                       evidence={"trail": res.name, "bucket": b.name, "logging_enabled": False})
