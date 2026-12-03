from __future__ import annotations

from ...models import S3Bucket
from . import CheckResult, RuleContext, check


@check("s3_public_access")
def s3_public_access(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or not (res.public_via_policy or res.public_via_acl):
        return None
    paths = [p for p, on in (("bucket policy", res.public_via_policy), ("ACL", res.public_via_acl)) if on]
    return CheckResult(
        summary=f"Bucket is publicly accessible via its {' and '.join(paths)}"
        + (" and allows public WRITE access" if res.public_write else ""),
        evidence={
            "public_via_policy": res.public_via_policy,
            "public_via_acl": res.public_via_acl,
            "public_write": res.public_write,
            "effective_block_public_access": res.effective_pab.model_dump(),
            "account_level_block_public_access": "read" if res.account_pab_known else "unknown (could not be read)",
            "policy_statements": res.public_policy_statements,
            "acl_grants": [g.model_dump() for g in res.acl_public_grants],
        },
        confidence="high" if res.account_pab_known else "medium",
    )


@check("s3_block_public_access")
def s3_block_public_access(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or not res.public_access_block_known:
        return None
    pab = res.effective_pab  # bucket OR account level, per setting
    if pab.fully_enabled:
        return None
    if not res.account_pab_known:
        return None  # account-level state unknown: cannot prove the bucket is uncovered (rule 'requires' marks it unverifiable)
    return CheckResult(
        summary="S3 Block Public Access is "
        + ("not configured" if res.public_access_block is None else "only partially enabled")
        + " on this bucket and not fully enabled at account level",
        evidence={
            "bucket_level": res.bucket_pab.model_dump(),
            "effective": pab.model_dump(),
            "missing_settings": pab.missing_settings,
            "account_level_block_public_access": "not fully enabled",
        },
    )


@check("s3_encryption")
def s3_encryption(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or res.encryption_enabled is not False:
        return None
    return CheckResult(
        summary="No default server-side encryption configuration was found",
        evidence={"encryption_configured": False},
    )


@check("s3_versioning")
def s3_versioning(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or res.versioning_status not in ("Disabled", "Suspended"):
        return None
    return CheckResult(
        summary=f"Bucket versioning is {res.versioning_status.lower()}",
        evidence={"versioning_status": res.versioning_status},
    )


@check("s3_logging")
def s3_logging(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or res.logging_enabled is not False:
        return None
    return CheckResult(summary="Server access logging is disabled", evidence={"logging_enabled": False})


@check("s3_secure_transport")
def s3_secure_transport(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or res.secure_transport_enforced is not False:
        return None
    return CheckResult(
        summary="Bucket policy does not deny requests made without TLS (aws:SecureTransport=false)",
        evidence={"secure_transport_enforced": False},
    )


@check("s3_cross_account")
def s3_cross_account(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket):
        return None
    stmts = [s for s in res.external_policy_statements
             if not s["org_restricted"] and not set(s["accounts"]) <= ctx.trusted_accounts]
    if not stmts:
        return None
    accounts = sorted({a for s in stmts for a in s["accounts"] if a not in ctx.trusted_accounts})
    return CheckResult(
        summary=f"Bucket policy grants access to {len(accounts)} other AWS account(s): {', '.join(accounts)}",
        evidence={"external_accounts": accounts, "statements": stmts, "trusted_accounts_configured": sorted(ctx.trusted_accounts)},
        cross_account=True,
        risk_flags={"unconditioned": "Grant has no Condition restricting the other account"} if any(not s["has_condition"] for s in stmts) else {},
    )


@check("s3_cloudtrail_object_lock")
def s3_cloudtrail_object_lock(res, ctx: RuleContext):
    if not isinstance(res, S3Bucket) or not res.cloudtrail_trails or res.object_lock_enabled is not False:
        return None
    return CheckResult(
        summary=f"CloudTrail log bucket (trail(s): {', '.join(res.cloudtrail_trails)}) has no S3 Object Lock",
        evidence={"cloudtrail_trails": res.cloudtrail_trails, "object_lock_enabled": False},
    )
