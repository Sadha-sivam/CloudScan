from __future__ import annotations

from ...models import AwsAccount, IamPolicy, IamUser
from ...policy_analysis import admin_statements
from . import CheckResult, RuleContext, check


@check("iam_wildcard_policy")
def iam_wildcard_policy(res, ctx: RuleContext):
    if not isinstance(res, IamPolicy) or res.is_aws_managed or not res.document:
        return None
    stmts = admin_statements(res.document)
    if not stmts:
        return None
    return CheckResult(
        summary="Customer-managed policy allows Action '*' on Resource '*'",
        evidence={"admin_statements": stmts, "attachment_count": res.attachment_count, "is_aws_managed": False},
    )


@check("iam_admin_user")
def iam_admin_user(res, ctx: RuleContext):
    if not isinstance(res, IamUser) or not res.is_admin:
        return None
    return CheckResult(
        summary="User holds full administrator privileges",
        evidence={
            "admin_via": [{"policy": g.policy_name, "source": g.source} for g in res.admin_grants],
            "is_admin": True,
            "console_without_mfa": res.console_without_mfa,
        },
    )


@check("iam_user_mfa")
def iam_user_mfa(res, ctx: RuleContext):
    if not isinstance(res, IamUser) or not res.console_without_mfa:
        return None
    return CheckResult(
        summary="User can sign in to the console but has no MFA device",
        evidence={"password_enabled": True, "mfa_enabled": False, "is_admin": res.is_admin},
    )


@check("iam_old_access_keys")
def iam_old_access_keys(res, ctx: RuleContext):
    if not isinstance(res, IamUser):
        return None
    max_age = int(ctx.params.get("max_age_days", 90))
    old = []
    for key in res.access_keys:
        if not key.active or key.created_at is None:
            continue
        age = (ctx.now - key.created_at).days
        if age > max_age:
            old.append({
                "access_key_id": key.access_key_id,
                "age_days": age,
                "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
            })
    if not old:
        return None
    return CheckResult(
        summary=f"{len(old)} active access key(s) older than {max_age} days",
        evidence={"old_keys": old, "max_age_days": max_age, "is_admin": res.is_admin},
        context={"access_key_id": old[0]["access_key_id"], "max_age_days": max_age},
    )


@check("iam_root_mfa")
def iam_root_mfa(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or res.root_mfa_enabled is not False:
        return None
    return CheckResult(summary="MFA is not enabled for the root user", evidence={"root_mfa_enabled": False})


@check("iam_root_access_keys")
def iam_root_access_keys(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or res.root_access_keys_present is not True:
        return None
    return CheckResult(summary="The root user has access keys", evidence={"root_access_keys_present": True})


@check("iam_root_recent_use")
def iam_root_recent_use(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or not res.root_credential_report_available or not res.root_last_used_at:
        return None
    window = int(ctx.params.get("window_days", 30))
    days = (ctx.now - res.root_last_used_at).days
    if days > window:
        return None
    return CheckResult(
        summary=f"The root user was used {days} day(s) ago",
        evidence={
            "root_last_used_at": res.root_last_used_at.isoformat(),
            "days_since_last_use": days,
            "window_days": window,
        },
    )


@check("iam_too_many_admins")
def iam_too_many_admins(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount):
        return None
    threshold = int(ctx.params.get("max_admin_users", 3))
    admins = sorted(u.name for u in ctx.of_type("iam_user") if u.is_admin)
    if len(admins) <= threshold:
        return None
    return CheckResult(
        summary=f"{len(admins)} IAM users have administrator access (threshold {threshold})",
        evidence={"admin_user_count": len(admins), "threshold": threshold, "admin_users": admins},
    )


@check("iam_direct_policies")
def iam_direct_policies(res, ctx: RuleContext):
    if not isinstance(res, IamUser) or not res.direct_grants:
        return None
    return CheckResult(
        summary="Permissions are attached directly to the user instead of through a group or role",
        evidence={"directly_attached_policies": [g.policy_name for g in res.direct_grants]},
    )
