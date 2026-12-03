from __future__ import annotations

from datetime import timedelta

from ...models import AwsAccount, IamRole, IamUser
from ...policy_analysis import HIGH_IMPACT_SERVICES
from . import CheckResult, RuleContext, check


@check("iam_password_policy")
def iam_password_policy(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or not res.password_policy_known:
        return None
    min_len, min_reuse = int(ctx.params.get("min_length", 14)), int(ctx.params.get("min_reuse_prevention", 24))
    pol = res.password_policy
    if pol is None:
        return CheckResult(summary="No custom IAM password policy is set (AWS defaults apply: 8 characters, no complexity)",
                           evidence={"password_policy": "default", "minimum_length": 8})
    problems = []
    if int(pol.get("MinimumPasswordLength", 0)) < min_len:
        problems.append(f"minimum length {pol.get('MinimumPasswordLength', 0)} < {min_len}")
    for key, label in (("RequireUppercaseCharacters", "uppercase"), ("RequireLowercaseCharacters", "lowercase"),
                       ("RequireNumbers", "numbers"), ("RequireSymbols", "symbols")):
        if not pol.get(key):
            problems.append(f"{label} not required")
    if int(pol.get("PasswordReusePrevention", 0) or 0) < min_reuse:
        problems.append(f"password reuse prevention {pol.get('PasswordReusePrevention', 0) or 0} < {min_reuse}")
    if not problems:
        return None
    return CheckResult(summary="IAM password policy is weak: " + "; ".join(problems), evidence={"problems": problems, "password_policy": pol})


@check("iam_unused_password")
def iam_unused_password(res, ctx: RuleContext):
    if not isinstance(res, IamUser) or not res.password_enabled:
        return None
    days = int(ctx.params.get("max_days", 90))
    ref = res.password_last_used or res.created_at
    if ref is None or ctx.now - ref <= timedelta(days=days):
        return None
    return CheckResult(summary=f"Console password {'last used' if res.password_last_used else 'never used since creation'} more than {days} days ago",
                       evidence={"password_last_used": res.password_last_used, "created_at": res.created_at, "threshold_days": days,
                                 "idle_days": (ctx.now - ref).days})


@check("iam_unused_key")
def iam_unused_key(res, ctx: RuleContext):
    if not isinstance(res, IamUser):
        return None
    days = int(ctx.params.get("max_days", 90))
    stale = []
    for k in res.access_keys:
        if not k.active:
            continue
        ref = k.last_used_at or k.created_at
        if ref is not None and ctx.now - ref > timedelta(days=days):
            stale.append({"access_key_id": k.access_key_id, "last_used": k.last_used_at, "created_at": k.created_at, "idle_days": (ctx.now - ref).days})
    if not stale:
        return None
    return CheckResult(summary=f"{len(stale)} active access key(s) unused for more than {days} days", evidence={"keys": stale, "threshold_days": days},
                       context={"access_key_id": stale[0]["access_key_id"]})


@check("iam_inactive_key")
def iam_inactive_key(res, ctx: RuleContext):
    if not isinstance(res, IamUser):
        return None
    keys = [k.access_key_id for k in res.access_keys if not k.active]
    if not keys:
        return None
    return CheckResult(summary=f"{len(keys)} inactive access key(s) have not been deleted", evidence={"inactive_keys": keys}, context={"access_key_id": keys[0]})


@check("iam_privesc")
def iam_privesc(res, ctx: RuleContext):
    if not isinstance(res, (IamUser, IamRole)) or not res.privesc_methods:
        return None
    return CheckResult(
        summary=f"Policies allow {len(res.privesc_methods)} IAM privilege-escalation path(s) on all resources",
        evidence={"methods": res.privesc_methods, "analysis": "static analysis of policy documents; SCPs, permission boundaries and conditions are not evaluated"},
        confidence="medium")


@check("iam_service_wildcard")
def iam_service_wildcard(res, ctx: RuleContext):
    if not isinstance(res, (IamUser, IamRole)) or not res.service_wildcards:
        return None
    high = sorted(a for a in res.service_wildcards if a.split(":")[0] in HIGH_IMPACT_SERVICES)
    return CheckResult(summary=f"Policies allow service-wide actions on all resources: {', '.join(sorted(res.service_wildcards))}",
                       evidence={"service_wildcards": res.service_wildcards, "high_impact": high},
                       risk_flags={"high_impact_service": f"Includes high-impact service(s): {', '.join(high)}"} if high else {})


@check("iam_secrets_read_all")
def iam_secrets_read_all(res, ctx: RuleContext):
    if not isinstance(res, (IamUser, IamRole)) or not res.secrets_read_via:
        return None
    return CheckResult(summary="Identity can read the value of every secret/parameter (GetSecretValue / GetParameter on *)",
                       evidence={"granted_by": res.secrets_read_via})


@check("iam_role_public_trust")
def iam_role_public_trust(res, ctx: RuleContext):
    if not isinstance(res, IamRole) or not res.trusts_public:
        return None
    return CheckResult(summary="Role trust policy allows ANY AWS principal to assume it (Principal '*', no condition)", evidence={"trusts_public": True})


@check("iam_role_cross_account_trust")
def iam_role_cross_account_trust(res, ctx: RuleContext):
    if not isinstance(res, IamRole):
        return None
    risky = [t for t in res.external_trusts if t["account"] not in ctx.trusted_accounts and not t["org_restricted"]
             and not (t["has_external_id"] or t["mfa_required"])]
    if not risky:
        return None
    return CheckResult(summary="Role is assumable by other AWS account(s) with no ExternalId, MFA or organization condition: "
                       + ", ".join(sorted({t["account"] for t in risky})),
                       evidence={"external_trusts": risky, "trusted_accounts_configured": sorted(ctx.trusted_accounts)}, cross_account=True)


@check("iam_service_role_excessive")
def iam_service_role_excessive(res, ctx: RuleContext):
    if not isinstance(res, IamRole) or not res.is_service_role or not (res.is_admin or res.privesc_methods):
        return None
    return CheckResult(summary=f"Role assumable by {', '.join(res.service_principals)} has "
                       + ("administrator access" if res.is_admin else "privilege-escalation permissions"),
                       evidence={"service_principals": res.service_principals, "is_admin": res.is_admin,
                                 "admin_policies": [g.policy_name for g in res.admin_grants], "privesc_methods": sorted(res.privesc_methods)})
