"""Static analysis of IAM, resource and trust policy documents.

This is *policy-document* analysis: it does not evaluate SCPs, permission boundaries, session policies or
resource policies on the target, so results describe what a policy grants, not a proven effective permission.
Findings that depend on this analysis say so in their evidence.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_ACCOUNT_RE = re.compile(r"(?<!\d)(\d{12})(?!\d)")


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def iter_statements(document: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(document, dict):
        return
    for stmt in as_list(document.get("Statement")):
        if isinstance(stmt, dict):
            yield stmt


# ------------------------------------------------------------------ admin / public / principals
def statement_is_admin(stmt: dict[str, Any]) -> bool:
    """Allow + Action '*' + Resource '*' is full administrator access."""
    if stmt.get("Effect") != "Allow" or "NotAction" in stmt or "NotResource" in stmt:
        return False
    actions = [str(a) for a in as_list(stmt.get("Action"))]
    resources = [str(r) for r in as_list(stmt.get("Resource"))]
    return any(a in ("*", "*:*") for a in actions) and "*" in resources


def admin_statements(document: Any) -> list[dict[str, Any]]:
    return [s for s in iter_statements(document) if statement_is_admin(s)]


def policy_is_admin(document: Any) -> bool:
    return bool(admin_statements(document))


def statement_has_public_principal(stmt: dict[str, Any]) -> bool:
    if stmt.get("Effect") != "Allow" or "NotPrincipal" in stmt:
        return False
    principal = stmt.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in [str(p) for p in as_list(principal.get("AWS"))]
    return False


def condition_keys(stmt: dict[str, Any]) -> set[str]:
    """Lower-cased condition keys used anywhere in the statement's Condition block."""
    keys: set[str] = set()
    cond = stmt.get("Condition")
    if isinstance(cond, dict):
        for block in cond.values():
            if isinstance(block, dict):
                keys.update(str(k).lower() for k in block)
    return keys


def condition_values(stmt: dict[str, Any], key: str) -> list[str]:
    out: list[str] = []
    cond = stmt.get("Condition")
    if isinstance(cond, dict):
        for block in cond.values():
            if isinstance(block, dict):
                for k, v in block.items():
                    if str(k).lower() == key.lower():
                        out.extend(str(x) for x in as_list(v))
    return out


def account_of(principal: str) -> str | None:
    """Account ID of an IAM principal ARN or a bare 12-digit account ID; None for anything else."""
    p = principal.strip()
    if re.fullmatch(r"\d{12}", p):
        return p
    m = re.match(r"arn:[^:]*:iam::(\d{12}):", p)
    return m.group(1) if m else None


@dataclass
class PrincipalInfo:
    public: bool = False
    accounts: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)
    federated: set[str] = field(default_factory=set)
    other: set[str] = field(default_factory=set)


def principal_info(stmt: dict[str, Any]) -> PrincipalInfo:
    info = PrincipalInfo()
    principal = stmt.get("Principal")
    if principal == "*":
        info.public = True
        return info
    if not isinstance(principal, dict):
        return info
    for kind, values in principal.items():
        for v in as_list(values):
            v = str(v)
            if kind == "AWS":
                if v == "*":
                    info.public = True
                elif (acct := account_of(v)) is not None:
                    info.accounts.add(acct)
                else:
                    info.other.add(v)  # e.g. an unresolved "AIDA..." principal ID of a deleted identity
            elif kind == "Service":
                info.services.add(v)
            elif kind == "Federated":
                info.federated.add(v)
            else:
                info.other.add(v)
    return info


_ORG_KEYS = {"aws:principalorgid", "aws:principalorgpaths", "aws:sourceorgid", "aws:sourceorgpaths"}
_SOURCE_RESTRICT_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip",
                         "aws:principalarn", "aws:principalaccount", "aws:userid", "aws:sourceowner", "aws:calledvia",
                         "kms:viaservice", "kms:callerAccount".lower(), "aws:resourceaccount", "aws:resourceorgid"}


def public_statements(document: Any) -> list[dict[str, Any]]:
    """Allow statements whose principal is "*". ``restricted`` is True when a recognised source condition narrows them."""
    out = []
    for stmt in iter_statements(document):
        if not statement_has_public_principal(stmt):
            continue
        actions = [str(a) for a in as_list(stmt.get("Action"))]
        keys = condition_keys(stmt)
        out.append({
            "sid": stmt.get("Sid"),
            "actions": actions,
            "resources": [str(r) for r in as_list(stmt.get("Resource"))],
            "has_condition": bool(stmt.get("Condition")),
            "restricted": bool(keys & (_SOURCE_RESTRICT_KEYS | _ORG_KEYS)),
            "write": any(_action_is_write(a) for a in actions),
        })
    return out


def external_statements(document: Any, own_account: str | None, trusted: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Allow statements granting access to specific *other* accounts (public "*" is reported by public_statements)."""
    trusted_set = set(trusted)
    out = []
    for stmt in iter_statements(document):
        if stmt.get("Effect") != "Allow":
            continue
        info = principal_info(stmt)
        ext = sorted(a for a in info.accounts if a != own_account and a not in trusted_set)
        if not ext:
            continue
        keys = condition_keys(stmt)
        out.append({
            "sid": stmt.get("Sid"),
            "accounts": ext,
            "actions": [str(a) for a in as_list(stmt.get("Action"))],
            "has_condition": bool(stmt.get("Condition")),
            "org_restricted": bool(keys & _ORG_KEYS),
        })
    return out


def _action_is_write(action: str) -> bool:
    a = action.lower()
    if a in ("*", "s3:*"):
        return True
    return a.split(":", 1)[-1].startswith(("put", "delete", "replicate", "restore", "abort"))


def enforces_secure_transport(document: Any) -> bool:
    """True if a bucket policy contains an unconditional-principal Deny on aws:SecureTransport=false covering all S3 actions
    on the objects. Partial coverage (specific actions only) is deliberately not accepted."""
    for stmt in iter_statements(document):
        if stmt.get("Effect") != "Deny":
            continue
        principal = stmt.get("Principal")
        if not (principal == "*" or (isinstance(principal, dict) and "*" in [str(x) for x in as_list(principal.get("AWS"))])):
            continue
        cond = stmt.get("Condition")
        if not isinstance(cond, dict):
            continue
        flag = False
        for op, block in cond.items():
            if str(op).lower().startswith("bool") and isinstance(block, dict):
                for k, v in block.items():
                    if str(k).lower() == "aws:securetransport" and any(str(x).lower() == "false" for x in as_list(v)):
                        flag = True
        if not flag:
            continue
        actions = [str(a).lower() for a in as_list(stmt.get("Action"))]
        resources = [str(r) for r in as_list(stmt.get("Resource"))]
        if any(a in ("*", "s3:*") for a in actions) and any(r == "*" or r.endswith("/*") for r in resources):
            return True
    return False


# ------------------------------------------------------------------ IAM permission analysis
@lru_cache(maxsize=4096)
def _glob(pattern: str) -> re.Pattern[str]:
    return re.compile("^" + re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", ".") + "$")


def action_matches(pattern: str, action: str) -> bool:
    return bool(_glob(pattern).match(action.lower()))


def _resource_is_wide(resources: list[str]) -> bool:
    for r in resources:
        if r == "*":
            return True
        if r.startswith("arn:") and ":iam::" in r and (r.endswith(":*") or r.endswith("/*")):
            return True
    return False


@dataclass
class _Allow:
    actions: list[str]
    wide: bool
    conditional: bool
    policy: str


@dataclass
class _Deny:
    actions: list[str]


# Documented IAM privilege-escalation methods (a well-known public catalogue of IAM abuse paths). Each method
# lists the actions that must ALL be allowed (on a wide resource) for the path to exist.
PRIVESC_METHODS: dict[str, tuple[str, ...]] = {
    "iam:CreatePolicyVersion": ("iam:CreatePolicyVersion",),
    "iam:SetDefaultPolicyVersion": ("iam:SetDefaultPolicyVersion",),
    "iam:AttachUserPolicy": ("iam:AttachUserPolicy",),
    "iam:AttachGroupPolicy": ("iam:AttachGroupPolicy",),
    "iam:AttachRolePolicy": ("iam:AttachRolePolicy",),
    "iam:PutUserPolicy": ("iam:PutUserPolicy",),
    "iam:PutGroupPolicy": ("iam:PutGroupPolicy",),
    "iam:PutRolePolicy": ("iam:PutRolePolicy",),
    "iam:AddUserToGroup": ("iam:AddUserToGroup",),
    "iam:UpdateAssumeRolePolicy": ("iam:UpdateAssumeRolePolicy",),
    "iam:CreateAccessKey": ("iam:CreateAccessKey",),
    "iam:CreateLoginProfile": ("iam:CreateLoginProfile",),
    "iam:UpdateLoginProfile": ("iam:UpdateLoginProfile",),
    "iam:PassRole+ec2:RunInstances": ("iam:PassRole", "ec2:RunInstances"),
    "iam:PassRole+lambda:CreateFunction+InvokeFunction": ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
    "iam:PassRole+cloudformation:CreateStack": ("iam:PassRole", "cloudformation:CreateStack"),
    "lambda:UpdateFunctionCode": ("lambda:UpdateFunctionCode",),
}

# Services where "<svc>:*" on every resource is a high-impact grant on its own.
HIGH_IMPACT_SERVICES = frozenset({"iam", "sts", "kms", "organizations", "cloudtrail", "secretsmanager", "ssm", "account"})
WILDCARD_SERVICES = HIGH_IMPACT_SERVICES | {"ec2", "s3", "lambda", "rds", "dynamodb", "cloudformation", "ecr", "ecs", "eks", "sns", "sqs", "logs"}
SECRET_READ_ACTIONS = ("secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath")


@dataclass
class PrincipalAnalysis:
    privesc: dict[str, list[str]] = field(default_factory=dict)  # method -> policy names
    conditional_methods: set[str] = field(default_factory=set)
    service_wildcards: dict[str, list[str]] = field(default_factory=dict)
    secrets_read_via: list[str] = field(default_factory=list)


def analyze_principal(policies: Iterable[tuple[str, Any]]) -> PrincipalAnalysis:
    """Analyse the union of a principal's policy documents (name, document).

    Explicit Deny statements with Resource "*" and no Condition remove the matching action. NotAction/NotResource
    statements are not expanded (reported as unknown rather than guessed). Principals that are already full
    administrators are skipped by callers: every path is trivially available to them.
    """
    allows: list[_Allow] = []
    denies: list[_Deny] = []
    for name, doc in policies:
        for stmt in iter_statements(doc):
            effect = stmt.get("Effect")
            if "NotAction" in stmt or "NotResource" in stmt:
                continue
            actions = [str(a) for a in as_list(stmt.get("Action"))]
            resources = [str(r) for r in as_list(stmt.get("Resource"))]
            if effect == "Allow":
                allows.append(_Allow(actions, _resource_is_wide(resources), bool(stmt.get("Condition")), name))
            elif effect == "Deny" and not stmt.get("Condition") and "*" in resources:
                denies.append(_Deny(actions))

    def denied(action: str) -> bool:
        return any(action_matches(p, action) for d in denies for p in d.actions)

    def granting(action: str) -> list[_Allow]:
        if denied(action):
            return []
        return [a for a in allows if a.wide and any(action_matches(p, action) for p in a.actions)]

    out = PrincipalAnalysis()
    for method, needed in PRIVESC_METHODS.items():
        grants = [granting(a) for a in needed]
        if all(grants):
            names = sorted({a.policy for g in grants for a in g})
            out.privesc[method] = names
            if any(all(a.conditional for a in g) for g in grants):
                out.conditional_methods.add(method)
    # <service>:* on every resource
    for a in allows:
        if not a.wide:
            continue
        for pat in a.actions:
            if pat.endswith(":*") and ":" in pat:
                svc = pat.split(":", 1)[0].lower()
                if svc in WILDCARD_SERVICES and not denied(pat):
                    out.service_wildcards.setdefault(f"{svc}:*", [])
                    if a.policy not in out.service_wildcards[f"{svc}:*"]:
                        out.service_wildcards[f"{svc}:*"].append(a.policy)
    # can read every secret / parameter
    for act in SECRET_READ_ACTIONS:
        for a in granting(act):
            if a.policy not in out.secrets_read_via:
                out.secrets_read_via.append(a.policy)
    return out
