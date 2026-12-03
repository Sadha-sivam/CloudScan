"""Risk assessment: contextual severity adjustment, risk score and account posture score."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .models import ResourceBase, RiskAdjustment, S3Bucket, Severity

if TYPE_CHECKING:
    from .rules.schema import RuleDefinition

SEVERITY_SCORE = {
    Severity.CRITICAL: 90,
    Severity.HIGH: 70,
    Severity.MEDIUM: 45,
    Severity.LOW: 20,
    Severity.INFO: 5,
}
POSTURE_WEIGHT = {Severity.CRITICAL: 15, Severity.HIGH: 8, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}
_SENSITIVE = {"confidential", "restricted", "sensitive", "pii", "secret"}


def _triggered(when: str, resource: ResourceBase, evidence: dict[str, Any]) -> str | None:
    """Return a human-readable reason if the modifier condition holds, else None."""
    if when == "sensitive_data" and isinstance(resource, S3Bucket):
        tags = {k.lower(): v.lower() for k, v in resource.tags.items()}
        value = tags.get("data-classification") or tags.get("classification")
        if value in _SENSITIVE:
            return f"Bucket is tagged data-classification={value}"
    elif when == "unused_resource" and evidence.get("in_use") is False:
        return "Security group is not attached to any network interface"
    elif when == "admin_identity" and evidence.get("is_admin") is True:
        return "Identity has administrator privileges"
    elif when == "console_without_mfa" and evidence.get("console_without_mfa") is True:
        return "Administrator can sign in to the console without MFA"
    flags = evidence.get("risk_flags")
    if isinstance(flags, dict) and when in flags:
        return str(flags[when])
    return None


def assess(rule: RuleDefinition, resource: ResourceBase, evidence: dict[str, Any]):
    """Return (final severity, risk score, adjustments)."""
    adjustments: list[RiskAdjustment] = []
    sev = rule.severity
    for mod in rule.risk_modifiers:
        reason = _triggered(mod.when, resource, evidence)
        if reason:
            adjustments.append(RiskAdjustment(reason=reason, delta=mod.delta))
    total = sum(a.delta for a in adjustments)
    total = max(-1, min(1, total))  # never move more than one level
    sev = rule.severity.shifted(total)
    score = SEVERITY_SCORE[sev]
    return sev, score, adjustments


def posture_score(severities: list[Severity]) -> int:
    """100 for a clean account, falling smoothly as weighted findings accumulate (never negative)."""
    penalty = sum(POSTURE_WEIGHT[s] for s in severities)
    return round(100 / (1 + penalty / 40))


def severity_counts(severities: list[Severity]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for s in severities:
        counts[s.value] += 1
    return counts
