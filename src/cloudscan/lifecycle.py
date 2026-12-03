"""Finding lifecycle: New / Still open / Reopened / Resolved / Unable to verify.

Core safety rule: a finding is only ever marked RESOLVED when every API read its rule depends on succeeded for the
finding's account, region and resource in this scan. Anything else is UNVERIFIED and the finding is carried forward
unchanged until a later scan can actually check it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .models import CollectionIssue, CollectionResult, Finding, FindingStatus, ResolvedFinding, SuppressedFinding
from .rules.schema import RuleDefinition

_WHOLE_SERVICE_OPS = {"*", "collect"}


@dataclass
class StateRow:
    """Persistent lifecycle state of one finding (per scope), kept in the finding_state table."""

    fingerprint: str
    status: str  # OPEN | UNVERIFIED | SUPPRESSED | RESOLVED
    first_seen_at: datetime
    first_seen_scan_id: int | None
    last_seen_at: datetime
    last_seen_scan_id: int | None
    reopened_count: int = 0
    unverified_since_scan_id: int | None = None
    resolved_at: datetime | None = None
    finding: Finding | None = None  # last full finding payload (OPEN / UNVERIFIED / SUPPRESSED)


@dataclass
class Outcome:
    resolved: list[ResolvedFinding] = field(default_factory=list)
    unverified: list[ResolvedFinding] = field(default_factory=list)
    rows: list[StateRow] = field(default_factory=list)  # rows to upsert


def issue_blocks(issue: CollectionIssue, rule: RuleDefinition, finding: Finding) -> bool:
    """Does this failed/skipped read make the rule's verdict on this finding unknowable?"""
    if issue.kind == "info":
        return False
    related = False
    if rule.requires:
        for req in rule.requires:
            svc, _, op = req.partition(":")
            if svc.lower() == issue.service.lower() and (op == "*" or issue.operation in _WHOLE_SERVICE_OPS or issue.operation == op):
                related = True
                break
    else:  # no declared dependencies: fall back to the broadest safe assumption (same service name)
        related = issue.service.lower() in (finding.service.lower(), finding.service.lower().replace(" ", ""))
    if not related:
        return False
    # narrow the blast radius only when the damage is provably limited
    if finding.regional and issue.region and finding.region and issue.region != finding.region:
        return False
    if issue.scope == "resource" and issue.resource and issue.operation not in _WHOLE_SERVICE_OPS:
        return issue.resource in (finding.resource_name, finding.resource_id) or finding.resource_id.endswith(issue.resource)
    return True


def unverified_reason(old: Finding, collection: CollectionResult, rules: dict[str, RuleDefinition], evaluated: set[str]) -> str | None:
    rule = rules.get(old.rule_id)
    if rule is None or old.rule_id not in evaluated:
        return f"Could not verify: rule {old.rule_id} was not evaluated in this scan (disabled, filtered out or removed)."
    if old.regional and old.region and old.region not in collection.regions:
        return f"Could not verify: region {old.region} was not part of this scan."
    for issue in collection.issues:
        if issue_blocks(issue, rule, old):
            where = f" in {issue.region}" if issue.region else ""
            return (f"Could not verify: {issue.service}:{issue.operation}{where} {issue.kind.replace('_', ' ')} "
                    f"during this scan ({issue.message[:120]}).")
    return None


def apply_lifecycle(
    current: list[Finding], suppressed: list[SuppressedFinding], prior: dict[str, StateRow], collection: CollectionResult,
    rules: dict[str, RuleDefinition], evaluated: set[str], scan_id_hint: int | None, previous_scan_id: int | None, now: datetime,
) -> Outcome:
    out = Outcome()
    current_fps = {f.fingerprint for f in current}
    suppressed_fps = {s.fingerprint for s in suppressed}
    for f in current:
        p = prior.get(f.fingerprint)
        f.last_seen_at = now
        if p is None:
            f.status, f.first_seen_at, f.first_seen_scan_id = FindingStatus.NEW, now, None
            reopened = 0
        elif p.status == "RESOLVED":
            f.status, f.first_seen_at, f.first_seen_scan_id = FindingStatus.REOPENED, p.first_seen_at, p.first_seen_scan_id
            reopened = p.reopened_count + 1
        else:
            f.status, f.first_seen_at, f.first_seen_scan_id = FindingStatus.OPEN, p.first_seen_at, p.first_seen_scan_id
            reopened = p.reopened_count
        f.reopened_count = reopened
        out.rows.append(StateRow(f.fingerprint, "OPEN", f.first_seen_at, f.first_seen_scan_id, now, None, reopened, None, None, f))
    existing_ids = {r.resource_id for r in collection.resources}
    for fp, p in prior.items():
        if fp in current_fps or p.status == "RESOLVED":
            continue
        if fp in suppressed_fps:  # still present, just excluded: neither open nor resolved
            out.rows.append(StateRow(fp, "SUPPRESSED", p.first_seen_at, p.first_seen_scan_id, now, None, p.reopened_count, None, None, p.finding))
            continue
        old = p.finding
        if old is None:  # defensive: state without payload cannot be verified, so it must not be resolved
            continue
        reason = unverified_reason(old, collection, rules, evaluated)
        base = {
            "fingerprint": fp, "rule_id": old.rule_id, "title": old.title, "service": old.service, "severity": old.severity,
            "resource_id": old.resource_id, "resource_name": old.resource_name, "first_seen_at": p.first_seen_at,
            "last_seen_at": p.last_seen_at, "previous_scan_id": previous_scan_id, "region": old.region,
        }
        if reason:
            since = p.unverified_since_scan_id if p.status == "UNVERIFIED" else previous_scan_id
            out.unverified.append(ResolvedFinding(**base, state="UNVERIFIED", reason=reason, unverified_since_scan_id=since))
            out.rows.append(StateRow(fp, "UNVERIFIED", p.first_seen_at, p.first_seen_scan_id, p.last_seen_at, p.last_seen_scan_id,
                                     p.reopened_count, since, None, old))
        else:
            why = ("The resource still exists and no longer matches this rule." if old.resource_id in existing_ids
                   else "The resource no longer exists.")
            out.resolved.append(ResolvedFinding(**base, state="RESOLVED", reason=why))
            out.rows.append(StateRow(fp, "RESOLVED", p.first_seen_at, p.first_seen_scan_id, p.last_seen_at, p.last_seen_scan_id,
                                     p.reopened_count, None, now, None))
    return out
