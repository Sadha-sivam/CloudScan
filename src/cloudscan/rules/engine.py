"""Rule engine: loads JSON definitions, runs Python checks, builds findings."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime
from importlib import resources as importlib_resources
from pathlib import Path

from ..exceptions import RuleError
from ..models import Finding, ResourceBase, RuleExecutionError, SuppressedFinding, make_fingerprint, utcnow
from ..remediation import render_remediation
from ..risk import assess
from .checks import CHECKS, RuleContext
from .config import RuleConfig
from .schema import RuleDefinition

log = logging.getLogger(__name__)


def load_rules(directory: str | Path | None = None) -> list[RuleDefinition]:
    """Load and validate rule definitions (built-in, or from a custom directory)."""
    if directory:
        files = sorted(Path(directory).glob("*.json"))
        texts = [(f.name, f.read_text("utf-8")) for f in files]
    else:
        root = importlib_resources.files("cloudscan.rules.definitions")
        texts = [(p.name, p.read_text("utf-8")) for p in sorted(root.iterdir(), key=lambda p: p.name) if p.name.endswith(".json")]
    rules: list[RuleDefinition] = []
    seen: set[str] = set()
    for name, text in texts:
        try:
            for item in json.loads(text):
                rule = RuleDefinition.model_validate(item)
                if rule.id in seen:
                    raise RuleError(f"Duplicate rule ID {rule.id} in {name}")
                if rule.check not in CHECKS:
                    raise RuleError(f"Rule {rule.id} references unknown check {rule.check!r}")
                seen.add(rule.id)
                rules.append(rule)
        except (json.JSONDecodeError, ValueError) as exc:
            raise RuleError(f"Invalid rule file {name}: {exc}") from exc
    return rules


class RuleEngine:
    def __init__(self, rules: list[RuleDefinition] | None = None, config: RuleConfig | None = None):
        self.config = config or RuleConfig()
        disabled = set(self.config.disabled_rules)
        self.all_rules = rules if rules is not None else load_rules()
        self.rules = [r for r in self.all_rules if r.enabled and r.id not in disabled]
        self._by_id = {r.id: r for r in self.rules}
        self.metrics: dict[str, dict[str, float]] = {}
        self.suppressed: list[SuppressedFinding] = []

    def get(self, rule_id: str) -> RuleDefinition | None:
        return self._by_id.get(rule_id)

    def evaluate(
        self, resources: list[ResourceBase], source: str, now: datetime | None = None,
        only_rules: set[str] | None = None,
    ) -> tuple[list[Finding], list[RuleExecutionError], int]:
        """Run every enabled rule. Excluded findings are placed in ``self.suppressed`` (not in the returned list)."""
        now = now or utcnow()
        findings: dict[str, Finding] = {}
        errors: list[RuleExecutionError] = []
        self.suppressed = []
        self.metrics = {}
        evaluated = 0
        trusted = frozenset(self.config.trusted_account_ids)
        res_by_id = {r.resource_id: r for r in resources}
        for rule in self.rules:
            if only_rules and rule.id not in only_rules:
                continue
            evaluated += 1
            t0 = time.perf_counter()
            params = {**rule.params, **self.config.rule_params.get(rule.id, {})}
            ctx = RuleContext(resources=resources, now=now, params=params, trusted_accounts=trusted)
            ctx.of_type("")  # build the type index once per rule context
            fn = CHECKS[rule.check]
            n = 0
            for res in [r for t in rule.resource_type.split(',') for r in ctx.of_type(t.strip())]:
                try:
                    out = fn(res, ctx)
                except Exception as exc:  # a faulty check must never abort the scan
                    log.exception("Rule %s failed on %s", rule.id, res.resource_id)
                    errors.append(RuleExecutionError(rule_id=rule.id, resource_id=res.resource_id, message=str(exc)))
                    continue
                if out is None:
                    continue
                for result in (out if isinstance(out, list) else [out]):
                    evidence = dict(result.evidence)
                    if result.risk_flags:
                        evidence["risk_flags"] = result.risk_flags
                    sev, score, adjustments = assess(rule, res, evidence)
                    override = self.config.severity_overrides.get(rule.id)
                    if override is not None:
                        sev, score = override, SEVERITY_SCORE_LOOKUP[override]
                    fp = make_fingerprint(rule.id, res.resource_id, result.discriminator)
                    context = {**res.template_context(), **result.context}
                    f = Finding(
                        fingerprint=fp, rule_id=rule.id, title=rule.title, description=rule.description,
                        service=rule.service, category=rule.category, severity=sev, base_severity=rule.severity,
                        risk_score=score, resource_id=res.resource_id, resource_type=res.resource_type,
                        resource_name=res.name, region=res.region, account_id=res.account_id, source=source,
                        summary=result.summary, evidence=evidence, impact=rule.impact,
                        remediation=render_remediation(rule, context), references=rule.references,
                        benchmarks=rule.benchmarks, risk_adjustments=adjustments, first_seen_at=now, last_seen_at=now,
                        confidence=result.confidence, cross_account=result.cross_account,
                        regional=getattr(res, "scope", "global") == "regional",
                    )
                    ex = self.config.match_exclusion(f, getattr(res_by_id.get(f.resource_id), "tags", {}) or {}, now.date())
                    if ex is not None:
                        self.suppressed.append(SuppressedFinding(
                            fingerprint=fp, rule_id=rule.id, title=rule.title, service=rule.service, severity=sev,
                            resource_id=res.resource_id, resource_name=res.name, reason=ex.reason, exclusion_id=ex.id,
                            expires=ex.expires.isoformat() if ex.expires else None))
                        continue
                    prev = findings.get(fp)
                    if prev is None or f.severity.rank > prev.severity.rank:
                        findings[fp] = f  # de-duplicate: one finding per fingerprint, keep the more severe
                    n += 1
            self.metrics[rule.id] = {"seconds": round(time.perf_counter() - t0, 6), "findings": n}
        ordered = sorted(findings.values(), key=lambda f: (-f.severity.rank, -f.risk_score, f.rule_id, f.resource_name))
        return ordered, errors, evaluated


from .. import risk as _risk  # noqa: E402

SEVERITY_SCORE_LOOKUP = _risk.SEVERITY_SCORE
