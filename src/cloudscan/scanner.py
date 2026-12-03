"""Scan orchestration shared by the CLI, API and dashboard."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime

from . import __version__
from .collectors.base import BaseCollector
from .lifecycle import apply_lifecycle
from .models import FindingStatus, ScanRecord, ScanResult, utcnow
from .risk import posture_score, severity_counts
from .rules.engine import RuleEngine
from .storage import Database

log = logging.getLogger(__name__)


def run_scan(
    collector: BaseCollector,
    db: Database | None = None,
    engine: RuleEngine | None = None,
    now: datetime | None = None,
    only_rules: set[str] | None = None,
) -> ScanResult:
    engine = engine or RuleEngine()
    started = utcnow()
    t0 = time.perf_counter()
    collection = collector.collect()
    t_collect = time.perf_counter() - t0
    eval_time = now or collection.collected_at
    t1 = time.perf_counter()
    findings, rule_errors, evaluated = engine.evaluate(collection.resources, collection.source, now=eval_time, only_rules=only_rules)
    t_eval = time.perf_counter() - t1
    evaluated_ids = {r.id for r in engine.rules if not only_rules or r.id in only_rules}
    rules = {r.id: r for r in engine.all_rules}

    scope_key = f"{collection.source}:{collection.provider.value}:{collection.account_id or 'unknown'}"
    previous_scan = None
    prior = {}
    if db is not None:
        previous_scan = db.latest_scan(scope_key)
        prior = db.load_state(scope_key)
    outcome = apply_lifecycle(
        findings, engine.suppressed, prior, collection, rules, evaluated_ids, None,
        previous_scan.scan_id if previous_scan else None, eval_time,
    )

    sevs = [f.severity for f in findings]
    issues = [i for i in collection.issues if i.kind != "info"]
    api_stats = getattr(collector, "api_stats", lambda: {})()
    slowest = sorted(engine.metrics.items(), key=lambda kv: -kv[1]["seconds"])[:10]
    record = ScanRecord(
        scan_uid=uuid.uuid4().hex, source=collection.source, provider=collection.provider,
        dataset=collection.dataset, description=collection.description, account_id=collection.account_id,
        regions=collection.regions, started_at=started, finished_at=utcnow(), tool_version=__version__,
        resource_count=len(collection.resources), finding_count=len(findings),
        severity_counts=severity_counts(sevs),
        new_count=sum(1 for f in findings if f.status == FindingStatus.NEW),
        open_count=sum(1 for f in findings if f.status == FindingStatus.OPEN),
        reopened_count=sum(1 for f in findings if f.status == FindingStatus.REOPENED),
        resolved_count=len(outcome.resolved), unverified_count=len(outcome.unverified), suppressed_count=len(engine.suppressed),
        partial=bool(issues), posture_score=posture_score(sevs),
        previous_scan_id=previous_scan.scan_id if previous_scan else None,
        rules_evaluated=evaluated, collection_issues=collection.issues, rule_errors=rule_errors,
        api_operations=collector.api_operations(),
        services_scanned=sorted({r.resource_type for r in collection.resources}),
        services_skipped=sorted({i.service for i in collection.issues if i.kind == "skipped"}),
        metrics={
            "collection_seconds": round(t_collect, 3), "evaluation_seconds": round(t_eval, 3),
            "resources": len(collection.resources), "api_calls": api_stats,
            "slowest_rules": [{"rule_id": k, **v} for k, v in slowest],
        },
    )
    result = ScanResult(scan=record, findings=findings, resolved=outcome.resolved, unverified=outcome.unverified,
                        suppressed=list(engine.suppressed), resources=collection.resources)
    if db is not None:
        db.save_scan(result, outcome.rows)
    log.info("Scan %s: %d findings (%d new, %d open, %d reopened), %d resolved, %d unable to verify",
             record.scan_uid[:8], len(findings), record.new_count, record.open_count, record.reopened_count,
             record.resolved_count, record.unverified_count)
    return result
