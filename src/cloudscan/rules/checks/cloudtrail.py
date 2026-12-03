from __future__ import annotations

from ...models import AwsAccount, CloudTrailTrail
from . import CheckResult, RuleContext, check


def _trails(ctx: RuleContext):
    trails = ctx.of_type("cloudtrail_trail")
    return trails, [t for t in trails if t.is_logging is True], [t for t in trails if t.is_logging is None]


@check("cloudtrail_disabled")
def cloudtrail_disabled(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or not res.cloudtrail_collected:
        return None
    trails, logging_on, unknown = _trails(ctx)
    if logging_on or unknown:
        return None
    return CheckResult(
        summary="No CloudTrail trail is actively logging" if trails else "No CloudTrail trail exists",
        evidence={"trail_count": len(trails), "logging_trail_count": 0},
        context={"trail_name": trails[0].name if trails else "main-trail"},
    )


@check("cloudtrail_not_multi_region")
def cloudtrail_not_multi_region(res, ctx: RuleContext):
    if not isinstance(res, AwsAccount) or not res.cloudtrail_collected:
        return None
    _, logging_on, _ = _trails(ctx)
    if not logging_on or any(t.is_multi_region for t in logging_on):
        return None
    return CheckResult(
        summary="Trails are logging, but none of them covers all regions",
        evidence={"trails": [{"name": t.name, "home_region": t.home_region, "is_multi_region": False} for t in logging_on]},
        context={"trail_name": logging_on[0].name},
    )


@check("cloudtrail_log_validation")
def cloudtrail_log_validation(res, ctx: RuleContext):
    if not isinstance(res, CloudTrailTrail) or res.is_logging is False or res.log_file_validation_enabled:
        return None
    return CheckResult(summary="Log file integrity validation is disabled", evidence={"log_file_validation_enabled": False})
