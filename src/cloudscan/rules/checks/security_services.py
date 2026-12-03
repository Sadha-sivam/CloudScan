from __future__ import annotations

from ...models import RegionalSetting
from . import CheckResult, RuleContext, check


def _disabled(setting: str, label: str):
    def fn(res, ctx: RuleContext):
        if not isinstance(res, RegionalSetting) or res.setting != setting or res.enabled is not False:
            return None
        return CheckResult(summary=f"{label} is not enabled in {res.region}", evidence={"region": res.region, "enabled": False, **res.details})
    return fn


check("guardduty_disabled")(_disabled("guardduty", "Amazon GuardDuty"))
check("securityhub_disabled")(_disabled("securityhub", "AWS Security Hub"))
check("config_disabled")(_disabled("config", "AWS Config recording"))


@check("backup_no_plan")
def backup_no_plan(res, ctx: RuleContext):
    if not isinstance(res, RegionalSetting) or res.setting != "backup" or res.enabled is not False:
        return None
    protectable = (
        [r for r in ctx.of_type("rds_database") if r.region == res.region and not r.cluster_member]
        + [v for v in ctx.of_type("ebs_volume") if v.region == res.region and v.attached_instance_ids]
    )
    if not protectable:
        return None  # nothing to protect in this region
    return CheckResult(summary=f"No AWS Backup plan exists in {res.region}, but {len(protectable)} backup-able resource(s) do",
                       evidence={"region": res.region, "backup_plans": 0, "protectable_resources": len(protectable),
                                 "examples": [r.name for r in protectable[:5]]})
