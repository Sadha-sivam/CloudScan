"""Python detection functions. Rule metadata (JSON) names a check via its ``check`` field."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ...exceptions import RuleError
from ...models import AwsAccount, ResourceBase


@dataclass
class CheckResult:
    summary: str
    evidence: dict[str, Any]
    context: dict[str, Any] = field(default_factory=dict)  # extra values for remediation templates
    discriminator: str | None = None  # distinguishes several findings on one resource for the same rule
    confidence: str = "high"
    cross_account: bool = False
    risk_flags: dict[str, str] = field(default_factory=dict)  # modifier name -> reason


@dataclass
class RuleContext:
    resources: list[ResourceBase]
    now: datetime
    params: dict[str, Any]
    trusted_accounts: frozenset[str] = frozenset()
    _index: dict[str, list[Any]] = field(default_factory=dict, repr=False)
    _lookups: dict[tuple[str, str], dict[Any, Any]] = field(default_factory=dict, repr=False)

    def of_type(self, resource_type: str) -> list[Any]:
        if not self._index:
            for r in self.resources:
                self._index.setdefault(getattr(r, "resource_type", None), []).append(r)
            self._index.setdefault("__built__", [])
        return self._index.get(resource_type, [])

    def lookup(self, resource_type: str, attr: str, *, region_attr: str | None = "region") -> dict[Any, Any]:
        """O(1) lookup of resources by (region, attr) - e.g. lookup('security_group', 'group_id')[(region, 'sg-1')]."""
        key = (resource_type, attr)
        if key not in self._lookups:
            self._lookups[key] = {
                ((getattr(r, region_attr) if region_attr else None), getattr(r, attr)): r for r in self.of_type(resource_type)
            }
        return self._lookups[key]

    @property
    def account(self) -> AwsAccount | None:
        accounts = self.of_type("aws_account")
        return accounts[0] if accounts else None


CheckFn = Callable[[Any, RuleContext], "CheckResult | list[CheckResult] | None"]
CHECKS: dict[str, CheckFn] = {}


def check(name: str) -> Callable[[CheckFn], CheckFn]:
    def decorator(fn: CheckFn) -> CheckFn:
        if name in CHECKS:
            raise RuleError(f"Duplicate check function name: {name}")
        CHECKS[name] = fn
        return fn

    return decorator


from . import cloudtrail, compute, data_services, iam, iam_advanced, monitoring, network, s3, security_services  # noqa: E402, F401  (registers checks)  # noqa: E402, F401
