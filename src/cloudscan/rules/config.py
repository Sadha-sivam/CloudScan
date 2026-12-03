"""User-supplied rule configuration: disabled rules, severity overrides, parameters, trusted accounts, exclusions.

Exclusions are the false-positive control. Every exclusion needs a written reason, may expire, and excluded findings
are kept in the scan as ``suppressed`` (never silently dropped) and never counted as "resolved".
"""

from __future__ import annotations

import fnmatch
import json
from datetime import date, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..exceptions import RuleError
from ..models import Finding, Severity


class Exclusion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = None
    rule_id: str = "*"
    resource_id: str | None = None  # glob on ARN
    resource_name: str | None = None  # glob on name
    region: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    fingerprint: str | None = None
    reason: str = Field(min_length=5)
    expires: date | None = None

    def active(self, today: date) -> bool:
        return self.expires is None or self.expires >= today

    def matches(self, f: Finding, tags: dict[str, str]) -> bool:
        if self.rule_id != "*" and self.rule_id != f.rule_id:
            return False
        if self.fingerprint and self.fingerprint != f.fingerprint:
            return False
        if self.resource_id and not fnmatch.fnmatchcase(f.resource_id, self.resource_id):
            return False
        if self.resource_name and not fnmatch.fnmatchcase(f.resource_name, self.resource_name):
            return False
        if self.region and self.region != f.region:
            return False
        if any(tags.get(k) != v for k, v in self.tags.items()):
            return False
        # an exclusion must name *something* specific; a bare rule_id="*" with no selector would hide everything
        return bool(self.fingerprint or self.resource_id or self.resource_name or self.tags or self.region or self.rule_id != "*")


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    disabled_rules: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)
    rule_params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    trusted_account_ids: list[str] = Field(default_factory=list)
    exclusions: list[Exclusion] = Field(default_factory=list)

    @field_validator("severity_overrides", mode="before")
    @classmethod
    def _sev(cls, v: Any) -> Any:
        return {k: Severity.parse(x) if isinstance(x, str) else x for k, x in (v or {}).items()}

    @field_validator("trusted_account_ids")
    @classmethod
    def _acct(cls, v: list[str]) -> list[str]:
        for a in v:
            if not (len(a) == 12 and a.isdigit()):
                raise ValueError(f"trusted account ID must be 12 digits: {a!r}")
        return v

    def match_exclusion(self, f: Finding, tags: dict[str, str], today: date | None = None) -> Exclusion | None:
        today = today or datetime.utcnow().date()
        for ex in self.exclusions:
            if ex.active(today) and ex.matches(f, tags):
                return ex
        return None


def load_rule_config(path: str | Path | None) -> RuleConfig:
    if not path:
        return RuleConfig()
    try:
        return RuleConfig.model_validate(json.loads(Path(path).read_text("utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise RuleError(f"Invalid rule configuration {path}: {exc}") from exc
