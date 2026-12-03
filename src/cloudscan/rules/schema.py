"""Pydantic schema for JSON rule definitions."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import Provider, Reference, Severity


class RemediationTemplate(BaseModel):
    summary: str
    steps: list[str] = Field(min_length=1)
    cli_example: str | None = None
    verification: str


class RiskModifier(BaseModel):
    when: str  # built-in conditions, or any key a check reports in evidence["risk_flags"]
    delta: int = Field(ge=-2, le=2)


class RuleDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z0-9]{2,6}-\d{3}$")
    title: str
    description: str
    service: str
    category: str
    severity: Severity
    provider: Provider = Provider.AWS
    resource_type: str
    check: str
    params: dict[str, Any] = Field(default_factory=dict)
    evidence_requirements: list[str] = Field(min_length=1)
    impact: str
    remediation: RemediationTemplate
    references: list[Reference] = Field(min_length=1)
    benchmarks: list[str] = Field(default_factory=list)
    risk_modifiers: list[RiskModifier] = Field(default_factory=list)
    enabled: bool = True
    # API operations ('service:Operation', boto3 names; 'service:*' = whole service) this rule's verdict depends on.
    # If any of them failed or was skipped, existing findings of this rule are Unable to Verify, never Resolved.
    requires: list[str] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: Any) -> Severity:
        return Severity.parse(v) if isinstance(v, str) else v
