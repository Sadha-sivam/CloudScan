"""Remediation engine: renders recommendations only. CloudScan never executes these commands."""

from __future__ import annotations

import shlex
from typing import TYPE_CHECKING, Any

from .models import Remediation

if TYPE_CHECKING:
    from .rules.schema import RuleDefinition


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return f"<{key}>"


def _quote(value: Any) -> str:
    return shlex.quote(str(value))


def render_remediation(rule: RuleDefinition, context: dict[str, Any]) -> Remediation:
    """Fill placeholders. Values placed inside CLI examples are shell-quoted when necessary."""
    plain = _Safe({k: str(v) for k, v in context.items()})
    quoted = _Safe({k: _quote(v) for k, v in context.items()})
    tpl = rule.remediation
    cli = tpl.cli_example.format_map(quoted) if tpl.cli_example else None
    return Remediation(
        summary=tpl.summary.format_map(plain),
        steps=[s.format_map(plain) for s in tpl.steps],
        cli_example=cli,
        verification=tpl.verification.format_map(plain),
    )
