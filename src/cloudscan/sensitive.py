"""Detect secret-like configuration WITHOUT retaining the secret.

Collectors call ``classify_env`` while the raw value is in memory and keep only ``{"name", "reason"}``.
Values are never stored, logged, reported or written to the scan database.
"""

from __future__ import annotations

import re

_NAME_TERMS = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
# names that *refer* to a secret rather than hold one
_NAME_EXCLUDE = re.compile(r"(_arn|_name|_id|_path|_file|_url|_uri|_enabled|_length|_region|_secret_id|_param|_ssm|_key_id)$", re.IGNORECASE)
_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "value looks like an AWS access key ID"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "value looks like a private key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "value looks like a JWT"),
    (re.compile(r"\b(xox[abpr]-|ghp_|gho_|github_pat_|glpat-|sk_live_)[A-Za-z0-9_-]{8,}"), "value looks like a service API token"),
)
_REFERENCE = re.compile(r"^(arn:aws[a-z-]*:(secretsmanager|ssm|kms):|\{\{resolve:)", re.IGNORECASE)

_SSM_TERMS = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)", re.IGNORECASE)


def classify_env(name: str, value: str | None) -> str | None:
    """Return a reason if the variable looks like it holds a secret, else None. ``value`` is inspected, never returned."""
    v = value or ""
    if _REFERENCE.match(v):
        return None
    for pattern, reason in _VALUE_PATTERNS:
        if pattern.search(v):
            return reason
    if v and _NAME_TERMS.search(name) and not _NAME_EXCLUDE.search(name):
        return "variable name suggests a secret and it holds a literal value"
    return None


def sensitive_parameter_terms(name: str) -> list[str]:
    """Terms in an SSM parameter name that suggest it holds a secret (name only; the value is never read)."""
    return sorted({m.group(0).lower() for m in _SSM_TERMS.finditer(name)})
