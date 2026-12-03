"""Strict input validation shared by the CLI, API and dashboard."""

from __future__ import annotations

import re

from .exceptions import ConfigurationError

_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")
_PROFILE = re.compile(r"^[A-Za-z0-9_.@:-]{1,128}$")
_ROLE_ARN = re.compile(r"^arn:aws(-[a-z]+)*:iam::\d{12}:role/[A-Za-z0-9_+=,.@/-]{1,512}$")
_EXTERNAL_ID = re.compile(r"^[A-Za-z0-9_+=,.@:/-]{2,1224}$")
_DATASET = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_RULE_ID = re.compile(r"^[A-Z0-9]{2,6}-\d{3}$")


def _check(value: str, pattern: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise ConfigurationError(f"Invalid {what}: {value!r}")
    return value


def validate_region(value: str) -> str:
    return _check(value.strip(), _REGION, "AWS region")


def validate_regions(values) -> list[str]:
    out: list[str] = []
    for v in values:
        r = validate_region(v)
        if r not in out:
            out.append(r)
    return out


def validate_profile(value: str) -> str:
    return _check(value.strip(), _PROFILE, "AWS profile name")


def validate_role_arn(value: str) -> str:
    return _check(value.strip(), _ROLE_ARN, "IAM role ARN")


def validate_external_id(value: str) -> str:
    return _check(value.strip(), _EXTERNAL_ID, "external ID")


def validate_dataset_name(value: str) -> str:
    return _check(value.strip(), _DATASET, "dataset name")


def validate_rule_id(value: str) -> str:
    return _check(value.strip().upper(), _RULE_ID, "rule ID")
