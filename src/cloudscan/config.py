"""Configuration, loaded from environment variables (never from source code)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, SecretStr

from .exceptions import ConfigurationError
from .validation import validate_external_id, validate_profile, validate_regions, validate_role_arn

_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class ScannerConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    db_path: Path
    report_dir: Path
    log_level: str = "INFO"
    aws_profile: str | None = None
    aws_regions: tuple[str, ...] = ()
    aws_role_arn: str | None = None
    aws_external_id: SecretStr | None = None
    api_key: SecretStr | None = None
    expected_account_id: str | None = None
    rule_config_path: Path | None = None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ScannerConfig:
        env = os.environ if environ is None else environ
        level = env.get("CLOUDSCAN_LOG_LEVEL", "INFO").upper()
        if level not in _LEVELS:
            raise ConfigurationError(f"CLOUDSCAN_LOG_LEVEL must be one of {sorted(_LEVELS)}")
        regions = [r for r in env.get("CLOUDSCAN_AWS_REGIONS", "").replace(",", " ").split() if r]
        profile = env.get("CLOUDSCAN_AWS_PROFILE") or None
        role = env.get("CLOUDSCAN_AWS_ROLE_ARN") or None
        ext = env.get("CLOUDSCAN_AWS_EXTERNAL_ID") or None
        key = env.get("CLOUDSCAN_API_KEY") or None
        if key is not None and len(key) < 16:
            raise ConfigurationError("CLOUDSCAN_API_KEY must be at least 16 characters (use e.g. `openssl rand -hex 24`)")
        expect = env.get("CLOUDSCAN_EXPECT_ACCOUNT_ID") or None
        if expect is not None and not (len(expect) == 12 and expect.isdigit()):
            raise ConfigurationError("CLOUDSCAN_EXPECT_ACCOUNT_ID must be a 12-digit AWS account ID")
        rcfg = env.get("CLOUDSCAN_RULE_CONFIG") or None
        return cls(
            db_path=Path(env.get("CLOUDSCAN_DB_PATH", "~/.cloudscan/cloudscan.db")).expanduser(),
            report_dir=Path(env.get("CLOUDSCAN_REPORT_DIR", "cloudscan-reports")).expanduser(),
            log_level=level,
            aws_profile=validate_profile(profile) if profile else None,
            aws_regions=tuple(validate_regions(regions)),
            aws_role_arn=validate_role_arn(role) if role else None,
            aws_external_id=SecretStr(validate_external_id(ext)) if ext else None,
            api_key=SecretStr(key) if key else None, expected_account_id=expect,
            rule_config_path=Path(rcfg).expanduser() if rcfg else None,
        )
