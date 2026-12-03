import logging

import pytest

from cloudscan.config import ScannerConfig
from cloudscan.exceptions import ConfigurationError
from cloudscan.logging_setup import RedactingFilter, redact
from cloudscan.validation import (
    validate_dataset_name,
    validate_external_id,
    validate_profile,
    validate_region,
    validate_regions,
    validate_role_arn,
    validate_rule_id,
)


def test_valid_inputs():
    assert validate_region("us-east-1") == "us-east-1" and validate_region("ap-southeast-2") == "ap-southeast-2"
    assert validate_regions(["us-east-1", "us-east-1", "eu-west-1"]) == ["us-east-1", "eu-west-1"]
    assert validate_profile("cloudscan-readonly") and validate_dataset_name("partially_remediated")
    assert validate_role_arn("arn:aws:iam::123456789012:role/CloudScanReadOnly")
    assert validate_role_arn("arn:aws-us-gov:iam::123456789012:role/path/Role")
    assert validate_rule_id("s3-001") == "S3-001" and validate_external_id("abc-123_X")


@pytest.mark.parametrize("fn,bad", [
    (validate_region, "us east 1"), (validate_region, "us-east-1; rm -rf /"), (validate_region, ""), (validate_region, "../x"),
    (validate_profile, "a b"), (validate_profile, "$(id)"), (validate_dataset_name, "../etc/passwd"), (validate_dataset_name, "a/b"),
    (validate_role_arn, "arn:aws:iam::123:role/x"), (validate_role_arn, "arn:aws:s3:::bucket"), (validate_role_arn, "role"),
    (validate_external_id, "a b;c"), (validate_rule_id, "nope"),
])
def test_invalid_inputs_rejected(fn, bad):
    with pytest.raises(ConfigurationError):
        fn(bad)


def test_config_from_env():
    cfg = ScannerConfig.from_env({"CLOUDSCAN_DB_PATH": "/tmp/x/y.db", "CLOUDSCAN_AWS_REGIONS": "us-east-1, eu-west-1",
                                  "CLOUDSCAN_AWS_PROFILE": "p", "CLOUDSCAN_AWS_EXTERNAL_ID": "ext-1234", "CLOUDSCAN_API_KEY": "k" * 20})
    assert str(cfg.db_path) == "/tmp/x/y.db" and cfg.aws_regions == ("us-east-1", "eu-west-1")
    assert "ext-1234" not in repr(cfg) and "kkkk" not in repr(cfg) and "ext-1234" not in cfg.model_dump_json()  # secrets never printed
    assert cfg.aws_external_id.get_secret_value() == "ext-1234"


def test_config_rejects_bad_values():
    with pytest.raises(ConfigurationError):
        ScannerConfig.from_env({"CLOUDSCAN_LOG_LEVEL": "LOUD"})
    with pytest.raises(ConfigurationError):
        ScannerConfig.from_env({"CLOUDSCAN_AWS_REGIONS": "moon-base-9; ls"})
    with pytest.raises(ConfigurationError):
        ScannerConfig.from_env({"CLOUDSCAN_AWS_ROLE_ARN": "not-an-arn"})


def test_log_redaction():
    text = "key " + "AKIA" + "IOSFODNN7EXAMPLE" + " and aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY token x-api-key: abc123"
    out = redact(text)
    assert "IOSFODNN7EXAMPLE" not in out and "wJalr" not in out and "abc123" not in out and "AKIA****************" in out
    rec = logging.LogRecord("x", logging.INFO, "f", 1, "secret_access_key=%s", ("topsecret",), None)
    RedactingFilter().filter(rec)
    assert "topsecret" not in rec.msg


def test_database_file_is_private(tmp_path):
    import stat

    from cloudscan.storage import Database

    Database(tmp_path / "priv" / "d.db")
    assert stat.S_IMODE((tmp_path / "priv" / "d.db").stat().st_mode) == 0o600
