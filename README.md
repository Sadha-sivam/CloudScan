# CloudScan 2.1.0: read-only AWS security misconfiguration scanner

CloudScan reads your AWS configuration (never changes it), applies **96 security rules** across 20+ services, explains each finding with evidence, impact and remediation, and tracks findings across scans (New / Still open / Reopened / Resolved / **Unable to verify**).

> **Validation status.** Tested with unit tests, mock data, and moto-simulated AWS (358 tests). **It has not been run against a real AWS account.** Use a separate test account first: [docs/AWS_TEST_ACCOUNT.md](docs/AWS_TEST_ACCOUNT.md).

## Safety guarantees
- **Read-only, enforced at runtime:** every boto3 client is wrapped; only allow-listed `Get/List/Describe` operations can be called (plus `iam:GenerateCredentialReport`). Secret *values* are never requested (`GetSecretValue`, `GetParameter`, `GetObject` are not allowed) and Lambda/ECS environment values are classified in memory and discarded.
- **A failed or skipped API read never resolves a finding.** Findings whose rule depends on a failed/skipped operation become *Unable to verify* and are carried forward.
- Refuses root credentials; `--expect-account` aborts before reading anything if the account differs.
- API and dashboard bind to `127.0.0.1` only; non-loopback binds are refused without authentication (the dashboard never allows it).

## Install (Ubuntu 22.04 / 24.04)
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git unzip
unzip CloudScan-Final-Release.zip && cd CloudScan
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"            # drop [dev] for a runtime-only install
```

## Use
```bash
cloudscan                                               # startup banner + command overview (local only, no AWS calls)
cloudscan scan --mock                                   # sample data, no credentials
cloudscan scan --mock --dataset hardened                # clean sample
cloudscan scan --aws --profile cloudscan-test --expect-account 111122223333 --region us-east-1
cloudscan scan --aws --profile cloudscan-test --services s3,iam,rds   # partial scan: others become "unable to verify"
cloudscan scan --mock --rule-config rules.json --report-dir ./reports --format json,csv,html
cloudscan history | show 1 | report 1 --format html | compare 1 2 --format html | executive 2 > exec.html
cloudscan rules --service S3 | explain S3-001
cloudscan dashboard        # http://127.0.0.1:8501
export CLOUDSCAN_API_KEY=$(openssl rand -hex 24); cloudscan api   # http://127.0.0.1:8000/docs
```
Credentials: named profile (`--profile`), environment variables, or SSO. Never paste keys into tools or chats.

### Rule configuration (`--rule-config rules.json`)
```json
{
  "disabled_rules": ["S3-004"],
  "severity_overrides": {"LOG-007": "MEDIUM"},
  "rule_params": {"RDS-003": {"min_days": 14}},
  "trusted_account_ids": ["999988887777"],
  "exclusions": [{"rule_id": "S3-001", "resource_name": "acme-public-site", "reason": "Intended public website", "expires": "2027-06-30"}]
}
```
Exclusions need a reason, may expire, are listed in the report as *suppressed*, and are never counted as resolved.

## Quick start (2 minutes, no AWS account needed)
```bash
cloudscan scan --mock --report-dir ./reports --format html,json,csv   # open reports/*.html
cloudscan dashboard                                                    # http://127.0.0.1:8501
```

## Dashboard
`cloudscan dashboard` opens http://127.0.0.1:8501 (loopback only, no login). Pages: Overview, Findings, Resources, Scan History, Compare Scans, Reports, Rule Coverage, Settings. Screenshots: `docs/screenshots/`.

## Limitations at a glance
Not validated against a real AWS account; static IAM policy analysis ignores SCPs/boundaries; large accounts scan sequentially. Details: [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Test
```bash
pytest                                   # full suite (needs no network or credentials)
pytest --junitxml=junit.xml && python tools/rule_coverage.py junit.xml   # regenerate docs/RULE_COVERAGE.md
python tools/parity_report.py            # mock vs moto parity
bandit -r src -ll ; pip-audit ; ruff check src tests tools
```

## Documentation
[Architecture](docs/ARCHITECTURE.md) · [Rules catalogue](docs/RULES.md) · [Rule coverage](docs/RULE_COVERAGE.md) · [Checklist coverage](docs/CHECKLIST_COVERAGE.md) · [Audit report](docs/AUDIT_REPORT.md) · [AWS permissions](iam/cloudscan-readonly-policy.json) · [AWS setup](docs/AWS_SETUP.md) · [Test-account procedure](docs/AWS_TEST_ACCOUNT.md) · [Live test plan (not executed)](docs/LIVE_TEST_PLAN.md) · [Parity report](docs/PARITY_REPORT.md) · [Known limitations](docs/KNOWN_LIMITATIONS.md) · [Phase 2 status](docs/PHASE2_STATUS.md) · [Changelog](CHANGELOG.md)
