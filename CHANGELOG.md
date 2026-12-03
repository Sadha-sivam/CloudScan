# Changelog

## Unreleased
- Startup banner: running `cloudscan` with no arguments now prints an ASCII logo, the version, a READY status and the available commands, then exits 0 (it previously exited 2 with an argparse "command required" error). New `banner.py`; `cli.main` gains a bare-invocation check. Colour is automatic on terminals and disabled for pipes, `NO_COLOR` and `TERM=dumb` (`FORCE_COLOR` forces it).
- The banner is local only: no AWS calls, no database access, no credentials or account IDs. `--help`, `--version` and every subcommand behave exactly as before. No new dependencies.

## 2.1.0 - dashboard redesign
- New dark, enterprise-style Streamlit dashboard (`dashboard/app.py`, new `dashboard/theme.py`): sidebar navigation (Overview, Findings, Resources, Scan History, Compare Scans, Reports, Rule Coverage, Settings), top bar with account / regions / last scan / scan status / scan selector / refresh, KPI cards, posture gauge, severity and lifecycle donuts, findings-by-service, posture trend, resource overview, top risks.
- Findings: severity / lifecycle / service filters, search, sorting, pagination, row selection and a tabbed investigation panel (overview, evidence, remediation, references).
- Resource inventory with filters and per-resource configuration/findings; scan history charts; scan comparison (new / resolved / still open / reopened / unable to verify, score change); reports page (JSON, CSV, HTML downloads + executive summary); rule coverage from the real rule definitions; read-only settings and scan-health page.
- Live-scan form gained an optional *Expected account ID* field.
- The dashboard launcher passes a dark theme; `.streamlit/config.toml` updated. `streamlit>=1.50` is now required (earlier code already used `width="stretch"`).
- No change to the scanner, collectors, rules, risk, lifecycle, storage, API or report generation. No new dependencies (charts use Altair, installed with Streamlit).
- Dashboard tests rewritten for the new UI (all pages smoke-tested).

## 2.0.2
- Fix: dashboard Overview tab printed Streamlit internals (a `DeltaGenerator` docstring dump) below the service and region charts, caused by bare conditional expressions in `dashboard/app.py`. Replaced with plain `if`/`else` blocks.

## 2.0.1
- Release hygiene: package/CLI/API version now reports 2.0.1 (was 2.0.0 in a build labelled 2.0.1); removed two stale `# nosec B105` comments that bandit reported as unused. No detection-logic changes.
- Documentation: README quick-start, validation status and honest-limits section refreshed.

## 2.0.0
### Fixed (found in the audit, each reproduced by execution first; see docs/AUDIT_REPORT.md)
- Findings marked *Unable to verify* lost their history on the next scan (reset to New, later fixes never reported). Lifecycle state is now persisted per finding (`finding_state` table; v1 databases migrate automatically).
- Failed reads are matched to findings through each rule's declared `requires` API operations (previously by service name, so e.g. a failed `s3control` read could let findings be marked Resolved). Failures are scoped to the region/resource where provably limited.
- S3-001 no longer raises CRITICAL false positives when account-level Block Public Access neutralises a public policy; S3-002 no longer fires when the account-level state could not be read.
- Quadratic resource lookups in the rule context (10 s for 16k resources) replaced by an index; scaling is now ~linear.
- API/dashboard refuse to bind to non-loopback addresses without authentication; API keys must be 16+ chars; one live scan at a time over the API.
- IAM policy is generated from the allow-list (removed the unused `iam:ListUserTags`).
### Added
- 73 new rules (96 total) across S3, IAM, EC2/VPC/EBS, CloudTrail/CloudWatch, RDS, Lambda, KMS, Secrets Manager, SSM, ECR, ECS, EKS, ELB, SNS/SQS, GuardDuty, Security Hub, AWS Config, AWS Backup.
- IAM roles, trust-policy analysis, cross-policy privilege-escalation analysis, password policy.
- Finding lifecycle New / Still open / Reopened / Resolved / Unable to verify; partial, regional and service-filtered scans.
- Rule configuration (disabled rules, severity overrides, parameters, trusted accounts, expiring exclusions with mandatory reasons; suppressed findings are audited, never "resolved").
- `--expect-account`, root-credential refusal, `--services`, `--rule-config`; `compare` and `executive` commands and API endpoints; scan metrics and per-operation API call counts.
- Dashboard: overview by service/region, posture trend, comparison, coverage/API-failure view, first/last detected.
- Secrets hygiene: Lambda/ECS environment values are classified in memory and never stored.
