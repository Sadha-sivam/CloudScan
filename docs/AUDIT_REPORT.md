# Audit report: CloudScan 1.0.0

Method: full code read, then each suspected defect reproduced by executing the original code (probes kept in the audit history) before being fixed. "Verified" means reproduced by execution.

| # | Issue | Severity | Affected file | Explanation | Correction | Status |
|---|---|---|---|---|---|---|
| 1 | Unable-to-verify findings lose lineage | High | scanner.py, storage.py | The baseline for a scan was only the previous scan's *findings*. A finding that was *Unable to verify* in scan N was absent from the baseline of N+1, so it came back as **New** with a reset first-seen date, and if it had been fixed meanwhile it was never reported Resolved. **Verified.** | Persistent `finding_state` table (OPEN / UNVERIFIED / SUPPRESSED / RESOLVED), updated transactionally with the scan; v1 databases migrate on first use. | Fixed, tests in `test_lifecycle_v2.py` |
| 2 | Failed read not matched to dependent findings | High | scanner.py | Failures were matched to findings by lower-cased *service name*. An `s3control` failure never blocked S3 findings, so they could be marked Resolved. **Verified.** | Rules declare `requires` (`service:Operation`); a failed/skipped matching operation makes the finding Unable to Verify. Enumeration failures (e.g. `ListBuckets`) block every dependent rule (found by a regression test). | Fixed |
| 3 | Over-broad / under-specific blocking | Medium | scanner.py | Only security groups handled narrower region scans; a failure in one region made every region's findings unverifiable; resource-level failures were not distinguished. | Region- and resource-scoped issues (scope only narrowed when provably limited); narrower scans, disabled rules and `--services` filters yield Unable to verify. | Fixed |
| 4 | S3-001 false positive | High | models.py, checks/s3.py | Public-policy detection ignored account-level Block Public Access (AWS enforces bucket OR account per setting). CRITICAL raised on a bucket AWS actually blocks. **Verified.** | `effective_pab` merges both levels. | Fixed |
| 5 | S3-002 raised on unknown evidence | Medium | checks/s3.py | When the account-level read failed, "not fully enabled" was assumed. **Verified.** | Unknown account state raises nothing and leaves existing findings Unable to verify. | Fixed |
| 6 | Quadratic rule context | Medium | checks/__init__.py | `of_type()` scanned all resources per call (10 s for 16k resources, super-linear). **Verified.** | Indexed context and O(1) lookups. 26k resources / 56k findings now scan in ~7 s. | Fixed |
| 7 | API/dashboard could bind to 0.0.0.0 unauthenticated | High | cli.py | `--host 0.0.0.0` accepted silently. **Verified.** | Non-loopback bind refused (API: only with a 16+ char key; dashboard: never). | Fixed |
| 8 | Weak API key accepted; unlimited concurrent scans | Medium | config.py, api.py | Any non-empty key accepted; parallel POST /scans could exhaust the host. | Min length 16; single scan lock returning 409. | Fixed |
| 9 | No account verification / root credentials accepted | Medium | collectors/aws.py | A scan could run against the wrong account or with root keys. | `--expect-account`; root ARN refused before any resource read. | Fixed |
| 10 | IAM policy not least-privilege | Low | iam/*.json | Contained `iam:ListUserTags`, never called. | Policy generated from the allow-list; test enforces equality. | Fixed |
| 11 | CloudTrail delivery errors collected but never evaluated | Medium | rules | `LatestDeliveryError` was gathered and ignored. | LOG-010. | Fixed |
| 12 | Security group severity ignored real exposure | Medium | rules/network | An open SG on a public instance scored the same as on a private one. | `public_instance` risk modifier (+1). | Fixed |
| 13 | No false-positive control | Medium | engine | No way to accept risk. | Exclusions with mandatory reason + expiry; audited as *suppressed*, never *resolved*. | Fixed |
| 14 | Coverage limited to S3, IAM users, SGs, CloudTrail | High | whole | Most requested services absent. | 73 rules, see `CHECKLIST_COVERAGE.md`. | Fixed (partially, see limits) |
| 15 | `GenerateCredentialReport` is not strictly read-only | Info | collectors/aws.py | It asks AWS to build a report (no resource change). | Documented; the only non-Get/List/Describe op, enforced by test. | Documented |
| 16 | Per-user IAM calls are O(users x 6); regions scanned sequentially | Medium | collectors/aws.py | Slow on large accounts. | **Not fixed.** Planned: `GetAccountAuthorizationDetails` + credential report, parallel regions. | Open |
| 17 | Private DB handle used for first-seen backfill | Low | scanner.py | Reached into `db._conn`. | Removed with the lifecycle rewrite. | Fixed |

Checked and found sound: parameterised SQL everywhere, Jinja autoescape on, CSV formula-injection guard, no shell use except fixed-argv `streamlit` launch, strict boto3 read-only wrapper, no secrets in source, `pip-audit` clean, `bandit` clean at medium+.
