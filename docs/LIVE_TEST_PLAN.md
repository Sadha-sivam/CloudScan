# Optional live misconfiguration test plan (NOT EXECUTED, requires explicit approval)

Purpose: confirm detection of *real* AWS responses for a few high-value rules. Run **only** in a brand-new, disposable AWS account with a budget alarm, never in an account holding data.

Principles: smallest possible resources; everything tagged `cloudscan-test=true`; no public exposure of real data (empty objects only); tear down at the end; use an admin identity *separate from* the scanner's read-only identity (the scanner never changes anything).

| Step | Create (by you, with your own tooling) | Expect | Cleanup |
|---|---|---|---|
| 1 | Empty S3 bucket, Block Public Access off at bucket+account, no TLS policy | S3-002, S3-003?, S3-004, S3-005, S3-006 | delete bucket |
| 2 | IAM user with console password, no MFA; one access key | IAM-003, IAM-004/012 after aging | delete user |
| 3 | Security group allowing 22/tcp from 0.0.0.0/0 (unattached) | NET-001 (lowered, unused) | delete SG |
| 4 | Unencrypted 1 GiB EBS volume, unattached | EC2-002, EC2-003 | delete volume |
| 5 | CloudTrail disabled (new account default) | LOG-001 | none |
| 6 | Role with `Principal: {"AWS": "*"}` plus a harmless `Deny *` policy | IAM-016 | delete role |

Do **not** create public snapshots/AMIs/databases, and do not weaken anything in an account you care about. After each step: scan, compare findings to the expectation, remove the resource, rescan and confirm *Resolved*. Record results in `docs/PARITY_REPORT.md`.
