# Validating against a separate AWS test account

**Status: NOT EXECUTED.** No real AWS account has been scanned by this project's development. Nothing here runs until *you* approve and run it. Never paste access keys into a chat; use named profiles or environment credentials on your own machine.

## Rules of engagement
- Use a dedicated test account (not production) and a dedicated profile. Never root credentials (the scanner refuses them).
- The scan is read-only: only operations in `ALLOWED_OPERATIONS` can be called (runtime-enforced; the matching IAM policy is `iam/cloudscan-readonly-policy.json`). It never calls `GetSecretValue`, `GetParameter`, `GetObject` or any write.
- The first run only reads the account's *existing* configuration. Do not create insecure resources for it.

## Procedure
1. **Create the policy and identity** (`docs/AWS_SETUP.md`): attach `iam/cloudscan-readonly-policy.json` to a role or SSO permission set in the test account.
2. **Configure a profile** (`aws configure sso --profile cloudscan-test`, then `aws sso login --profile cloudscan-test`).
3. **Verify the identity yourself first:** `aws sts get-caller-identity --profile cloudscan-test` - confirm the account ID is the test account.
4. **Run a narrow first scan** with the account guard and one region:
   ```bash
   cloudscan scan --aws --profile cloudscan-test --expect-account 111122223333 \
       --region us-east-1 --services s3,iam,ec2 --report-dir ./reports-first
   ```
   If the credentials belong to any other account the run aborts after a single `sts:GetCallerIdentity` call.
5. **Review "Coverage"** (dashboard tab or `scan.collection_issues` in the JSON report): every permission failure is listed with service, operation, region. Fix the policy, do not ignore them. Findings depending on a failed read show as *Unable to verify*, never *Resolved*.
6. **Widen:** all services and the regions you use: `cloudscan scan --aws --profile cloudscan-test --expect-account 111122223333`.
7. **Compare against what you expect:** for 10-20 findings, open the resource in the AWS console and confirm the evidence. Record any false positive/negative in `docs/PARITY_REPORT.md` (Real AWS column) with the rule ID and fix the rule.
8. **Check secrets hygiene:** `grep -ri "<a known secret value>" reports-first/ ~/.cloudscan/` must return nothing.
9. **Rescan** and confirm statuses: unchanged findings are *Still open*; fixing one then rescanning yields *Resolved*; revoking one read permission yields *Unable to verify* (and restoring it brings the finding back as *Still open*, not *New*).

## Things only a real account can tell us (not yet known)
IAM action names in the policy against the Service Authorization Reference; behaviour of `GetCredentialReport` timing; regions where services are unsupported (expect recorded `error` issues, region-scoped); `DescribeSnapshots` public filter; Lambda `ListFunctionUrlConfigs` (not simulated by moto); Security Hub/GuardDuty "not enabled" error codes; throttling on large accounts.

## Optional controlled misconfiguration test (needs your explicit approval)
See [LIVE_TEST_PLAN.md](LIVE_TEST_PLAN.md). It is a plan only and must only ever run in an isolated, disposable account.
