# Known limitations

- **No real AWS validation yet.** All AWS behaviour is verified against mock data, moto and botocore stubs only. IAM action names, error codes for "service not enabled", and rate-limit behaviour need confirmation in a test account.
- **Moto gaps:** `lambda:ListFunctionUrlConfigs` is not implemented (LAM-001 is covered by unit tests, not end-to-end); `ecr-public`, AWS Backup `ListProtectedResources` and IAM Access Analyzer are not simulated and are **not implemented** (no Access Analyzer, no public-ECR or per-resource Backup coverage checks).
- **Collector performance:** IAM user data uses per-user calls (O(users x 6)) and regions are scanned sequentially. Large accounts will be slow; use `--region` / `--services`. Planned fix: `GetAccountAuthorizationDetails`, credential report, parallel regions.
- **Static policy analysis** (IAM-014/015/019, trust and resource-policy checks) reads policy documents only; SCPs, permission boundaries, session policies and most conditions are not evaluated. Privilege-escalation methods are a documented subset.
- **Heuristic rules:** SSM-001 and LAM-005 (names/value patterns), LOG-008/009 (event-name tokens in filter patterns), LAM-007 (deprecated-runtime list is a dated snapshot), ECR-002 (basic scan summary only; Inspector enhanced scanning is not read), ELB-003, BKP-001 (cannot see non-AWS backup tools), S3-008. All are listed in `RULE_COVERAGE.md` as needing manual validation.
- **Not implemented** (no reliable API signal or out of scope): Lambda missing-logging detection; RDS/ELB classic load balancers; S3 "insecure encryption configuration" beyond missing default encryption; DynamoDB, EFS, OpenSearch, API Gateway, CloudFront; AWS Organizations/SCP analysis; multi-account orchestration (scan each account with its own profile).
- NET-007 (unrestricted egress) is opt-in/disabled by default.
- Lifecycle state is per scope (source:provider:account); deleting a scan from history does not change lifecycle state (`Database.reset_state` clears it).
- The dashboard has no authentication of its own, so it only binds to loopback; use an SSH tunnel for remote access.
- Reference URLs point to AWS documentation pages and were not machine-verified for liveness.
