# Architecture

```
 CLI / REST API / Streamlit dashboard         (thin layers, no scanning logic)
                    |
                 scanner.run_scan()           orchestration + New/Open/Resolved comparison
      +-------------+---------------+
      |             |               |
  Collector     Rule engine      Storage (SQLite)
 mock | aws     JSON + Python     scans, findings, resources, resolutions
      |             |
 normalize.py   risk.py + remediation.py
      |
 Normalized Pydantic models
                    |
              Reporting: JSON / CSV / HTML
```

## Why it is shaped this way

- **Only the collector differs between mock and live mode.** `MockCollector` reads AWS-API-shaped JSON; `AWSCollector` calls boto3. Both return the same "raw bundle", which `normalize.py` turns into provider-agnostic models. Rules, risk, storage and reports never know which one ran, so the mock tests exercise the real pipeline. The scan result records its `source` and every report says whether the data was sample or live.
- **Unknown is not the same as bad.** Models use `None` for settings that could not be read. Checks never raise findings on unknown values, and unreadable areas make previous findings *Could not verify*.
- **Rules are JSON metadata plus Python checks.** The JSON carries ID, severity, description, evidence requirements, impact, remediation and references. A named Python function carries the logic, for cases like "is this CIDR effectively public" that JSON cannot express. Loading validates every rule against a schema and checks that its function exists.
- **Findings are identified by `sha256(rule_id | resource_id)`.** The same problem on the same resource is the same finding across scans, which is what makes New / Still open / Resolved possible. History is compared only within the same source and account, so mock and live results never mix.
- **Remediation is text.** `Remediation.automated` is typed as `Literal[False]`; there is no code path that executes a suggested command, and CLI examples are shell-quoted when they contain resource names.
- **A broken rule cannot break a scan.** Check exceptions are caught per resource and reported as scan problems.

## Adding Azure later

1. Add an `AzureCollector` that returns a raw bundle (or a new normalizer) producing the same models, for example mapping an Azure storage account to `S3Bucket`-like fields or introducing a generic `StorageBucket` model.
2. Set `provider = Provider.AZURE`, add Azure rule definitions with `"provider": "azure"`.
3. Storage, reports, CLI, API and dashboard already carry the provider and need no changes.

## Data model

SQLite tables: `scans` (one row per scan, full record as JSON), `findings`, `resources` and `resolutions` (resolved or unverified findings), all keyed by `scan_id` with cascading deletes. The file is created with mode `0600`.

---
# 2.0 additions

```
CLI / FastAPI / Streamlit ──► scanner.run_scan ──► Collector ──► raw bundle ──► normalize ──► RuleEngine ──► lifecycle ──► SQLite
                                (single core)      mock | AWS      (dicts)      (pydantic)   (CHECKS)      (state)       (scans + finding_state)
```
- **Raw bundle convention:** a missing key = unknown (read failed/skipped); `null` = collected and not configured. Rules never raise from unknown values.
- **Collectors:** `collectors/aws.py` (core, S3, IAM, EC2, CloudTrail, read-only wrapper, allow-list) + `collectors/aws_services.py` (all other services). The IAM policy is generated from `ALLOWED_OPERATIONS`.
- **Rule engine:** `rules/definitions/*.json` (metadata, remediation, references, `requires`) + `rules/checks/*.py` (detection). Checks return 0..n `CheckResult`s with evidence, discriminator (for multiple findings per resource), confidence, cross-account flag and risk flags that feed severity modifiers. `RuleConfig` applies disabling, overrides, parameters, trusted accounts and exclusions. Findings are de-duplicated by fingerprint (`sha256(rule|resource[|discriminator])`).
- **Lifecycle (`lifecycle.py`):** per-finding persistent state. Missing finding -> Resolved only if no `requires` operation failed/was skipped for its region/resource, its rule ran, and its region was scanned; otherwise Unable to verify (carried forward). Suppressed findings are tracked separately.
- **Metrics:** per scan - collection/evaluation seconds, API calls per operation, slowest rules, resource counts.
- **Cross-account:** policy analysis extracts external account IDs; `trusted_account_ids` and `aws:PrincipalOrgID` conditions suppress approved access.
