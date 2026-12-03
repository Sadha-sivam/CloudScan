# AWS read-only setup

CloudScan only reads configuration. This guide creates the smallest set of permissions it needs. Use a **test account first**: the AWS collector has been verified against simulated AWS (moto), **not yet against a real account**. Follow [AWS_TEST_ACCOUNT.md](AWS_TEST_ACCOUNT.md).

## 1. Create the policy

The policy is in [`iam/cloudscan-readonly-policy.json`](../iam/cloudscan-readonly-policy.json). It contains only `Get`, `List` and `Describe` actions, plus `iam:GenerateCredentialReport`, which asks AWS to prepare a read-only report of credential status and changes nothing. The file is generated from the collector's allow-list (`python tools/generate_iam_policy.py`) and a test fails if it ever grants more or less than the scanner uses.

```bash
aws iam create-policy --policy-name CloudScanReadOnly \
    --policy-document file://iam/cloudscan-readonly-policy.json
```

## 2. Give the scanner an identity

Prefer temporary credentials. Pick one:

**A. IAM Identity Center (SSO).** Create a permission set that uses the policy above, assign it to yourself for the target account, then:

```bash
aws configure sso --profile cloudscan
aws sso login --profile cloudscan
cloudscan scan --aws --profile cloudscan --region us-east-1
```

**B. A role you assume.** Create the role with a trust policy that names who may use it. Replace the account ID and keep the external ID secret.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::<SCANNER-ACCOUNT-ID>:user/<your-user>" },
    "Action": "sts:AssumeRole",
    "Condition": { "StringEquals": { "sts:ExternalId": "<long-random-value>" } }
  }]
}
```

```bash
aws iam create-role --role-name CloudScanReadOnly --assume-role-policy-document file://trust.json
aws iam attach-role-policy --role-name CloudScanReadOnly \
    --policy-arn arn:aws:iam::<ACCOUNT-ID>:policy/CloudScanReadOnly

export CLOUDSCAN_AWS_EXTERNAL_ID='<long-random-value>'
cloudscan scan --aws --role-arn arn:aws:iam::<ACCOUNT-ID>:role/CloudScanReadOnly
```

**C. An instance or task role** with the policy attached. Run `cloudscan scan --aws` on that host; boto3 finds the credentials itself.

Avoid long-lived access keys. If you must use them, put them in `~/.aws/credentials` or environment variables, never in files in this project.

## 3. Run a scan

```bash
cloudscan scan --aws --region us-east-1 --region eu-west-1 --report-dir reports
```

Without `--region`, CloudScan scans every region enabled for the account. S3 and IAM are global and are read once.

## What CloudScan calls

| Service | Operations | Used for |
|---|---|---|
| sts | GetCallerIdentity | Identify the account being scanned |
| s3 | GetBucketAcl, GetBucketEncryption, GetBucketLocation, GetBucketLogging, GetBucketPolicy, GetBucketPolicyStatus, GetBucketTagging, GetBucketVersioning, GetPublicAccessBlock, ListBuckets | Bucket list and per-bucket security settings |
| s3control | GetPublicAccessBlock | Account-level Block Public Access |
| iam | GenerateCredentialReport, GetAccessKeyLastUsed, GetAccountSummary, GetCredentialReport, GetGroupPolicy, GetLoginProfile, GetPolicyVersion, GetUserPolicy, ListAccessKeys, ListAttachedGroupPolicies, ListAttachedUserPolicies, ListGroupPolicies, ListGroupsForUser, ListMFADevices, ListPolicies, ListUserPolicies, ListUserTags, ListUsers | Users, MFA, keys, policies, root credential report |
| ec2 | DescribeNetworkInterfaces, DescribeRegions, DescribeSecurityGroups | Security groups and which are attached to network interfaces |
| cloudtrail | DescribeTrails, GetTrailStatus | Trail configuration and logging status |

Besides these, one `sts:AssumeRole` call is made *only* when you pass `--role-arn`, to obtain temporary credentials for the scan.

## How read-only is enforced

1. Every boto3 client is wrapped in `ReadOnlyClient`. A call to any operation that is not on the allow-list raises `WriteOperationBlocked` before a request is made.
2. A static test scans the collector for mutating call names (`create_`, `delete_`, `put_`, `attach_`, `authorize_`...) and fails the build if it finds one.
3. A test confirms that the IAM policy file grants exactly what the allow-list uses, no more.
4. Tests confirm the blocked calls never reach (simulated) AWS.

Because the IAM policy is the final authority, even a bug in CloudScan could not modify your account with these permissions.

## When something cannot be read

A denied or throttled call does not stop the scan. It is recorded under "Scan problems" in the reports, the affected setting is treated as unknown (never as a failure), and findings from the previous scan in that area are shown as **Could not verify** instead of **Resolved**.

## Cost

The calls above are free control-plane reads. A large account with many buckets and users takes minutes because several calls are made per bucket and per user; throttling is handled with automatic retries.
