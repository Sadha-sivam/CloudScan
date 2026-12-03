# Rule catalogue

CloudScan ships 96 rules. This file is generated from the JSON rule definitions in `src/cloudscan/rules/definitions/` (run `python tools/generate_docs.py` to refresh it).

| ID | Severity | Service | What it detects |
|---|---|---|---|
| LOG-001 | High | CloudTrail | CloudTrail is not logging |
| LOG-002 | Medium | CloudTrail | No CloudTrail trail covers all regions |
| LOG-003 | Low | CloudTrail | CloudTrail log file validation is disabled |
| ECR-001 | Medium | ECR | ECR repository has no image scanning |
| ECR-002 | Medium | ECR | Latest ECR image has critical or high vulnerabilities |
| ECR-003 | High | ECR | ECR repository policy allows any principal |
| ECS-001 | High | ECS | ECS task role is overly permissive |
| ECS-002 | High | ECS | ECS task definition has secrets in environment variables |
| ECS-003 | High | ECS | ECS container runs in privileged mode |
| ECS-004 | High | ECS | ECS service has public IPs and an internet-open security group |
| EKS-001 | High | EKS | EKS API endpoint is public and open to the internet |
| EKS-002 | Medium | EKS | EKS control plane logging is incomplete |
| EKS-003 | Medium | EKS | EKS secrets are not envelope-encrypted |
| EKS-004 | Low | EKS | EKS cluster uses legacy ConfigMap-only authentication |
| EC2-001 | Medium | EC2 | EC2 instance allows IMDSv1 |
| EC2-002 | Medium | EC2 | EBS volume is not encrypted |
| EC2-003 | Low | EC2 | EBS volume is unattached |
| EC2-004 | Low | EC2 | EBS encryption by default is disabled in region |
| EC2-005 | Critical | EC2 | EBS snapshot is shared publicly |
| EC2-006 | High | EC2 | AMI is shared publicly |
| IAM-001 | High | IAM | IAM policy grants full administrator access (Action * on Resource *) |
| IAM-002 | High | IAM | IAM user has full administrator privileges |
| IAM-003 | High | IAM | IAM console user has no MFA |
| IAM-004 | Medium | IAM | IAM access key is older than the rotation limit |
| IAM-005 | Critical | IAM | Root user has no MFA |
| IAM-006 | Critical | IAM | Root user has access keys |
| IAM-007 | Medium | IAM | Root user was used recently |
| IAM-008 | Medium | IAM | Too many IAM users have administrator access |
| IAM-009 | Low | IAM | Permissions are attached directly to an IAM user |
| IAM-010 | Medium | IAM | IAM password policy is weak or missing |
| IAM-011 | Low | IAM | IAM user has an unused console password |
| IAM-012 | Medium | IAM | IAM access key unused for 90+ days |
| IAM-013 | Low | IAM | Inactive IAM access key has not been deleted |
| IAM-014 | High | IAM | Identity has IAM privilege-escalation permissions |
| IAM-015 | Medium | IAM | Identity has service-wide wildcard permissions on all resources |
| IAM-016 | Critical | IAM | IAM role trust policy allows any principal |
| IAM-017 | Medium | IAM | IAM role trusts another AWS account without ExternalId or organization condition |
| IAM-018 | High | IAM | Service role has administrator or escalation permissions |
| IAM-019 | Medium | IAM | Identity can read every secret and parameter |
| KMS-001 | Medium | KMS | KMS key is scheduled for deletion |
| KMS-002 | Medium | KMS | KMS key rotation is disabled |
| KMS-003 | Critical | KMS | KMS key policy allows any principal |
| KMS-004 | Medium | KMS | KMS key policy grants another AWS account access |
| KMS-005 | Medium | KMS | KMS key has grants to other AWS accounts |
| LAM-001 | High | Lambda | Lambda function URL has no authentication |
| LAM-002 | High | Lambda | Lambda resource policy allows any principal |
| LAM-003 | Medium | Lambda | Lambda resource policy grants another AWS account access |
| LAM-004 | High | Lambda | Lambda execution role is overly permissive |
| LAM-005 | High | Lambda | Lambda environment variables appear to contain secrets |
| LAM-006 | Low | Lambda | Lambda environment variables are not encrypted with a customer-managed key |
| LAM-007 | Medium | Lambda | Lambda function uses a deprecated runtime |
| LOG-004 | Low | CloudTrail | CloudTrail trail is not encrypted with KMS |
| LOG-005 | Critical | CloudTrail | CloudTrail log bucket is publicly accessible |
| LOG-006 | Low | CloudTrail | CloudTrail log bucket has no access logging |
| LOG-007 | Low | CloudTrail | CloudTrail trail does not send events to CloudWatch Logs |
| LOG-008 | Low | CloudWatch | Security metric filter missing for CloudTrail events |
| LOG-009 | Low | CloudWatch | Security metric filter has no alarm |
| LOG-010 | High | CloudTrail | CloudTrail reports a log delivery error |
| NET-001 | High | EC2 | SSH (port 22) is open to the internet |
| NET-002 | High | EC2 | RDP (port 3389) is open to the internet |
| NET-003 | Critical | EC2 | Database port is open to the internet |
| NET-004 | Critical | EC2 | All ports and protocols are open to the internet |
| NET-005 | High | EC2 | Legacy or administrative service port is open to the internet |
| NET-006 | Medium | EC2 | Default security group allows inbound traffic from IP ranges |
| NET-007 | Low | VPC | Security group allows unrestricted outbound traffic |
| NET-008 | Low | EC2 | EC2 instance has a public IP address |
| NET-009 | Medium | VPC | VPC has no flow logs |
| ELB-001 | Medium | ELB | Load balancer has an HTTP listener without HTTPS redirect |
| ELB-002 | Medium | ELB | Load balancer TLS policy allows TLS 1.0/1.1 |
| ELB-003 | High | ELB | Internet-facing load balancer exposes administrative or database ports |
| MSG-001 | High | SNS/SQS | SNS topic or SQS queue policy allows any principal |
| MSG-002 | Medium | SNS/SQS | SNS topic or SQS queue policy grants another AWS account access |
| RDS-001 | High | RDS | RDS database is publicly accessible |
| RDS-002 | High | RDS | RDS storage is not encrypted |
| RDS-003 | Medium | RDS | RDS backup retention is too short |
| RDS-004 | Low | RDS | RDS deletion protection is disabled |
| RDS-005 | Medium | RDS | RDS snapshot is not encrypted |
| RDS-006 | Critical | RDS | RDS snapshot is shared publicly |
| RDS-007 | High | RDS | Database security group allows the internet on the database port |
| RDS-008 | Low | RDS | RDS database exports no logs to CloudWatch |
| S3-001 | Critical | S3 | S3 bucket is publicly accessible |
| S3-002 | High | S3 | S3 Block Public Access is not fully enabled |
| S3-003 | Medium | S3 | S3 bucket has no default encryption |
| S3-004 | Low | S3 | S3 bucket versioning is not enabled |
| S3-005 | Low | S3 | S3 server access logging is disabled |
| S3-006 | Medium | S3 | S3 bucket policy does not enforce TLS |
| S3-007 | Medium | S3 | S3 bucket policy grants access to another AWS account |
| S3-008 | Low | S3 | CloudTrail log bucket has no S3 Object Lock |
| SEC-001 | Medium | Secrets Manager | Secret has no automatic rotation |
| SEC-002 | Critical | Secrets Manager | Secret resource policy allows any principal |
| SEC-003 | Medium | Secrets Manager | Secret resource policy grants another AWS account access |
| SSM-001 | Medium | Systems Manager | Sensitive-looking SSM parameter is not a SecureString |
| SVC-001 | Medium | GuardDuty | GuardDuty is not enabled in region |
| SVC-002 | Low | Security Hub | Security Hub is not enabled in region |
| SVC-003 | Medium | AWS Config | AWS Config is not recording in region |
| BKP-001 | Low | AWS Backup | No AWS Backup plan in a region with backup-able resources |

Severity can be raised or lowered by one level from context (for example, a bucket tagged `data-classification=confidential`, or a security group attached to nothing). The finding records the base severity and the reason for any change.

## LOG-001: CloudTrail is not logging

**Severity:** High &nbsp; **Service:** CloudTrail &nbsp; **Category:** Logging and monitoring

**What it checks.** No CloudTrail trail exists or none is actively logging.

**Why it matters.** Without CloudTrail there is no record of API activity, so intrusions cannot be detected or investigated and compliance evidence is missing.

**Evidence collected.** List of trails; IsLogging status.

**How to fix it.** Create or start a multi-region trail delivering to a protected S3 bucket.

1. Create a multi-region trail with log file validation.
2. Deliver to a dedicated, encrypted bucket with restricted access.
3. Start logging if a trail exists but is stopped.

Example command (CloudScan never runs it):

```bash
aws cloudtrail start-logging --name {trail_name}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 3.1

**References.** [Creating a trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html)

## LOG-002: No CloudTrail trail covers all regions

**Severity:** Medium &nbsp; **Service:** CloudTrail &nbsp; **Category:** Logging and monitoring

**What it checks.** Trails are logging, but none is configured as multi-region.

**Why it matters.** Activity in other regions, a favourite place for attackers to hide crypto-mining or backdoors, goes unrecorded.

**Evidence collected.** Trail multi-region flags.

**How to fix it.** Enable multi-region logging.

1. Update the trail to be a multi-region trail.

Example command (CloudScan never runs it):

```bash
aws cloudtrail update-trail --name {trail_name} --is-multi-region-trail
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 3.1

**References.** [Receiving log files from multiple regions](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/receive-cloudtrail-log-files-from-multiple-regions.html)

## LOG-003: CloudTrail log file validation is disabled

**Severity:** Low &nbsp; **Service:** CloudTrail &nbsp; **Category:** Logging and monitoring

**What it checks.** The trail does not have log file integrity validation enabled.

**Why it matters.** Without validation, tampering with or deleting log files cannot be detected, weakening forensic evidence.

**Evidence collected.** LogFileValidationEnabled.

**How to fix it.** Enable log file validation.

1. Enable log file validation on the trail.

Example command (CloudScan never runs it):

```bash
aws cloudtrail update-trail --name {trail_name} --enable-log-file-validation
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 3.2

**References.** [Log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)

## ECR-001: ECR repository has no image scanning

**Severity:** Medium &nbsp; **Service:** ECR &nbsp; **Category:** Vulnerability management

**What it checks.** Scan-on-push is off and no registry scanning rule covers the repository.

**Why it matters.** Vulnerable images are deployed unnoticed.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable scan on push or a registry scanning rule.

1. Enable scan on push or a registry scanning rule.

Example command (CloudScan never runs it):

```bash
aws ecr put-image-scanning-configuration --repository-name {repository} --image-scanning-configuration scanOnPush=true --region {region}
```

**References.** [AWS documentation: ecrscan](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html)

## ECR-002: Latest ECR image has critical or high vulnerabilities

**Severity:** Medium &nbsp; **Service:** ECR &nbsp; **Category:** Vulnerability management

**What it checks.** The most recently pushed image has critical/high findings in its basic scan summary.

**Why it matters.** Known exploitable vulnerabilities in deployed containers.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Rebuild on patched base images.

1. Rebuild on patched base images.

**References.** [AWS documentation: ecrscan](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html)

## ECR-003: ECR repository policy allows any principal

**Severity:** High &nbsp; **Service:** ECR &nbsp; **Category:** Dangerous policy

**What it checks.** The repository policy has Principal '*' without a restricting condition.

**Why it matters.** Anyone can pull (or push) your images.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the principal.

1. Restrict the principal.

**References.** [AWS documentation: ecrpol](https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-policies.html)

## ECS-001: ECS task role is overly permissive

**Severity:** High &nbsp; **Service:** ECS &nbsp; **Category:** Excessive permissions

**What it checks.** The task role has administrator access or privilege-escalation permissions.

**Why it matters.** Container compromise becomes account compromise.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Use a least-privilege task role.

1. Use a least-privilege task role.

**References.** [AWS documentation: ecstask](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)

## ECS-002: ECS task definition has secrets in environment variables

**Severity:** High &nbsp; **Service:** ECS &nbsp; **Category:** Secret exposure

**What it checks.** Container environment variables appear to hold literal secrets (names only are stored).

**Why it matters.** Task definitions are readable by anyone with ecs:DescribeTaskDefinition.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Use the 'secrets' field referencing Secrets Manager or SSM.

1. Use the 'secrets' field referencing Secrets Manager or SSM.

**References.** [AWS documentation: ecssecret](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/specifying-sensitive-data.html)

## ECS-003: ECS container runs in privileged mode

**Severity:** High &nbsp; **Service:** ECS &nbsp; **Category:** Container hardening

**What it checks.** A container definition sets privileged=true.

**Why it matters.** A container escape gives root on the host.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Remove privileged mode.

1. Remove privileged mode.

**References.** [AWS documentation: ecssec](https://docs.aws.amazon.com/AmazonECS/latest/bestpracticesguide/security.html)

## ECS-004: ECS service has public IPs and an internet-open security group

**Severity:** High &nbsp; **Service:** ECS &nbsp; **Category:** Network exposure

**What it checks.** Tasks receive public IPs and a security group allows ingress from the internet.

**Why it matters.** Tasks are directly reachable from the internet.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Run tasks in private subnets behind a load balancer.

1. Run tasks in private subnets behind a load balancer.

**References.** [AWS documentation: ecssec](https://docs.aws.amazon.com/AmazonECS/latest/bestpracticesguide/security.html); [AWS documentation: sg](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## EKS-001: EKS API endpoint is public and open to the internet

**Severity:** High &nbsp; **Service:** EKS &nbsp; **Category:** Network exposure

**What it checks.** The cluster endpoint is public with 0.0.0.0/0 allowed.

**Why it matters.** The Kubernetes API is exposed to internet scanning and credential attacks.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict public access CIDRs or use private endpoint only.

1. Restrict public access CIDRs or use private endpoint only.

Example command (CloudScan never runs it):

```bash
aws eks update-cluster-config --name {cluster_name} --resources-vpc-config endpointPublicAccess=false,endpointPrivateAccess=true --region {region}
```

**References.** [AWS documentation: eksep](https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html)

## EKS-002: EKS control plane logging is incomplete

**Severity:** Medium &nbsp; **Service:** EKS &nbsp; **Category:** Logging gap

**What it checks.** api, audit or authenticator logs are not enabled.

**Why it matters.** Cluster access cannot be audited.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable the missing log types.

1. Enable the missing log types.

**References.** [AWS documentation: ekslog](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)

## EKS-003: EKS secrets are not envelope-encrypted

**Severity:** Medium &nbsp; **Service:** EKS &nbsp; **Category:** Encryption at rest

**What it checks.** No KMS encryption configuration for Kubernetes secrets.

**Why it matters.** Secrets in etcd rely only on volume encryption.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable envelope encryption of secrets with a KMS key.

1. Enable envelope encryption of secrets with a KMS key.

**References.** [AWS documentation: eksenc](https://docs.aws.amazon.com/eks/latest/userguide/enable-kms.html)

## EKS-004: EKS cluster uses legacy ConfigMap-only authentication

**Severity:** Low &nbsp; **Service:** EKS &nbsp; **Category:** Access configuration

**What it checks.** authenticationMode is CONFIG_MAP; access entries (API) are not enabled.

**Why it matters.** aws-auth ConfigMap edits are hard to audit and easy to break.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Migrate to API_AND_CONFIG_MAP then API mode.

1. Migrate to API_AND_CONFIG_MAP then API mode.

**References.** [AWS documentation: eksae](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html)

## EC2-001: EC2 instance allows IMDSv1

**Severity:** Medium &nbsp; **Service:** EC2 &nbsp; **Category:** Credential exposure

**What it checks.** The instance metadata service accepts requests without a session token (HttpTokens=optional).

**Why it matters.** SSRF or open-proxy bugs in applications can steal the instance role's credentials.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Require IMDSv2 on the instance and set it as the launch default.

1. Require IMDSv2 on the instance and set it as the launch default.

Example command (CloudScan never runs it):

```bash
aws ec2 modify-instance-metadata-options --instance-id {instance_id} --http-tokens required --region {region}
```

**Benchmarks.** AWS FSBP EC2.8

**References.** [AWS documentation: imds](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)

## EC2-002: EBS volume is not encrypted

**Severity:** Medium &nbsp; **Service:** EC2 &nbsp; **Category:** Encryption at rest

**What it checks.** The EBS volume is not encrypted.

**Why it matters.** Data on the volume and its snapshots is readable if the media or snapshot is accessed outside the instance.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create an encrypted copy via snapshot and replace the volume.

1. Create an encrypted copy via snapshot and replace the volume.
2. Enable EBS encryption by default in the region.

**Benchmarks.** CIS AWS Foundations 2.2.1

**References.** [AWS documentation: ebs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html)

## EC2-003: EBS volume is unattached

**Severity:** Low &nbsp; **Service:** EC2 &nbsp; **Category:** Hygiene

**What it checks.** The volume is in the 'available' state and not attached to an instance.

**Why it matters.** Forgotten volumes retain data that nobody monitors or patches, and incur cost.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Snapshot if needed, then delete the volume.

1. Snapshot if needed, then delete the volume.

**References.** [AWS documentation: ebs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html)

## EC2-004: EBS encryption by default is disabled in region

**Severity:** Low &nbsp; **Service:** EC2 &nbsp; **Category:** Encryption at rest

**What it checks.** New EBS volumes in this region are not encrypted by default.

**Why it matters.** Any volume created without explicit encryption will be plaintext.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable EBS encryption by default in the region.

1. Enable EBS encryption by default in the region.

Example command (CloudScan never runs it):

```bash
aws ec2 enable-ebs-encryption-by-default --region {region}
```

**References.** [AWS documentation: ebs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html)

## EC2-005: EBS snapshot is shared publicly

**Severity:** Critical &nbsp; **Service:** EC2 &nbsp; **Category:** Data exposure

**What it checks.** An EBS snapshot owned by this account is restorable by all AWS accounts.

**Why it matters.** Anyone can copy the snapshot and read all data on it.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Make the snapshot private immediately; assume the data was copied and rotate any secrets it contained.

1. Make the snapshot private immediately; assume the data was copied and rotate any secrets it contained.

Example command (CloudScan never runs it):

```bash
aws ec2 modify-snapshot-attribute --snapshot-id {artifact_id} --attribute createVolumePermission --operation-type remove --group-names all --region {region}
```

**References.** [AWS documentation: ebssnap](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)

## EC2-006: AMI is shared publicly

**Severity:** High &nbsp; **Service:** EC2 &nbsp; **Category:** Data exposure

**What it checks.** An AMI owned by this account is public.

**Why it matters.** Images often contain credentials, keys and proprietary software.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Make the AMI private unless publication is intended and the image has been scrubbed.

1. Make the AMI private unless publication is intended and the image has been scrubbed.

Example command (CloudScan never runs it):

```bash
aws ec2 modify-image-attribute --image-id {artifact_id} --launch-permission "Remove=[{{Group=all}}]" --region {region}
```

**References.** [AWS documentation: ami](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sharingamis-intro.html)

## IAM-001: IAM policy grants full administrator access (Action * on Resource *)

**Severity:** High &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** A customer-managed policy contains an Allow statement with Action '*' and Resource '*'.

**Why it matters.** Any identity with this policy can do anything in the account, including disabling logging, reading all data and creating new credentials. A stolen key becomes full account compromise.

**Evidence collected.** Policy document statements; Attachment count.

**How to fix it.** Replace the wildcard policy with least-privilege permissions.

1. Identify which users, groups and roles use the policy.
2. Use IAM Access Analyzer policy generation or last-accessed data to build a least-privilege policy.
3. Attach the new policy, detach this one, then delete it.

Example command (CloudScan never runs it):

```bash
aws iam list-entities-for-policy --policy-arn {policy_arn}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.16

**References.** [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-002: IAM user has full administrator privileges

**Severity:** High &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** The user has administrator access through an attached policy, an inline policy, or a group.

**Why it matters.** Long-lived administrator credentials are the most valuable target for attackers. Compromise of this user is compromise of the whole account.

**Evidence collected.** Attached and inline policies; Group-inherited policies.

**How to fix it.** Remove standing administrator access; use roles with temporary credentials.

1. Confirm the user truly needs administrator access.
2. Replace with scoped permissions or role-based, time-limited admin access (IAM Identity Center / assume-role with MFA).
3. Detach the administrator policy or remove the user from the admin group.

Example command (CloudScan never runs it):

```bash
aws iam detach-user-policy --user-name {user_name} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.16

**References.** [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-003: IAM console user has no MFA

**Severity:** High &nbsp; **Service:** IAM &nbsp; **Category:** Authentication

**What it checks.** The user has a console password but no MFA device.

**Why it matters.** A leaked or guessed password is enough to access the account. MFA blocks the large majority of credential-stuffing and phishing takeovers.

**Evidence collected.** Login profile present; MFA devices registered.

**How to fix it.** Register an MFA device and enforce MFA with an IAM policy.

1. Have the user register a virtual or hardware MFA device.
2. Attach a policy that denies actions unless MFA is present.
3. Prefer IAM Identity Center with MFA instead of IAM users.

Example command (CloudScan never runs it):

```bash
aws iam list-mfa-devices --user-name {user_name}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.10

**References.** [Using MFA in AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)

## IAM-004: IAM access key is older than the rotation limit

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Credential hygiene

**What it checks.** An active access key is older than the allowed maximum age (default 90 days).

**Why it matters.** Old keys are more likely to have been copied into scripts, repositories or laptops. The longer a key lives the larger its exposure window.

**Evidence collected.** Access key status and creation date.

**How to fix it.** Rotate or delete the old access key.

1. Create a new key and update the application.
2. Confirm the new key works, then deactivate and delete the old key.
3. Prefer IAM roles or short-lived credentials over long-lived keys.

Example command (CloudScan never runs it):

```bash
aws iam update-access-key --user-name {user_name} --access-key-id {access_key_id} --status Inactive
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.14

**References.** [Managing access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html)

## IAM-005: Root user has no MFA

**Severity:** Critical &nbsp; **Service:** IAM &nbsp; **Category:** Root account

**What it checks.** MFA is not enabled for the AWS account root user.

**Why it matters.** The root user cannot be restricted by IAM policies. Without MFA, a leaked root password gives complete, irrevocable control of the account.

**Evidence collected.** Account summary AccountMFAEnabled.

**How to fix it.** Enable MFA (preferably hardware) on the root user.

1. Sign in as root and register a hardware or virtual MFA device.
2. Store recovery information securely and restrict who can use root.

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.5

**References.** [Root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)

## IAM-006: Root user has access keys

**Severity:** Critical &nbsp; **Service:** IAM &nbsp; **Category:** Root account

**What it checks.** The root user has one or more access keys.

**Why it matters.** Root access keys grant unrestricted programmatic access and cannot be limited by policy. Leaked keys lead to total account takeover.

**Evidence collected.** Account summary AccountAccessKeysPresent.

**How to fix it.** Delete all root access keys.

1. Sign in as root, open Security credentials and delete every access key.
2. Use IAM roles or Identity Center for programmatic access.

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.4

**References.** [Root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)

## IAM-007: Root user was used recently

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Root account

**What it checks.** The root user signed in or used a key within the configured window (default 30 days).

**Why it matters.** Day-to-day use of root bypasses least privilege and is a strong signal of poor operational practice or of account misuse.

**Evidence collected.** Credential report root last-used dates.

**How to fix it.** Stop using root for routine tasks and investigate recent root activity.

1. Review CloudTrail for recent root activity and confirm it was legitimate.
2. Create IAM roles/users for daily work and reserve root for the few tasks that require it.

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.7

**References.** [Root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)

## IAM-008: Too many IAM users have administrator access

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** The number of users with administrator access exceeds the threshold (default 3).

**Why it matters.** Every administrator is another high-value credential to protect. Large admin populations increase breach likelihood and blast radius.

**Evidence collected.** List of administrator users.

**How to fix it.** Reduce the number of administrators.

1. Review each administrator and remove access that is not required.
2. Move to role-based, time-limited elevation.

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.16

**References.** [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-009: Permissions are attached directly to an IAM user

**Severity:** Low &nbsp; **Service:** IAM &nbsp; **Category:** Governance

**What it checks.** The user has managed or inline policies attached directly instead of through groups or roles.

**Why it matters.** Per-user permissions are hard to audit and tend to accumulate, causing privilege creep.

**Evidence collected.** Directly attached and inline policies.

**How to fix it.** Move permissions to groups or roles.

1. Create a group representing the job function and attach the policy there.
2. Add the user to the group and remove the direct attachment.

Example command (CloudScan never runs it):

```bash
aws iam list-attached-user-policies --user-name {user_name}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 1.15

**References.** [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-010: IAM password policy is weak or missing

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Credential hygiene

**What it checks.** The account password policy is missing or does not meet minimum length (14), complexity and reuse-prevention (24) requirements. Thresholds are configurable.

**Why it matters.** Weak passwords for console users are easier to guess or brute force.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Set a password policy with minimum length 14, all four character classes and reuse prevention of 24.

1. Set a password policy with minimum length 14, all four character classes and reuse prevention of 24.
2. Prefer federated sign-in/SSO and MFA over IAM passwords.

Example command (CloudScan never runs it):

```bash
aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters --password-reuse-prevention 24
```

**Benchmarks.** CIS AWS Foundations 1.8-1.11

**References.** [AWS documentation: iampw](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html)

## IAM-011: IAM user has an unused console password

**Severity:** Low &nbsp; **Service:** IAM &nbsp; **Category:** Credential hygiene

**What it checks.** The user has a console password that has not been used for more than 90 days (or never, since it was created more than 90 days ago).

**Why it matters.** Dormant credentials are rarely monitored and are an easy foothold if leaked.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the user still needs console access.

1. Confirm the user still needs console access.
2. Delete the login profile for dormant users.

Example command (CloudScan never runs it):

```bash
aws iam delete-login-profile --user-name {user_name}
```

**Benchmarks.** CIS AWS Foundations 1.12

**References.** [AWS documentation: iamrep](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html)

## IAM-012: IAM access key unused for 90+ days

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Credential hygiene

**What it checks.** An active access key has not been used for more than 90 days (or never used since creation more than 90 days ago).

**Why it matters.** Forgotten long-lived keys are a common source of leaked-credential incidents.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm with the owner that the key is not needed.

1. Confirm with the owner that the key is not needed.
2. Deactivate, observe, then delete the key.

Example command (CloudScan never runs it):

```bash
aws iam update-access-key --user-name {user_name} --access-key-id {access_key_id} --status Inactive
```

**Benchmarks.** CIS AWS Foundations 1.12

**References.** [AWS documentation: iamkeys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html); [AWS documentation: iamrep](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html)

## IAM-013: Inactive IAM access key has not been deleted

**Severity:** Low &nbsp; **Service:** IAM &nbsp; **Category:** Credential hygiene

**What it checks.** The user has access keys in the Inactive state that were never deleted.

**Why it matters.** Inactive keys can be re-enabled by anyone with iam:UpdateAccessKey, and clutter the audit surface.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Delete inactive keys that are confirmed unnecessary.

1. Delete inactive keys that are confirmed unnecessary.

Example command (CloudScan never runs it):

```bash
aws iam delete-access-key --user-name {user_name} --access-key-id {access_key_id}
```

**References.** [AWS documentation: iamkeys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html)

## IAM-014: Identity has IAM privilege-escalation permissions

**Severity:** High &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** Policies attached to the user or role allow documented IAM escalation paths (for example iam:CreatePolicyVersion, iam:PassRole with ec2:RunInstances) on all resources. Static analysis of policy documents; SCPs, permission boundaries and conditions are not evaluated, so confidence is medium.

**Why it matters.** An identity with these permissions can grant itself administrator access.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Remove the listed permissions or scope them to specific resources.

1. Remove the listed permissions or scope them to specific resources.
2. Add a permissions boundary to limit what the identity can grant.
3. Use Access Analyzer policy validation and review CloudTrail for use of these actions.

**References.** [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html); [AWS documentation: passrole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)

## IAM-015: Identity has service-wide wildcard permissions on all resources

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** A policy allows '<service>:*' on every resource (for example s3:* or iam:*) without being full administrator access.

**Why it matters.** Far more access than any single job needs; compromise has a large blast radius.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Replace the wildcard with the specific actions and resources required.

1. Replace the wildcard with the specific actions and resources required.
2. Use IAM Access Analyzer's generated least-privilege policies.

**References.** [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-016: IAM role trust policy allows any principal

**Severity:** Critical &nbsp; **Service:** IAM &nbsp; **Category:** Dangerous trust policy

**What it checks.** The role's trust policy has an Allow statement with Principal '*' and no Condition.

**Why it matters.** Any AWS account (or user) can attempt to assume the role; only the role's own permissions limit the damage.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Replace '*' with the specific accounts or roles that need access.

1. Replace '*' with the specific accounts or roles that need access.
2. Add conditions such as aws:PrincipalOrgID or sts:ExternalId.

Example command (CloudScan never runs it):

```bash
aws iam update-assume-role-policy --role-name {role_name} --policy-document file://trust.json
```

**References.** [AWS documentation: confused](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html); [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-017: IAM role trusts another AWS account without ExternalId or organization condition

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Cross-account access

**What it checks.** The role can be assumed by other AWS accounts (not marked trusted) and the trust statement has no sts:ExternalId, MFA or aws:PrincipalOrgID condition.

**Why it matters.** Exposes the role to the confused-deputy problem and to compromise of the other account.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the account is intended and add it to trusted_account_ids if so.

1. Confirm the account is intended and add it to trusted_account_ids if so.
2. For third parties require sts:ExternalId; for your organization use aws:PrincipalOrgID.

**References.** [AWS documentation: extid](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html); [AWS documentation: confused](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)

## IAM-018: Service role has administrator or escalation permissions

**Severity:** High &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** A role assumable by an AWS service (Lambda, EC2, ECS tasks, ...) has AdministratorAccess-equivalent or privilege-escalation permissions.

**Why it matters.** Code running in that service (including through a vulnerability) inherits full control of the account.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Replace the policy with least-privilege permissions for the workload.

1. Replace the policy with least-privilege permissions for the workload.

**References.** [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## IAM-019: Identity can read every secret and parameter

**Severity:** Medium &nbsp; **Service:** IAM &nbsp; **Category:** Excessive permissions

**What it checks.** A policy allows secretsmanager:GetSecretValue or ssm:GetParameter* on all resources.

**Why it matters.** Compromise of the identity exposes every secret in the account.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Scope secret access to the specific secret ARNs or parameter paths the workload needs.

1. Scope secret access to the specific secret ARNs or parameter paths the workload needs.

**References.** [AWS documentation: smpol](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html); [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## KMS-001: KMS key is scheduled for deletion

**Severity:** Medium &nbsp; **Service:** KMS &nbsp; **Category:** Availability

**What it checks.** A customer-managed key is in PendingDeletion.

**Why it matters.** Data encrypted under the key becomes permanently unrecoverable when deletion completes.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Cancel the deletion if the key is still needed.

1. Cancel the deletion if the key is still needed.

Example command (CloudScan never runs it):

```bash
aws kms cancel-key-deletion --key-id {key_id} --region {region}
```

**References.** [AWS documentation: kmsdel](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)

## KMS-002: KMS key rotation is disabled

**Severity:** Medium &nbsp; **Service:** KMS &nbsp; **Category:** Key management

**What it checks.** Automatic rotation is off for an enabled symmetric customer-managed key.

**Why it matters.** Long-lived key material increases exposure if compromised.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable automatic key rotation.

1. Enable automatic key rotation.

Example command (CloudScan never runs it):

```bash
aws kms enable-key-rotation --key-id {key_id} --region {region}
```

**Benchmarks.** CIS AWS Foundations 3.8

**References.** [AWS documentation: kmsrot](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)

## KMS-003: KMS key policy allows any principal

**Severity:** Critical &nbsp; **Service:** KMS &nbsp; **Category:** Dangerous policy

**What it checks.** The key policy has Principal '*' without a restricting condition.

**Why it matters.** Any AWS principal may use the key.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the principal or add kms:CallerAccount / kms:ViaService conditions.

1. Restrict the principal or add kms:CallerAccount / kms:ViaService conditions.

**References.** [AWS documentation: kmspol](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)

## KMS-004: KMS key policy grants another AWS account access

**Severity:** Medium &nbsp; **Service:** KMS &nbsp; **Category:** Cross-account access

**What it checks.** The key policy allows other accounts (not trusted).

**Why it matters.** Another account can use the key to decrypt your data.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the account is intended; add to trusted_account_ids if so.

1. Confirm the account is intended; add to trusted_account_ids if so.

**References.** [AWS documentation: kmspol](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)

## KMS-005: KMS key has grants to other AWS accounts

**Severity:** Medium &nbsp; **Service:** KMS &nbsp; **Category:** Cross-account access

**What it checks.** Grants give principals in other accounts use of the key.

**Why it matters.** Grants bypass key policy review and are easy to forget.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Retire grants that are no longer needed.

1. Retire grants that are no longer needed.

**References.** [AWS documentation: kmsgr](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)

## LAM-001: Lambda function URL has no authentication

**Severity:** High &nbsp; **Service:** Lambda &nbsp; **Category:** Network exposure

**What it checks.** A function URL is configured with AuthType NONE.

**Why it matters.** Anyone on the internet can invoke the function.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Switch the URL to AWS_IAM or remove it.

1. Switch the URL to AWS_IAM or remove it.

Example command (CloudScan never runs it):

```bash
aws lambda update-function-url-config --function-name {function_name} --auth-type AWS_IAM --region {region}
```

**References.** [AWS documentation: lurl](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html)

## LAM-002: Lambda resource policy allows any principal

**Severity:** High &nbsp; **Service:** Lambda &nbsp; **Category:** Network exposure

**What it checks.** The function's resource policy has Principal '*' without a source restriction (SourceArn, SourceAccount, organization).

**Why it matters.** Any AWS principal may invoke the function.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the permission to specific principals or add a SourceArn/SourceAccount condition.

1. Restrict the permission to specific principals or add a SourceArn/SourceAccount condition.

**References.** [AWS documentation: lpol](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)

## LAM-003: Lambda resource policy grants another AWS account access

**Severity:** Medium &nbsp; **Service:** Lambda &nbsp; **Category:** Cross-account access

**What it checks.** The resource policy allows other accounts (not trusted).

**Why it matters.** Another account can invoke the function.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the account is intended; add to trusted_account_ids if so.

1. Confirm the account is intended; add to trusted_account_ids if so.

**References.** [AWS documentation: lpol](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)

## LAM-004: Lambda execution role is overly permissive

**Severity:** High &nbsp; **Service:** Lambda &nbsp; **Category:** Excessive permissions

**What it checks.** The execution role has administrator access or privilege-escalation permissions.

**Why it matters.** Code injection in the function becomes account takeover.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Give the function a role with only the permissions it needs.

1. Give the function a role with only the permissions it needs.

**References.** [AWS documentation: iambp](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## LAM-005: Lambda environment variables appear to contain secrets

**Severity:** High &nbsp; **Service:** Lambda &nbsp; **Category:** Secret exposure

**What it checks.** Environment variable names or value patterns indicate literal credentials. Only names are recorded; values are never stored.

**Why it matters.** Anyone with lambda:GetFunctionConfiguration can read the secrets.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Move secrets to Secrets Manager or SSM SecureString and read them at runtime; rotate exposed values.

1. Move secrets to Secrets Manager or SSM SecureString and read them at runtime; rotate exposed values.

**References.** [AWS documentation: lenv](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html)

## LAM-006: Lambda environment variables are not encrypted with a customer-managed key

**Severity:** Low &nbsp; **Service:** Lambda &nbsp; **Category:** Encryption at rest

**What it checks.** The function has environment variables but no KMS key is configured.

**Why it matters.** No key policy controls who can decrypt the variables.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Configure a customer-managed KMS key for the function.

1. Configure a customer-managed KMS key for the function.

**References.** [AWS documentation: lenv](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html)

## LAM-007: Lambda function uses a deprecated runtime

**Severity:** Medium &nbsp; **Service:** Lambda &nbsp; **Category:** Outdated software

**What it checks.** The runtime is on the list of runtimes AWS has deprecated (list is a point-in-time snapshot and configurable).

**Why it matters.** Deprecated runtimes receive no security patches.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Upgrade to a supported runtime.

1. Upgrade to a supported runtime.

**References.** [AWS documentation: lrt](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html)

## LOG-004: CloudTrail trail is not encrypted with KMS

**Severity:** Low &nbsp; **Service:** CloudTrail &nbsp; **Category:** Log protection

**What it checks.** Trail log files are encrypted only with S3-managed keys.

**Why it matters.** No KMS key policy gates access to the audit logs.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Configure a KMS key for the trail.

1. Configure a KMS key for the trail.

**Benchmarks.** CIS AWS Foundations 3.5

**References.** [AWS documentation: ctkms](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/encrypting-cloudtrail-log-files-with-aws-kms.html)

## LOG-005: CloudTrail log bucket is publicly accessible

**Severity:** Critical &nbsp; **Service:** CloudTrail &nbsp; **Category:** Log protection

**What it checks.** The S3 bucket receiving the trail's logs is publicly accessible.

**Why it matters.** Audit logs reveal account structure and activity, and public write access allows tampering.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable Block Public Access and remove public grants on the log bucket.

1. Enable Block Public Access and remove public grants on the log bucket.

**Benchmarks.** CIS AWS Foundations 3.3

**References.** [AWS documentation: ctbp](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html); [AWS documentation: s3bp](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

## LOG-006: CloudTrail log bucket has no access logging

**Severity:** Low &nbsp; **Service:** CloudTrail &nbsp; **Category:** Log protection

**What it checks.** S3 server access logging is disabled on the trail's log bucket.

**Why it matters.** Access to the audit logs themselves cannot be reviewed.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable server access logging to a separate bucket.

1. Enable server access logging to a separate bucket.

**Benchmarks.** CIS AWS Foundations 3.6

**References.** [AWS documentation: ctbp](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html)

## LOG-007: CloudTrail trail does not send events to CloudWatch Logs

**Severity:** Low &nbsp; **Service:** CloudTrail &nbsp; **Category:** Monitoring gap

**What it checks.** The trail has no CloudWatch Logs integration.

**Why it matters.** Metric filters and alarms on API activity are impossible.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Configure a CloudWatch Logs log group and role for the trail.

1. Configure a CloudWatch Logs log group and role for the trail.

**Benchmarks.** CIS AWS Foundations 3.4

**References.** [AWS documentation: ctcwl](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)

## LOG-008: Security metric filter missing for CloudTrail events

**Severity:** Low &nbsp; **Service:** CloudWatch &nbsp; **Category:** Monitoring gap

**What it checks.** The trail's CloudWatch Logs group has no metric filter for a CIS-recommended security event (one finding per missing control). Detection matches key event names in the filter pattern and is heuristic.

**Why it matters.** Dangerous API activity (root use, policy or network changes, failed logins) raises no signal.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create the metric filter for the control and an alarm with an SNS action.

1. Create the metric filter for the control and an alarm with an SNS action.

**Benchmarks.** CIS AWS Foundations 4.x

**References.** [AWS documentation: cis](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html); [AWS documentation: ctcwl](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)

## LOG-009: Security metric filter has no alarm

**Severity:** Low &nbsp; **Service:** CloudWatch &nbsp; **Category:** Monitoring gap

**What it checks.** A metric filter exists for a CIS control but no alarm with an action watches its metric.

**Why it matters.** The event is counted but nobody is notified.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create a CloudWatch alarm on the filter's metric with an SNS notification action.

1. Create a CloudWatch alarm on the filter's metric with an SNS notification action.

**Benchmarks.** CIS AWS Foundations 4.x

**References.** [AWS documentation: cis](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html)

## LOG-010: CloudTrail reports a log delivery error

**Severity:** High &nbsp; **Service:** CloudTrail &nbsp; **Category:** Logging gap

**What it checks.** CloudTrail cannot deliver logs to the destination (for example a bucket policy or KMS permission problem).

**Why it matters.** Audit events are not being recorded durably.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Fix the destination bucket policy or key permissions named in the error.

1. Fix the destination bucket policy or key permissions named in the error.

**References.** [AWS documentation: ctbp](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html)

## NET-001: SSH (port 22) is open to the internet

**Severity:** High &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A security group allows inbound TCP 22 from 0.0.0.0/0 or ::/0.

**Why it matters.** Internet-wide SSH is continuously scanned and brute-forced. A weak key or an unpatched SSH daemon leads directly to host compromise.

**Evidence collected.** Offending ingress rules; Security group ID and usage.

**How to fix it.** Restrict SSH to known IP ranges or remove it in favour of AWS Systems Manager Session Manager.

1. Replace 0.0.0.0/0 with a specific admin CIDR or a VPN range.
2. Better: use Session Manager and remove the SSH rule entirely.

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 5.2

**References.** [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-002: RDP (port 3389) is open to the internet

**Severity:** High &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A security group allows inbound TCP 3389 from 0.0.0.0/0 or ::/0.

**Why it matters.** Exposed RDP is a primary ransomware entry point and is attacked constantly with credential stuffing and exploits.

**Evidence collected.** Offending ingress rules; Security group ID and usage.

**How to fix it.** Restrict RDP to a VPN/bastion or use Session Manager / Fleet Manager.

1. Remove the world-open RDP rule.
2. Allow RDP only from a trusted CIDR or through a bastion/VPN.

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 5.2

**References.** [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-003: Database port is open to the internet

**Severity:** Critical &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A security group allows a common database port (MySQL, PostgreSQL, SQL Server, MongoDB, Redis, etc.) from 0.0.0.0/0 or ::/0.

**Why it matters.** Directly reachable databases are exploited for data theft, ransomware and destruction. Many databases ship with weak defaults or no authentication.

**Evidence collected.** Offending ingress rules and exposed ports.

**How to fix it.** Remove public access; allow only application security groups.

1. Delete the world-open rule.
2. Reference the application's security group as the source instead of a CIDR.
3. Place databases in private subnets.

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**References.** [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-004: All ports and protocols are open to the internet

**Severity:** Critical &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A security group allows all inbound traffic from 0.0.0.0/0 or ::/0.

**Why it matters.** Every service on attached instances is reachable by anyone, so any vulnerable or misconfigured service can be exploited.

**Evidence collected.** Offending ingress rules.

**How to fix it.** Delete the allow-all rule and open only required ports to required sources.

1. Remove the all-traffic rule.
2. Add specific rules for the ports the workload needs.

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 5.2

**References.** [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-005: Legacy or administrative service port is open to the internet

**Severity:** High &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A security group exposes FTP, Telnet, SMB, NFS, VNC, WinRM, Docker API, Kubelet or similar ports to the internet.

**Why it matters.** These protocols are often unencrypted, weakly authenticated or administrative, and are common initial-access vectors.

**Evidence collected.** Offending ingress rules and exposed ports.

**How to fix it.** Close the port or restrict it to trusted networks.

1. Remove the world-open rule.
2. Replace legacy protocols with secure alternatives (SFTP, SSM, etc.).

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**References.** [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-006: Default security group allows inbound traffic from IP ranges

**Severity:** Medium &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** The VPC default security group has inbound rules that allow IP ranges.

**Why it matters.** Resources launched without an explicit group fall into the default group and silently inherit its rules.

**Evidence collected.** Default group ingress rules.

**How to fix it.** Remove all rules from the default security group.

1. Delete all inbound rules from the default group.
2. Use purpose-built security groups for workloads.

Example command (CloudScan never runs it):

```bash
aws ec2 revoke-security-group-ingress --group-id {group_id} --region {region} --ip-permissions {ip_permissions}
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 5.3

**References.** [Default security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-007: Security group allows unrestricted outbound traffic

**Severity:** Low &nbsp; **Service:** VPC &nbsp; **Category:** Network exposure

**What it checks.** A non-default security group allows all protocols and ports to 0.0.0.0/0. OPT-IN (disabled by default): the AWS default is unrestricted egress, so enabling it is a hardening policy choice.

**Why it matters.** Compromised workloads can reach any internet destination for command and control or data exfiltration.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict egress to required destinations and ports.

1. Restrict egress to required destinations and ports.

**References.** [AWS documentation: sg](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-008: EC2 instance has a public IP address

**Severity:** Low &nbsp; **Service:** EC2 &nbsp; **Category:** Network exposure

**What it checks.** A running instance has a public IPv4 address. Severity rises when an attached security group admits traffic from the internet.

**Why it matters.** Public instances are directly reachable and scanned continuously.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Place instances in private subnets behind a load balancer or use SSM Session Manager.

1. Place instances in private subnets behind a load balancer or use SSM Session Manager.

**References.** [AWS documentation: sg](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## NET-009: VPC has no flow logs

**Severity:** Medium &nbsp; **Service:** VPC &nbsp; **Category:** Logging gap

**What it checks.** No VPC Flow Log is configured for the VPC.

**Why it matters.** Network traffic cannot be investigated after an incident.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create a flow log to CloudWatch Logs or S3.

1. Create a flow log to CloudWatch Logs or S3.

Example command (CloudScan never runs it):

```bash
aws ec2 create-flow-logs --resource-type VPC --resource-ids {vpc_id} --traffic-type ALL --log-destination-type cloud-watch-logs --log-group-name vpc-flow-logs --deliver-logs-permission-arn <role-arn> --region {region}
```

**Benchmarks.** CIS AWS Foundations 3.7 (v1.4: 3.9)

**References.** [AWS documentation: flow](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)

## ELB-001: Load balancer has an HTTP listener without HTTPS redirect

**Severity:** Medium &nbsp; **Service:** ELB &nbsp; **Category:** Encryption in transit

**What it checks.** A listener serves HTTP and does not redirect to HTTPS.

**Why it matters.** Traffic and session cookies are exposed in clear text.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Redirect HTTP to HTTPS.

1. Redirect HTTP to HTTPS.

**References.** [AWS documentation: elbredir](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-listeners.html)

## ELB-002: Load balancer TLS policy allows TLS 1.0/1.1

**Severity:** Medium &nbsp; **Service:** ELB &nbsp; **Category:** Encryption in transit

**What it checks.** A listener's security policy still supports TLS 1.0 or 1.1 (determined from DescribeSSLPolicies).

**Why it matters.** Legacy protocols have known weaknesses.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Select a TLS 1.2+ policy such as ELBSecurityPolicy-TLS13-1-2-2021-06.

1. Select a TLS 1.2+ policy such as ELBSecurityPolicy-TLS13-1-2-2021-06.

**References.** [AWS documentation: elbpol](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)

## ELB-003: Internet-facing load balancer exposes administrative or database ports

**Severity:** High &nbsp; **Service:** ELB &nbsp; **Category:** Network exposure

**What it checks.** An internet-facing load balancer listens on ports normally used for SSH, RDP, databases or admin services.

**Why it matters.** Internal services are reachable from the internet.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Make the load balancer internal or remove the listener.

1. Make the load balancer internal or remove the listener.

**References.** [AWS documentation: sg](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## MSG-001: SNS topic or SQS queue policy allows any principal

**Severity:** High &nbsp; **Service:** SNS/SQS &nbsp; **Category:** Dangerous policy

**What it checks.** The resource policy has Principal '*' without a source restriction.

**Why it matters.** Anyone may publish to, subscribe to or read from the resource.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the principal or add aws:SourceArn / aws:SourceAccount conditions.

1. Restrict the principal or add aws:SourceArn / aws:SourceAccount conditions.

**References.** [AWS documentation: snssec](https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html); [AWS documentation: sqssec](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-security-best-practices.html)

## MSG-002: SNS topic or SQS queue policy grants another AWS account access

**Severity:** Medium &nbsp; **Service:** SNS/SQS &nbsp; **Category:** Cross-account access

**What it checks.** The policy allows other accounts (not trusted).

**Why it matters.** Another account can use the resource.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the account is intended.

1. Confirm the account is intended.

**References.** [AWS documentation: snssec](https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html); [AWS documentation: sqssec](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-security-best-practices.html)

## RDS-001: RDS database is publicly accessible

**Severity:** High &nbsp; **Service:** RDS &nbsp; **Category:** Network exposure

**What it checks.** The database instance is flagged PubliclyAccessible and receives a public address.

**Why it matters.** The database engine is reachable from the internet and exposed to brute force and exploits.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Disable public accessibility and place the database in private subnets.

1. Disable public accessibility and place the database in private subnets.

Example command (CloudScan never runs it):

```bash
aws rds modify-db-instance --db-instance-identifier {db_identifier} --no-publicly-accessible --apply-immediately --region {region}
```

**References.** [AWS documentation: rdssec](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_BestPractices.html)

## RDS-002: RDS storage is not encrypted

**Severity:** High &nbsp; **Service:** RDS &nbsp; **Category:** Encryption at rest

**What it checks.** Storage encryption is disabled.

**Why it matters.** Database files, logs, backups and snapshots are unencrypted.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restore from an encrypted copy of a snapshot (encryption cannot be enabled in place).

1. Restore from an encrypted copy of a snapshot (encryption cannot be enabled in place).

**Benchmarks.** CIS AWS Foundations 2.3.1

**References.** [AWS documentation: rdsenc](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html)

## RDS-003: RDS backup retention is too short

**Severity:** Medium &nbsp; **Service:** RDS &nbsp; **Category:** Resilience

**What it checks.** Automated backup retention is below 7 days (0 means disabled). Configurable.

**Why it matters.** Limits point-in-time recovery after corruption, ransomware or accidental deletion.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Set retention to at least 7 days.

1. Set retention to at least 7 days.

Example command (CloudScan never runs it):

```bash
aws rds modify-db-instance --db-instance-identifier {db_identifier} --backup-retention-period 7 --apply-immediately --region {region}
```

**References.** [AWS documentation: rdsbk](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html)

## RDS-004: RDS deletion protection is disabled

**Severity:** Low &nbsp; **Service:** RDS &nbsp; **Category:** Resilience

**What it checks.** Deletion protection is off.

**Why it matters.** The database can be deleted by a single API call.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable deletion protection.

1. Enable deletion protection.

Example command (CloudScan never runs it):

```bash
aws rds modify-db-instance --db-instance-identifier {db_identifier} --deletion-protection --apply-immediately --region {region}
```

**References.** [AWS documentation: rdsdel](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html)

## RDS-005: RDS snapshot is not encrypted

**Severity:** Medium &nbsp; **Service:** RDS &nbsp; **Category:** Encryption at rest

**What it checks.** The snapshot is unencrypted.

**Why it matters.** Snapshot data can be restored and read without key protection.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Copy the snapshot with encryption enabled and delete the original.

1. Copy the snapshot with encryption enabled and delete the original.

**References.** [AWS documentation: rdsenc](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html)

## RDS-006: RDS snapshot is shared publicly

**Severity:** Critical &nbsp; **Service:** RDS &nbsp; **Category:** Data exposure

**What it checks.** A manual snapshot is restorable by all AWS accounts.

**Why it matters.** Anyone can restore a copy of the database.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Remove the 'all' restore attribute immediately and treat data as exposed.

1. Remove the 'all' restore attribute immediately and treat data as exposed.

Example command (CloudScan never runs it):

```bash
aws rds modify-db-snapshot-attribute --db-snapshot-identifier {snapshot_id} --attribute-name restore --values-to-remove all --region {region}
```

**References.** [AWS documentation: rdsshare](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html)

## RDS-007: Database security group allows the internet on the database port

**Severity:** High &nbsp; **Service:** RDS &nbsp; **Category:** Network exposure

**What it checks.** A security group attached to the database allows 0.0.0.0/0 (or ::/0) on the DB port, although the instance is not flagged publicly accessible.

**Why it matters.** A routing or accessibility change would immediately expose the database.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the source to application security groups or CIDRs.

1. Restrict the source to application security groups or CIDRs.

**References.** [AWS documentation: rdssec](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_BestPractices.html); [AWS documentation: sg](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

## RDS-008: RDS database exports no logs to CloudWatch

**Severity:** Low &nbsp; **Service:** RDS &nbsp; **Category:** Logging gap

**What it checks.** No database log types are exported to CloudWatch Logs.

**Why it matters.** Authentication failures and queries cannot be investigated centrally.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable log exports appropriate for the engine.

1. Enable log exports appropriate for the engine.

**References.** [AWS documentation: rdslog](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.html)

## S3-001: S3 bucket is publicly accessible

**Severity:** Critical &nbsp; **Service:** S3 &nbsp; **Category:** Data exposure

**What it checks.** The bucket grants access to everyone through its bucket policy (Principal '*') or ACL (AllUsers) and no Block Public Access setting prevents it.

**Why it matters.** Anyone on the internet can read (and possibly write) objects without authenticating. Public buckets are a leading cause of cloud data breaches, regulatory violations and reputational damage.

**Evidence collected.** Effective Block Public Access settings; Public bucket policy statements; Public ACL grants.

**How to fix it.** Block public access and remove the public grants, then review who accessed the data.

1. Confirm with the bucket owner that the data is not meant to be public.
2. Enable all four S3 Block Public Access settings on the bucket (and at account level).
3. Remove or restrict bucket policy statements that use Principal '*' and ACL grants to AllUsers.
4. If the data must be shared, use CloudFront with Origin Access Control or pre-signed URLs.
5. Review S3 server access logs and CloudTrail data events for unauthorized downloads.

Example command (CloudScan never runs it):

```bash
aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 2.1.5

**References.** [Blocking public access to your S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

## S3-002: S3 Block Public Access is not fully enabled

**Severity:** High &nbsp; **Service:** S3 &nbsp; **Category:** Data exposure

**What it checks.** One or more of the four Block Public Access settings is off for the bucket, and the account-level setting does not cover it.

**Why it matters.** Without Block Public Access, a single mistaken ACL or policy change can expose the bucket to the internet. It is the guard rail that prevents accidental public exposure.

**Evidence collected.** Bucket-level Block Public Access settings; Account-level Block Public Access state.

**How to fix it.** Enable all four Block Public Access settings (preferably at account level).

1. Enable Block Public Access at the account level so every bucket is covered.
2. Enable all four settings on this bucket as a second layer.
3. Document any bucket that must be public and review it regularly.

Example command (CloudScan never runs it):

```bash
aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 2.1.5

**References.** [Blocking public access to your S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

## S3-003: S3 bucket has no default encryption

**Severity:** Medium &nbsp; **Service:** S3 &nbsp; **Category:** Data protection

**What it checks.** No default server-side encryption configuration was found for the bucket.

**Why it matters.** Objects written without encryption are stored in plaintext on disk, which weakens defence-in-depth and may violate compliance requirements. (AWS now encrypts new objects with SSE-S3 by default, but an explicit configuration is still required for audits and for KMS.)

**Evidence collected.** Bucket encryption configuration.

**How to fix it.** Configure default encryption (SSE-S3 or SSE-KMS).

1. Enable default encryption with SSE-KMS for sensitive data, or SSE-S3 otherwise.
2. Re-encrypt existing objects if required by policy (e.g. S3 Batch Operations copy).

Example command (CloudScan never runs it):

```bash
aws s3api put-bucket-encryption --bucket {bucket} --server-side-encryption-configuration '{{"Rules":[{{"ApplyServerSideEncryptionByDefault":{{"SSEAlgorithm":"aws:kms"}}}}]}}'
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 2.1.1

**References.** [Setting default bucket encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html)

## S3-004: S3 bucket versioning is not enabled

**Severity:** Low &nbsp; **Service:** S3 &nbsp; **Category:** Resilience

**What it checks.** Versioning is disabled or suspended on the bucket.

**Why it matters.** Accidental or malicious deletes and overwrites cannot be undone, and ransomware-style destruction of data is harder to recover from.

**Evidence collected.** Bucket versioning status.

**How to fix it.** Enable versioning (and consider MFA Delete for critical buckets).

1. Enable versioning on the bucket.
2. Add lifecycle rules to expire old versions and control cost.

Example command (CloudScan never runs it):

```bash
aws s3api put-bucket-versioning --bucket {bucket} --versioning-configuration Status=Enabled
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 2.1.3

**References.** [Using versioning in S3 buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)

## S3-005: S3 server access logging is disabled

**Severity:** Low &nbsp; **Service:** S3 &nbsp; **Category:** Logging

**What it checks.** Server access logging is not enabled for the bucket.

**Why it matters.** Without access logs, investigators cannot tell who accessed objects, which hampers incident response and compliance evidence.

**Evidence collected.** Bucket logging configuration.

**How to fix it.** Enable server access logging to a dedicated, protected log bucket.

1. Create a separate log bucket with Block Public Access and encryption.
2. Enable server access logging on this bucket targeting the log bucket.

Example command (CloudScan never runs it):

```bash
aws s3api put-bucket-logging --bucket {bucket} --bucket-logging-status '{{"LoggingEnabled":{{"TargetBucket":"<log-bucket>","TargetPrefix":"{bucket}/"}}}}'
```

**Benchmarks.** CIS AWS Foundations Benchmark v1.4 2.1.1

**References.** [Logging requests with server access logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html)

## S3-006: S3 bucket policy does not enforce TLS

**Severity:** Medium &nbsp; **Service:** S3 &nbsp; **Category:** Encryption in transit

**What it checks.** The bucket policy has no Deny statement for requests where aws:SecureTransport is false, so objects can be requested over plain HTTP.

**Why it matters.** Data and credentials in requests can be intercepted or altered by anyone on the network path.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Add a Deny statement for Principal * with Condition Bool aws:SecureTransport=false covering s3:* on the bucket and its objects.

1. Add a Deny statement for Principal * with Condition Bool aws:SecureTransport=false covering s3:* on the bucket and its objects.
2. Test applications still connect over HTTPS.

Example command (CloudScan never runs it):

```bash
aws s3api put-bucket-policy --bucket {bucket} --policy file://deny-insecure-transport.json
```

**Benchmarks.** AWS FSBP S3.5

**References.** [AWS documentation: s3bp](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

## S3-007: S3 bucket policy grants access to another AWS account

**Severity:** Medium &nbsp; **Service:** S3 &nbsp; **Category:** Cross-account access

**What it checks.** The bucket policy allows specific other AWS accounts (not listed as trusted, not restricted to your AWS Organization).

**Why it matters.** A compromise or misconfiguration in another account becomes access to this bucket's data.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm each external account is intended.

1. Confirm each external account is intended.
2. Add the account to trusted_account_ids in the rule configuration if approved, or restrict with aws:PrincipalOrgID.
3. Remove unneeded grants.

**References.** [AWS documentation: s3pol](https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html)

## S3-008: CloudTrail log bucket has no S3 Object Lock

**Severity:** Low &nbsp; **Service:** S3 &nbsp; **Category:** Log protection

**What it checks.** The bucket receives CloudTrail logs but Object Lock is not enabled, so logs can be overwritten or deleted.

**Why it matters.** An attacker with bucket write access can erase audit evidence.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create a new versioned bucket with Object Lock and point the trail at it (Object Lock can only be enabled at creation or via support for existing versioned buckets).

1. Create a new versioned bucket with Object Lock and point the trail at it (Object Lock can only be enabled at creation or via support for existing versioned buckets).
2. Use compliance or governance retention that matches your policy.

**Benchmarks.** CIS 3.x (log protection)

**References.** [AWS documentation: s3ol](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html); [AWS documentation: ctbp](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html)

## SEC-001: Secret has no automatic rotation

**Severity:** Medium &nbsp; **Service:** Secrets Manager &nbsp; **Category:** Credential hygiene

**What it checks.** Rotation is not enabled (replicas and service-managed secrets are excluded).

**Why it matters.** Static secrets stay valid indefinitely after exposure.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable rotation with a rotation function.

1. Enable rotation with a rotation function.

**References.** [AWS documentation: smrot](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html)

## SEC-002: Secret resource policy allows any principal

**Severity:** Critical &nbsp; **Service:** Secrets Manager &nbsp; **Category:** Dangerous policy

**What it checks.** The secret's resource policy has Principal '*' without a restricting condition.

**Why it matters.** Any AWS principal may read the secret.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Restrict the principal and enable BlockPublicPolicy.

1. Restrict the principal and enable BlockPublicPolicy.

**References.** [AWS documentation: smpol](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html)

## SEC-003: Secret resource policy grants another AWS account access

**Severity:** Medium &nbsp; **Service:** Secrets Manager &nbsp; **Category:** Cross-account access

**What it checks.** The policy allows other accounts (not trusted).

**Why it matters.** Another account can read the secret.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Confirm the account is intended.

1. Confirm the account is intended.

**References.** [AWS documentation: smpol](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html)

## SSM-001: Sensitive-looking SSM parameter is not a SecureString

**Severity:** Medium &nbsp; **Service:** Systems Manager &nbsp; **Category:** Secret exposure

**What it checks.** The parameter name suggests a secret but the type is String or StringList. Name-based heuristic; values are never read.

**Why it matters.** Plaintext parameters are readable by anyone with ssm:GetParameter and are not encrypted at rest with KMS.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Recreate the parameter as a SecureString.

1. Recreate the parameter as a SecureString.

**References.** [AWS documentation: ssm](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html)

## SVC-001: GuardDuty is not enabled in region

**Severity:** Medium &nbsp; **Service:** GuardDuty &nbsp; **Category:** Detection coverage

**What it checks.** No active GuardDuty detector exists in the region.

**Why it matters.** Threat detection (credential abuse, crypto-mining, malware) is absent.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable GuardDuty in every region you use or may be abused in.

1. Enable GuardDuty in every region you use or may be abused in.

Example command (CloudScan never runs it):

```bash
aws guardduty create-detector --enable --region {region}
```

**References.** [AWS documentation: gd](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html)

## SVC-002: Security Hub is not enabled in region

**Severity:** Low &nbsp; **Service:** Security Hub &nbsp; **Category:** Detection coverage

**What it checks.** AWS Security Hub is not enabled in the region.

**Why it matters.** No aggregated security posture or standards checks.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable Security Hub and the AWS Foundational Security Best Practices standard.

1. Enable Security Hub and the AWS Foundational Security Best Practices standard.

**References.** [AWS documentation: sh](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-settingup.html)

## SVC-003: AWS Config is not recording in region

**Severity:** Medium &nbsp; **Service:** AWS Config &nbsp; **Category:** Detection coverage

**What it checks.** No AWS Config recorder is actively recording in the region.

**Why it matters.** Configuration changes cannot be audited or evaluated.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Enable the configuration recorder and a delivery channel.

1. Enable the configuration recorder and a delivery channel.

**References.** [AWS documentation: cfg](https://docs.aws.amazon.com/config/latest/developerguide/gs-console.html)

## BKP-001: No AWS Backup plan in a region with backup-able resources

**Severity:** Low &nbsp; **Service:** AWS Backup &nbsp; **Category:** Resilience

**What it checks.** The region has RDS databases or attached EBS volumes but no AWS Backup plan (other backup tooling is not detected).

**Why it matters.** Resources may have no centrally managed, protected backups.

**Evidence collected.** Resource configuration read from the AWS API.

**How to fix it.** Create a backup plan covering these resources, or suppress with an exclusion if another tool is used.

1. Create a backup plan covering these resources, or suppress with an exclusion if another tool is used.

**References.** [AWS documentation: backup](https://docs.aws.amazon.com/aws-backup/latest/devguide/whatisbackup.html)
