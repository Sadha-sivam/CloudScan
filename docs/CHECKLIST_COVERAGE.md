# Coverage of the requested checklist

Legend: Y = implemented and tested (mock/unit + moto where noted), P = partial, N = not implemented (reason).

| Area | Requested check | Status | Rule(s) / reason |
|---|---|---|---|
| S3 | Public bucket / policy / ACL | Y | S3-001 (effective public access incl. account-level BPA) |
| S3 | Public Access Block disabled | Y | S3-002 |
| S3 | Default encryption disabled | Y | S3-003 |
| S3 | Insecure encryption configuration | P | only "no default encryption"; KMS-vs-SSE-S3 policy not judged |
| S3 | Versioning / logging | Y | S3-004, S3-005 |
| S3 | Insecure transport allowed | Y | S3-006 |
| S3 | Object Lock where relevant | P | S3-008 (CloudTrail log buckets only) |
| S3 | Cross-account access | Y | S3-007 (trusted-account list, org-condition aware) |
| IAM | Root MFA / root keys | Y | IAM-005, IAM-006 (existing) |
| IAM | Users without MFA | Y | IAM-003 |
| IAM | Admin / wildcard / excessive | Y | IAM-001, IAM-002, IAM-008, IAM-015, IAM-019 |
| IAM | Inactive / old / unused keys, unused credentials | Y | IAM-013, IAM-004, IAM-012, IAM-011 |
| IAM | Password policy | Y | IAM-010 |
| IAM | Privilege-escalation paths | P | IAM-014 (documented subset, static analysis) |
| IAM | Dangerous / cross-account trust | Y | IAM-016, IAM-017 |
| IAM | Overly permissive service roles | Y | IAM-018 |
| EC2/VPC | SSH/RDP/DB/all-traffic exposure, default SG | Y | NET-001..006 (existing) |
| EC2/VPC | Unrestricted egress | P | NET-007 (opt-in) |
| EC2/VPC | Public IP instances | Y | NET-008 |
| EC2/VPC | Unencrypted / unattached EBS, IMDSv1 | Y | EC2-002, EC2-003, EC2-001 (+ EC2-004 default encryption, EC2-005/006 public snapshots/AMIs) |
| EC2/VPC | Missing network protections | P | NET-009 (flow logs) |
| CloudTrail/CW | Disabled / multi-region / validation | Y | LOG-001..003 |
| CloudTrail/CW | KMS encryption, log bucket protection | Y | LOG-004, LOG-005, LOG-006, LOG-010 |
| CloudTrail/CW | CloudWatch integration, metric filters, alarms | Y | LOG-007, LOG-008, LOG-009 (heuristic matching) |
| RDS | Public, encryption, backups, deletion protection | Y | RDS-001..004 (Aurora cluster-aware) |
| RDS | Snapshots (unencrypted / public) | Y | RDS-005, RDS-006 |
| RDS | Insecure network access / logging | Y | RDS-007, RDS-008 |
| Lambda | Public URL / resource policy / cross-account | Y | LAM-001 (unit-tested only; moto gap), LAM-002, LAM-003 |
| Lambda | Excessive role / env secrets / encryption / runtime | Y | LAM-004, LAM-005, LAM-006, LAM-007 |
| Lambda | Missing logging | N | no reliable API signal |
| KMS | Pending deletion / rotation / policy / cross-account / grants | Y | KMS-001..005 |
| Secrets/SSM | Rotation / public / cross-account policy | Y | SEC-001..003 |
| Secrets/SSM | Insecure parameters | P | SSM-001 (name heuristic) |
| Secrets/SSM | Unnecessary secret access permissions | Y | IAM-019 |
| ECR/containers | Public repo policy / scanning / vulnerable images | Y/P | ECR-003, ECR-001, ECR-002 (basic scan only); ecr-public: N (not simulable) |
| ECS | Task role / secrets / privileged / public service | Y | ECS-001..004 |
| EKS | Public endpoint / logging / secrets encryption / auth mode | Y | EKS-001..004 |
| ELB | HTTP listener / weak TLS / exposed admin ports | Y/P | ELB-001, ELB-002, ELB-003 (ALB/NLB only) |
| SNS/SQS | Permissive / cross-account policy | Y | MSG-001, MSG-002 |
| Backup | Protection gaps | P | BKP-001 (plans only) |
| Security services | GuardDuty / Security Hub / Config | Y | SVC-001..003 (per region); Access Analyzer: N |
