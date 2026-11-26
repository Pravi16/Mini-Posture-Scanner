# Deploying Mini Gauntlet on AWS (design note)

Nothing here is deployed; it is how I would run the project in production.

## Shape

```
Route 53 → CloudFront (+ WAF, ACM cert) ─┬─ /*      → S3 (dashboard build, via Origin Access Control)
                                         └─ /api/*  → ALB → ECS Fargate (API) → RDS PostgreSQL
                                                              │ sts:AssumeRole (read-only, per customer account)
                                                              ▼ customer accounts
```

- **Compute:** the API runs on **ECS Fargate** (2 tasks across 2 AZs, rolling deploys with the deployment circuit
  breaker). The dashboard is static, so it goes in **S3 behind CloudFront**; CloudFront forwards `/api/*` to the ALB, so
  the browser sees one origin and no CORS is needed. At larger scale, scans move out of the API process into a separate
  Fargate task fed by SQS, so a deploy never interrupts a running scan.
- **Database:** **RDS for PostgreSQL** (Multi-AZ, encrypted with KMS, automated backups, deletion protection) replaces
  SQLite. The code uses plain SQL through one small module (`db.py`), so the swap is a driver change.
- **Networking:** one VPC. Only the ALB sits in public subnets (accepting CloudFront's managed prefix list only). API
  tasks and RDS sit in private subnets; the RDS security group accepts port 5432 from the API tasks' security group only.
  VPC endpoints (ECR, S3, Secrets Manager, CloudWatch Logs, STS) keep traffic off the public internet, so no NAT gateway
  is needed for AWS calls. Scanner calls to Azure/GCP APIs need egress, so a single NAT is added only if those are used.
- **Secrets:** AWS Secrets Manager (DB credentials with rotation, API key). ECS injects them as environment variables
  at task start through the task *execution* role. Nothing is in the image, the repo or the task definition in plain text.
- **Logs and monitoring:** the `awslogs` driver ships structured logs to CloudWatch Logs (30-day retention). Alarms on ALB
  5xx, task restarts, RDS CPU/storage, and on scans stuck in RUNNING or ending FAILED (a metric filter on the log line).

## CI deploys without long-lived keys

GitHub Actions authenticates with **OIDC**: an IAM role trusts `token.actions.githubusercontent.com` with the condition
`sub = repo:<org>/mini-gauntlet:ref:refs/heads/main`, so only the main branch of this repo can assume it, for about an
hour. The workflow gets short-lived credentials through `aws-actions/configure-aws-credentials` with `role-to-assume`;
no access key is stored in GitHub. On merge to main: CI passes → build and push the API image to ECR tagged with the commit
SHA → register a new task definition → update the ECS service; the dashboard build is synced to S3 and CloudFront is
invalidated. The deploy role may only: push to this one ECR repo, register task definitions, update this one service,
`iam:PassRole` for the two task roles, write to the dashboard bucket, and invalidate this one distribution.

## Read-only permissions a live scanner needs

The scanner runs under its own task role and uses `sts:AssumeRole` (with an ExternalId) into a read-only role in each
customer account. That role needs exactly these actions for this catalog, and nothing that reads object data or writes:

| Check | AWS actions |
|---|---|
| AWS-S3-01 | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock` |
| AWS-EC2-01 | `ec2:DescribeSecurityGroups`, `ec2:DescribeRegions` |
| AWS-IAM-01 / 02 | `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAccessKeys` (or `iam:GenerateCredentialReport` + `iam:GetCredentialReport`, which is fewer API calls at scale) |
| AWS-RDS-01 | `rds:DescribeDBInstances` |

| Provider | Custom role / permissions |
|---|---|
| Azure (AZ-STG-01, AZ-NSG-01) | `Microsoft.Storage/storageAccounts/read`, `Microsoft.Network/networkSecurityGroups/read` at subscription scope (no built-in role is this narrow, so a custom role) |
| GCP (GCP-GCS-01/02, GCP-VPC-01) | `storage.buckets.list`, `storage.buckets.get`, `storage.buckets.getIamPolicy`, `compute.firewalls.list` in a custom role bound at the project or organization |

Each failed call (for example `AccessDenied`) is recorded by the scanner as a CANNOT_SCAN finding for that collection, which
is why these permissions must stay stable and why a missing permission shows up as a gap rather than a pass.
