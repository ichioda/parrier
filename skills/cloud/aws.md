---
name: aws
description: Testing AWS environments for IAM misconfiguration, exposed S3 data, metadata service abuse, and routes that escalate privilege
---

# AWS Cloud Security

A loosely configured AWS estate hands over credentials, data, and lateral paths
without much argument. What follows covers hitting the AWS APIs directly, plus
what to enumerate once you already hold a foothold on EC2, Lambda, or a container
workload. Where the metadata service is reached through SSRF, work alongside the
`ssrf` skill.

## Where to Look

**Identity**
- IAM users, roles, groups; inline and managed policies
- Access keys, session tokens, SSO/SAML federation
- Cross-account roles, trust policies, permission boundaries

**Storage & Data**
- S3 buckets, objects, bucket policies, ACLs, Block Public Access settings
- Publicly shared EBS snapshots, RDS snapshots, AMIs
- Secrets Manager, SSM Parameter Store, KMS keys

**Compute**
- EC2 instances, Lambda functions, ECS/EKS tasks
- Instance metadata service (IMDSv1/v2) at `169.254.169.254`
- User data, launch templates, AMIs

**Network**
- Security groups, NACLs, VPC endpoints, public subnets
- ELB/ALB/CloudFront misconfigurations

**Management**
- CloudTrail, Config, GuardDuty gaps
- Cognito user pools, API Gateway, AppSync

## Reconnaissance

**Credential Discovery**
- Environment variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
- `~/.aws/credentials`, `~/.aws/config`, CI/CD env vars, `.env` files
- Hardcoded keys in source, mobile apps, JavaScript bundles

**Unauthenticated Enumeration**

Two checks live here and they answer different questions. Fold one into the other
and both answers come out wrong.

**1. Does the bucket name exist?**

The question is whether that name is live in AWS. Holding `s3:ListBucket` is not
required to answer it.
- The signal is the HTTP status from `head-bucket` or `curl -I`. Never `aws s3 ls`.
- `403 Forbidden` → the bucket exists and access is denied (private, or owned by
  a different account).
- `404 Not Found` → no such bucket in that region, or the name is wrong.

```
aws s3api head-bucket --bucket target-bucket --no-sign-request 2>&1
curl -I https://target-bucket.s3.amazonaws.com/
```

**2. Is anonymous listing allowed?**

The question changes: you are proving `s3:ListBucket` is granted publicly, which
is a stronger finding and stands apart from mere existence.
- `aws s3 ls` belongs to this step alone. A listing that succeeds returns object
  keys and prefixes.
- Failing here does not disprove existence. A private bucket still answers 403 to
  a list.

```
aws s3 ls s3://target-bucket --no-sign-request
```

**Authenticated Enumeration (with any credentials)**
```
aws sts get-caller-identity
aws iam get-account-authorization-details 2>/dev/null
aws iam list-users
aws iam list-roles
aws iam list-attached-user-policies --user-name <user>
aws s3 ls
aws ec2 describe-instances
```

## Vulnerabilities That Matter

### S3 Misconfigurations

- Buckets open to public read or write (ACL `public-read`, policy `"Principal":"*"`)
- Grants extended to the AuthenticatedUsers group (`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`)
- Public ListBucket, which turns straight into object key enumeration
- Sensitive keys easy enough to guess: `backup/`, `db/`, `.env`, `config/`, `logs/`

**Test:**
```
aws s3 ls s3://BUCKET --no-sign-request
aws s3 cp s3://BUCKET/sensitive-file . --no-sign-request
curl https://BUCKET.s3.amazonaws.com/
```

### IAM Privilege Escalation

These routes recur often enough to check every time. Where the environment
permits, confirm each with `aws iam simulate-principal-policy`.

| Permission | Escalation |
|------------|------------|
| `iam:CreatePolicyVersion` | Attach admin policy version to self |
| `iam:SetDefaultPolicyVersion` | Roll back to older permissive policy version |
| `iam:PassRole` + `lambda:CreateFunction` | Create Lambda with admin role, invoke |
| `iam:PassRole` + `ec2:RunInstances` | Launch EC2 with instance profile |
| `sts:AssumeRole` on overprivileged role | Cross-account or same-account pivot |
| `iam:UpdateAssumeRolePolicy` | Add self to trust policy of privileged role |
| `iam:AttachUserPolicy` / `PutUserPolicy` | Self-grant admin |

**Test:**
```
aws iam list-attached-user-policies --user-name $(aws sts get-caller-identity --query Arn --output text | cut -d/ -f2)
aws iam simulate-principal-policy --policy-source-arn <arn> --action-names iam:CreateAccessKey --resource-arns "*"
```

### Instance Metadata Abuse

**IMDSv1 (no token required)**
```
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
curl http://169.254.169.254/latest/user-data
```

**Where IMDSv2 gets bypassed**
- SSRF plus header injection, whenever the server will forward
  `X-aws-ec2-metadata-token` on your behalf
- Container sidecars that never impose a hop limit
- Proxies set up to allow link-local traffic through

### Snapshot and Backup Exposure

- Public EBS/RDS snapshots: `aws ec2 describe-snapshots --restorable-by-user-names all`
- AMIs carrying the `Public` launch permission while still holding secrets or keys
- Backup vaults shared cross-account with no meaningful isolation

### Lambda and Serverless

- Execution roles holding far too much (`AdministratorAccess` on a Lambda role)
- Secrets parked in environment variables, readable through
  `lambda:GetFunctionConfiguration`
- Function URLs or API Gateway routes with authentication switched off
- Event source mappings that fire on events an attacker can cause

### Cognito Misconfigurations

- Self-signup open, with elevated group membership applied by default
- App client secret absent on confidential flows
- Custom attribute writes that land in privilege fields (`custom:role`,
  `custom:admin`)
- Backends trusting ID token custom claims without verifying them first

### KMS and Secrets

- KMS key policies naming `Principal: *`, or accounts listed far too broadly
- Secrets Manager secrets readable by roles that had no business reading them
- SSM parameters under `/` whose `GetParameter` is open to unauthenticated or
  low-privilege callers

## Advanced Techniques

**Cross-Account Role Assumption**
- Look for roles that trust `*`, or that trust external accounts on loose terms
- Confused deputy: a service assuming the role without validating an external ID

**CloudFront Origin Exposure**
- Origin aimed straight at an S3 website or an ALB, with WAF out of the path
- Signed URL or cookie misconfiguration that lets objects be pulled anyway

**Resource-Based Policy Gaps**
- S3 bucket policy granting `s3:GetObject` to principals nobody intended
- Lambda resource policy using `Principal: *` with weak condition keys

## Testing Methodology

1. **Discover credentials**: keys in code, in env, in metadata, or through SSRF
2. **Identify principal**: `get-caller-identity` first, then work out the
   permission set that principal really carries
3. **Enumerate resources**: S3, EC2, IAM, and Lambda, without stepping outside
   what the policy allows
4. **Escalation paths**: run the escalation checklist against the policies
   attached to your principal
5. **Data exposure**: public buckets, snapshots, secrets, user-data scripts
6. **Persistence**: fresh access keys, backdoor roles, Lambda triggers (authorized
   scope only)

## Validation

1. Show the unauthorized read or write against an S3 object or snapshot, with the
   evidence attached: object keys, ETags
2. Walk an escalation from low-priv to higher-priv, name every API call involved,
   and state the permission each call produces
3. Prove the path that steals metadata credentials (SSRF or IMDS), with the temp
   credential scope redacted
4. Document the ARN, the policy statement, and the misconfiguration sitting under
   both
5. Confirm the fix you propose blocks that principal/action/resource combination
   exactly

## False Positives

- A bucket holding static assets, public by design, with nothing sensitive in it
- `s3:ListBucket` in read-only form over an empty marketing bucket
- The metadata endpoint unreachable from the context you tested: no SSRF, IMDSv2
  enforced with a hop limit
- An escalation that looked simulated, then hit a permission boundary or SCP
- A 403 on S3, which proves the name exists and nothing about readable content;
  that is recon value, not a data breach

## Impact

- Bulk data leaving through S3, RDS, or snapshots
- The whole account or organization falling to IAM escalation
- A backdoor that survives cleanup, built from new keys or roles
- Regulatory exposure when PII/PCI sits in unencrypted public buckets

## Pro Tips

1. Run `get-caller-identity` first, so you never have to assume who you are
2. Keep 403 and 404 apart on S3; both tell you something, and they do not tell you
   the same thing
3. When you reach metadata, read the instance profile role as well as user
   credentials
4. Read a role's trust policy alongside its permission policy
5. Bring in subdomain takeover: dangling S3 bucket names inside DNS CNAMEs

## Tooling

Prefer credential-light CLIs installed once. The sandbox provides
`awscli`/`python`/`pipx`/`go` and build-time egress.

- **awscli**: the primary enumeration tool and the one used throughout this
  skill. Always open with `aws sts get-caller-identity`.
- **enumerate-iam** (andresriancho): a small script that brute-forces which API
  calls a key set can make. Reach for it when your own policy is unreadable:
  ```
  git clone https://github.com/andresriancho/enumerate-iam && cd enumerate-iam
  pip install -r requirements.txt
  python enumerate-iam.py --access-key AKIA... --secret-key ...
  ```
- **cloudsplaining** (Salesforce): offline IAM policy risk analysis. It surfaces
  privilege-escalation and resource-exposure problems inside the auth-details
  JSON:
  ```
  pipx install cloudsplaining
  aws iam get-account-authorization-details > auth.json
  cloudsplaining scan --input-file auth.json
  ```
- **CloudFox** (BishopFox): a single Go binary for rapid post-compromise
  inventory, built to answer "what can I do from here":
  `cloudfox aws --profile <profile> all-checks`
- **Pacu** (Rhino Security Labs): the standard AWS exploitation framework.
  Heavier than the rest, but its `iam__privesc_scan` module automates the
  escalation table above. Use it for a full exploitation session
  (`run iam__enum_permissions`, then `run iam__privesc_scan`).

## Summary

AWS posture comes down to least-privilege IAM, public data paths kept closed,
IMDSv2 with hop limits, and resource policies held tight. Once any credential
surfaces, enumerate from it; even limited read access usually exposes a route up.
