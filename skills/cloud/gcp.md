---
name: gcp
description: Testing Google Cloud for IAM misconfiguration, publicly reachable storage buckets, metadata service abuse, and privilege escalation through service accounts
---

# Google Cloud Platform (GCP)

Bad GCP configuration leaks project data and service account keys, and it hands
out paths for lateral movement across Compute, Cloud Storage, Cloud Functions, and
GKE. Below covers testing the GCP APIs directly plus enumerating after compromise
from a VM or container. Where metadata access arrives through SSRF, combine this
with the `ssrf` skill.

## Where to Look

**Identity**
- IAM policies: project/folder/org level bindings
- Service accounts, keys (JSON), Workload Identity, impersonation
- OAuth scopes on compute instances and Cloud Functions

**Storage & Data**
- Cloud Storage (GCS) buckets and objects
- BigQuery datasets, Cloud SQL instances, Firestore (see `firebase` skill)
- Secret Manager, Cloud KMS keys

**Compute**
- Compute Engine VMs, Cloud Run, Cloud Functions, GKE clusters
- Metadata server at `http://metadata.google.internal/computeMetadata/v1/`
- Startup scripts, instance templates, custom images

**Management**
- Cloud Console, gcloud CLI, Deployment Manager, Terraform state buckets
- Cloud Logging, Error Reporting, Cloud Build triggers

## Reconnaissance

**Credential Discovery**
- Service account JSON keys in repos, CI/CD, `.env`, backup buckets
- `GOOGLE_APPLICATION_CREDENTIALS` environment variable
- Default Compute Engine service account on VMs (often overprivileged)
- OAuth tokens in browser/local `gcloud` config (`~/.config/gcloud/`)

**Unauthenticated Enumeration**

Leave `gsutil` out of anonymous checks. It can pick up ambient `gcloud` or
application-default credentials and then report a private bucket as public. Unset
`GOOGLE_APPLICATION_CREDENTIALS` and speak plain unauthenticated HTTP.

```
# GCS bucket existence (403 = exists but private, 404 = not found/wrong region)
curl -I https://storage.googleapis.com/target-bucket/

# Anonymous listing (no Authorization header; confirms allUsers/allAuthenticatedUsers List)
curl https://storage.googleapis.com/target-bucket/

# Alternate URL forms
curl -I https://target-bucket.storage.googleapis.com/
```

**Authenticated Enumeration**
```
gcloud auth list
gcloud config get-value project
gcloud projects get-iam-policy PROJECT_ID
gcloud iam service-accounts list
gcloud storage ls
gcloud compute instances list
gcloud container clusters list
```

## Vulnerabilities That Matter

### Cloud Storage Misconfigurations

- Public buckets, meaning `allUsers` or `allAuthenticatedUsers` hold
  `roles/storage.objectViewer` or `objectAdmin`
- A listable bucket that hands over object keys: backups, `.env`,
  `terraform.tfstate`, SA keys
- Uniform bucket-level access turned off while the legacy ACLs still grant
  public-read
- A signed URL left with an excessive TTL, or scoped to an object prefix far
  wider than it needs

**Test:**
```
gsutil iam get gs://BUCKET          # requires credentials
curl https://storage.googleapis.com/BUCKET/   # anonymous listing check
curl -I https://storage.googleapis.com/BUCKET/sensitive.sql
```

### IAM Privilege Escalation

Routes that keep recurring (confirm with `gcloud iam` or the policy simulator):

| Permission | Escalation |
|------------|------------|
| `iam.serviceAccounts.actAs` + `compute.instances.create` | VM with privileged SA |
| `iam.serviceAccountKeys.create` | Export key for higher-priv SA |
| `iam.serviceAccounts.setIamPolicy` | Grant yourself roles on SA |
| `cloudfunctions.functions.create` + `actAs` | Deploy function as privileged SA |
| `run.services.create` (Cloud Run) + `actAs` | Deploy service with admin SA |
| `storage.buckets.update` + `setIamPolicy` | Open bucket to public or self |

**Test:**
```
gcloud projects get-iam-policy PROJECT --flatten="bindings[].members" --filter="bindings.members:user:YOU"
gcloud iam roles list --project=PROJECT
```

### Metadata Server Abuse

You need code execution somewhere on a GCP VM, on Cloud Run (where metadata is
reachable), or inside a compromised pod:

```
curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token

curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
```

- The default compute SA on legacy projects may hold `editor` on the project
- The OAuth scopes requested may allow `cloud-platform` full access
- Workload Identity misconfigured in GKE → cross-namespace SA token theft

### GKE Misconfigurations

- Dashboard or UI reachable from outside, anonymous RBAC in place (the K8s layer
  itself belongs to the `kubernetes` skill)
- Workload Identity never enforced, leaving pods running as the node SA with broad
  GCP permissions
- An exposed `kubectl` proxy, or the `kubelet` read-only port answered from
  outside
- Credentials parked in ConfigMaps, and GCR/Artifact Registry images pulled with
  no auth at all

### Cloud Functions / Cloud Run

- HTTP-triggered functions that require no authentication
  (`--allow-unauthenticated`)
- API keys left in environment variables, readable with
  `gcloud functions describe`
- A runtime service account holding far more than the function needs
  (`roles/editor`)
- Event triggers that happily accept Pub/Sub messages an attacker can publish

### BigQuery & Cloud SQL

- Datasets open to the public (`allUsers` in dataset IAM)
- Cloud SQL with a public IP and a password that is weak or missing entirely
- Database exports parked in public GCS buckets

### Secret Manager & KMS

- `secretmanager.versions.access` granted to principals that should not hold it
- Secrets leaked into logs through misconfigured Cloud Functions env vars
- KMS cryptoKey IAM granting `allAuthenticatedUsers`

## Advanced Techniques

**Terraform State in GCS**
- `terraform.tfstate` inside a listable bucket → every resource address, and
  sometimes secrets in plain text

**Service Account Impersonation Chain**
- `roles/iam.serviceAccountTokenCreator` on the target SA → short-lived access
  tokens

**Org/Folder Policy Gaps**
- Project-level deny policies never applied, while the child project inherits a
  permissive folder IAM

## Testing Methodology

1. **Discover credentials**: keys in code, metadata, SSRF, public buckets
2. **Identify principal**: `gcloud auth list`, then the effective project IAM
3. **Enumerate storage**: public and listable buckets, sensitive object names
4. **Escalation paths**: map `actAs`, key creation, and function deploy
   permissions
5. **Metadata**: from any shell in a GCP workload, pull the SA token and scopes
6. **GKE layer**: pivot from GCP IAM into the cluster (combine with the
   `kubernetes` skill)

## Validation

1. Show the unauthorized GCS object read or list with the bucket URL and object
   key
2. Show the IAM escalation route with the exact role/member binding and the access
   it produces
3. Prove metadata token theft from a compute context with the token scope redacted
4. Document project ID, resource name, and the IAM binding behind it
5. Confirm the proposed fix blocks that exact principal/permission/resource
   combination

## False Positives

- A static asset bucket public on purpose, holding nothing sensitive
- Metadata server unreachable from the tested context (no RCE/SSRF)
- An SA token from metadata limited to `devstorage.read_only` on one bucket (note
  the scope rather than calling it a full breach)
- A `403` on bucket HEAD proving existence but not readable content

## Impact

- Mass exfiltration from GCS, BigQuery, and Cloud SQL backups
- Project or org compromise through SA key theft or IAM escalation
- Lateral movement out of a GKE pod into the cloud control plane
- Regulatory exposure (PII in public buckets or exports)

## Pro Tips

1. Run both `gsutil iam get` and an anonymous `curl`; the IAM and ACL layers
   differ
2. Search public buckets for `*.json` service account keys and
   `terraform.tfstate`
3. Default compute SA email:
   `PROJECT_NUMBER-compute@developer.gserviceaccount.com`
4. Pull in the `kubernetes` skill whenever the target runs on GKE
5. Firebase-hosted apps usually sit on a GCP project underneath, so pivot from
   the web app to the project ID visible in configs

## Summary

GCP security rests on least-privilege IAM, public data paths closed, tight
metadata scopes on compute, and service account keys kept protected. Begin
enumerating from whatever credential or shell you hold; even read-only GCS access
tends to surface the artifacts an escalation needs.
