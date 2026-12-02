---
name: azure
description: Testing Microsoft Azure and Entra — RBAC, Privileged Identity Management, Conditional Access, service principals, managed identities, Storage SAS, Key Vault, workload escalation, and privilege routes that cross between planes
---

# Azure and Microsoft Entra Security

Two control planes sit under the Azure name. They interact constantly, and they
are separate systems:

- **Microsoft Entra ID** (the old Azure AD): the tenant directory holding users,
  groups, applications, service principals, directory roles, authentication
  policy, and Conditional Access.
- **Azure Resource Manager (ARM):** management groups, subscriptions, resource
  groups, the resources themselves, Azure RBAC, managed identities, and both
  planes of every individual service.

Do not treat an Entra directory role as a stand-in for an Azure resource role.
That confusion is the most common early mistake. A principal can hold little in
one plane while holding plenty in the other, and plenty of escalation chains
cross from one side to the other.

## Scope and Identity Baseline

Write the following down before you test anything:

- tenant ID, cloud environment, directories, management groups, and the
  subscriptions in scope
- the home tenant and object ID of whoever you are right now: user, service
  principal, or managed identity
- Entra directory roles, whether assigned directly or inherited through a group
- Azure role assignments, with scope, inheritance, conditions, and deny entries
- token audience, authentication method, PIM activation state, and how
  Conditional Access evaluated the session
- which subscriptions count as test and which as production, plus any B2B or
  cross-tenant context

Native CLI context is the starting point:

```bash
az cloud show --output json
az account show --output json
az account list --all --refresh --output json
az account management-group list --no-register --output json
az ad signed-in-user show --output json
az role assignment list --subscription <subscription-id> --all --include-inherited --output json
az role assignment list --subscription <subscription-id> --assignee <user-object-id> --all --include-inherited --include-groups --output json
az role definition list --subscription <subscription-id> --output json
```

For a service principal, `az ad signed-in-user show` tells you nothing. Resolve
the client or service-principal object explicitly, working from the credential
context you already reviewed. Two further limits: `--all` stays inside whichever
subscription is selected, and `--include-groups` depends on Microsoft Graph, so
nested paths and workload-derived paths can slip past it. Run the inventory
again for each tenant, each management-group root, and each in-scope
subscription. A display name is never an identity.

## Azure RBAC

Three parts make an assignment: a principal, a role definition, and a scope.
Inheritance flows down from management group to subscription to resource group to
resource.

### What to review

- Build five separate inventories: direct, group-derived, inherited, eligible,
  and active.
- Custom roles keep their teeth in `Actions`, `NotActions`, `DataActions`, and
  `NotDataActions`. Expand all four; the role name tells you little about any of
  them.
- Look at deny assignments, management-group inheritance, cross-tenant
  principals, assignment conditions, and ABAC wherever it appears.
- Record every broad-scope seat held by Owner, Contributor, User Access
  Administrator, Role Based Access Control Administrator, or a custom equivalent.
- Ask who can write role assignments or role definitions, and who can change
  policies, locks, deployments, managed identities, credentials, or compute
  configuration.
- Keep ARM control-plane rights apart from service data-plane rights. Contributor
  on a resource can often reach its data anyway, through code and configuration
  or through a managed identity, without holding a single data action.

### Cross-Plane Routes Worth Chasing

- An active Microsoft Entra Global Administrator can walk into Azure with
  `Microsoft.Authorization/elevateAccess/action`, which grants User Access
  Administrator at the root `/` scope. That root assignment survives PIM
  deactivation until someone removes it by hand.
- `Microsoft.Authorization/roleAssignments/write`, or any comparable
  role-management authority, lets a principal hand out a stronger role wherever
  the scope allows it.
- The ability to change a VM, VM extension, Function App, App Service, Container
  App, Automation runbook, deployment script, Logic App, or similar workload
  gives you code execution inside that workload's identity and network context.
- Combining user-assigned managed identity attachment rights with the host
  resource write path and
  `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` transfers
  whatever Azure permissions the identity carries.
- Rights over federated identity credentials, app credentials, certificates, or
  owners allow impersonation of a service principal or application.
- Reading deployment outputs, app settings, runbook variables, storage,
  snapshots, disks, backups, or diagnostic settings can recover credentials and
  sensitive data.
- Broad policy or deployment rights at a parent scope reach many child resources,
  even where each individual assignment looks narrow.

For each route, model the exact principal, action, resource, scope, condition,
and resulting effective permission. The path remains theoretical until Azure
Policy and deny assignments have been checked, and only then can you call it
exploitable.

## Privileged Identity Management (PIM)

[Microsoft Entra Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)
supplies time-based and approval-based activation for privileged access. It
covers Microsoft Entra roles, Azure resource roles, and PIM for Groups.

Four terms recur:

- **eligible:** a principal must activate before the role does anything
- **active:** the role works with no activation step
- **permanent/time-bound:** how long the eligibility or the assignment lasts
- **activated:** a time-limited active instance produced from an eligibility

### What to Test

- Active assignments with no expiry where eligible or JIT access is the stated
  expectation.
- Eligibility that never expires, is never reviewed, and answers to no business
  need.
- Roles that activate without MFA, approval, justification, notification, or a
  short duration.
- Approvers who can approve their own requests by proxy, defeat separation of
  duties, or no longer own the system they approve access to.
- Group-based eligibility where a less privileged principal can change group
  ownership or membership.
- PIM for Groups on role-bearing groups where a less privileged principal can
  alter ownership, membership, or the activation controls.
- PIM settings switched on for one privileged role and left off for a custom or
  equivalent one.
- Directory-role PIM configured while the matching Azure resource roles remain
  permanently active, or the other way round.
- Standing access for service principals and workloads. Eligible Azure RBAC
  through PIM is a control built for humans; service principals and managed
  identities hold standing or time-bounded active assignments instead.
- Activation sessions that keep working past their window through cached tokens,
  live sessions, delegated jobs, or downstream credentials.
- Audit and alert coverage for assignments, activations, approvals, renewals,
  extensions, and changes to role settings.

Where you hold enough Microsoft Graph read permission, compare the schedule
instances that exist now:

```bash
az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal,roleDefinition'

az rest --method GET \
  --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
```

Those two endpoints cover Microsoft Entra role schedules. Follow
`@odata.nextLink`, and write down the exact Graph permissions or delegated role
you used: a weak token returns a short list and never complains. Azure
resource-role PIM lives in ARM under the `Microsoft.Authorization` role
eligibility and assignment schedule resources, so keep the two inventories
apart:

```bash
az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01&\$filter=atScope()"

az rest --method GET \
  --url "https://management.azure.com/subscriptions/<subscription-id>/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&\$filter=atScope()"
```

`nextLink` applies there too. Inventorying Entra directory roles normally needs
`RoleEligibilitySchedule.Read.Directory` and
`RoleAssignmentSchedule.Read.Directory`, or a delegated role or application
permission set that carries the same reach.

## Conditional Access and Authentication

[Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview)
is the identity-driven policy engine in Entra. It runs after first-factor
authentication.

What to check:

- which policies are on, off, or in report-only mode, and the users, groups,
  roles, applications, authentication contexts, and workload identities each one
  covers
- the exclusions that are live: break-glass accounts, admins, service accounts,
  guest users, locations, devices, applications
- admin and management surfaces that sit outside phishing-resistant MFA or an
  adequate authentication strength
- legacy authentication, and the non-interactive flows the policy never reaches
- named locations, device compliance and join trust, sign-in and user risk,
  session lifetime, continuous access evaluation, and token protection where it
  is deployed
- gaps created by nested groups, guest and home tenant behavior, service
  principals, managed identities, or application-specific grant paths
- whether emergency access exclusions are narrow, monitored, protected by
  separate credentials, and actually exercised

Workload identities fall under Conditional Access only in a narrow set of cases.
Tenant-owned, single-tenant service principals can be targeted directly.
Managed identities, Microsoft-owned service principals, most third-party SaaS
service principals, and multitenant app registrations carry no human MFA
semantics at all. Point the control at the enterprise application's
service-principal object, not just the app registration, and verify it where the
token is issued.

Read the sign-in logs alongside the Conditional Access result. That is how you
tell a policy that never applied from one that applied and failed. A report-only
evaluation is evidence of intent to enforce later; it is not enforcement now.

## Applications, Service Principals, and Workload Identity

An app registration is the tenant-level definition of an application. Its service
principal is the local security principal that represents one application
instance inside a tenant.

The inventory to build:

- owners of application objects and owners of service principals, kept separate
- admin consent, and the split between delegated permissions and application
  permissions
- client secret and certificate age, expiry, and who can add credentials
- federated identity credentials: issuer, subject, audience, and the
  repository/branch/environment claims
- publisher verification, consent grants, cross-tenant access settings, and
  multitenant applications
- service-principal role assignments, in Entra and in Azure
- automation and CI connections, and whether a test identity can reach production

Treat application-object authority as its own thing, distinct from
service-principal authority. Owning an app object buys an attacker something
different from owning the service-principal object. On the app object, ownership
and `Application.ReadWrite.*` allow new owners, client secrets, certificates, or
federated credentials to be added. On the enterprise application, ownership and
`ServicePrincipal.ReadWrite.*` decide who controls the instance. Admin consent is
a control plane of its own, separate from credential management. When a
role-bearing group hands out app, vault, Azure RBAC, or Entra role access, trace
its ownership and membership as well. Credential metadata gives you age and
expiry, and nothing about whether the secret value can still be read.

### Managed Identities

A managed identity removes the stored credential but keeps the authority:

- **system-assigned:** tied to the lifecycle of one Azure resource
- **user-assigned:** a resource in its own right, attachable to many workloads

Enumerate which identities are attached where, and the role assignments waiting
downstream. Then check who can attach or detach the identity, who can execute or
deploy code in the host workload, who can reach its metadata or token endpoint,
and whether one user-assigned identity is reused across environments. Control of
a workload is potential control of the identity it runs as.

## Storage and SAS

A Shared Access Signature (SAS) hands out Azure Storage access through a signed
URI. Examine:

- the kind in play: user delegation, service, or account
- protocol and IP restrictions, start and expiry, permissions, stored access
  policy, and which services and resource types are covered
- long-lived tokens left in source, CI logs, tickets, browser history,
  application settings, or public URLs
- whether account keys are in use, who holds `listKeys` authority, and how hard
  rotation would be
- private endpoints, network rules, anonymous listing, public container and blob
  access, and trusted-service exceptions
- storage RBAC, and whether principals can list account keys or generate
  user-delegation keys

Microsoft recommends a user delegation SAS wherever the service supports it,
because Entra credentials secure it instead of the account key. A user delegation
key, and any SAS built from it, belongs to one user and expires. Service and
account SAS values come from account keys instead, and only a service SAS can be
tied to a stored access policy. User delegation SAS covers Blob and Data Lake
only, and each delegation key is valid for at most seven days. Treat any SAS as a
bearer credential: possession alone can be enough, even where the holder shows no
Azure role assignment anyone can see.

Check each token against the permissions, resource, and time window it was signed
with. A redacted or expired SAS in source is not evidence of current
unauthorized access.

## Key Vault, Secrets, and Certificates

- Decide which model the vault runs first: Azure RBAC or legacy access policies.
  `enableRbacAuthorization` settles it, and under RBAC mode access-policy
  evaluation has no bearing on data-plane access.
- Find out who reads secrets, keys, and certificates, who can change access, and
  who controls the workloads whose identities read the vault.
- Cover soft delete, purge protection, logging, secret expiry, rotation, public
  network access, and firewall and private endpoints.
- Keep key operations (sign, decrypt, wrap) separate from key export and from
  reading a secret value.
- Watch for vault references copied into app settings with no identity isolation
  behind them.
- Where scope permits, test backup and restore, and cross-subscription
  permissions.

Write authority over legacy access policies on the vault resource can still
become self-granting while access-policy mode is active. Under RBAC mode the same
finding rests on `DataActions` or on control of role assignments, not on legacy
access-policy mutation.

## Actions Equivalent to Credentials

Treat each surface below as credential-equivalent or close to it, provided the
downstream scope lines up:

| Surface | Action or state | Why it matters |
|---|---|---|
| Azure RBAC | `Microsoft.Authorization/roleAssignments/write` | hands out newer authority directly |
| Root scope | `Microsoft.Authorization/elevateAccess/action` | turns Entra Global Administrator into Azure root access |
| Managed identity | host config write plus `.../userAssignedIdentities/assign/action` | pins a stronger identity to attacker-controlled code |
| App object | add secret/cert/federated credential or owner | allows application impersonation |
| Service principal | add credential/owner or modify federation | allows enterprise-app impersonation |
| Storage | `listKeys` or account-key disclosure | reaches service and account SAS plus broad account access |
| Storage | `generateUserDelegationKey` with matching data rights | allows a user delegation SAS to be issued |
| Key Vault | secret-value read, key sign/decrypt/wrap, or self-grant path | equivalent access without any export |

## Compute, Network, and Data Services

- boot diagnostics, custom script, images, disks and snapshots, serial console,
  Run Command, and VM extensions
- app settings, storage mounts, managed identities, SCM/Kudu, publishing
  credentials, and deployment slots on App Service and Functions
- private API reachability, node and resource-group rights, kubeconfig retrieval,
  workload identity federation, and AKS control plane and RBAC
- identities, revisions, exec surfaces, registries, and environment variables
  across Container Apps and ACI
- deployment scripts, DevOps and service connections, Data Factory linked
  services, Logic Apps and connectors, and Automation accounts and runbooks
- DNS, peering, Bastion, firewalls, JIT VM access, NSGs, route tables, public IPs,
  load balancers, and private endpoints
- service-specific data-plane authorization for SQL, Cosmos DB, Storage, Service
  Bus, Event Hubs, and the rest

Then answer one question: can a principal with no data access of its own
reconfigure networking, identity, code, diagnostics, export, backup, or
deployment until it holds an equivalent capability?

## Testing Methodology

1. **Pin down context**: tenant, subscription, cloud, principal, the audience of
   the current token, and whether a PIM activation is live right now.
2. **Inventory both role planes**: Azure resource roles and Entra directory
   roles, recording groups, scope, inheritance, conditions, eligible and active
   state, and custom definitions.
3. **Map the identity objects**: service principals, applications, managed
   identities, owners, credentials, federation, consent.
4. **Walk the policy gates**: authentication methods, Conditional Access, PIM
   settings, Azure Policy, deny assignments, network restrictions.
5. **Enumerate workloads and data**: find where touching the control plane buys
   code execution, identity use, secrets, backups, or data-plane access.
6. **Assemble effective-access paths**: principal, permission, resource change or
   identity, then the downstream privilege or data.
7. **Read the logs across planes**: Defender/Sentinel alerts where available,
   Azure Activity, Entra sign-in and audit, PIM, and resource logs.
8. **Revisit the boundaries**: guest and home tenant, management-group
   inheritance, test versus production, group ownership, workload identities.

## Validation

Each finding should carry:

1. tenant and subscription, plus exact principal and object IDs
2. assignment source, role definition, scope, inheritance, condition, and PIM
   state
3. the Conditional Access or authentication result that applies
4. the exact Azure or Graph action and the target resource
5. the effective permission or cross-plane path you demonstrated
6. policy, deny, network, licensing, or configuration prerequisites
7. audit, sign-in, and activity evidence, and remediation at the right control
   plane

## Common False Positives

- A role name looks privileged, but custom `Actions`/`DataActions`, conditions,
  scope, or deny assignments block the action being claimed.
- Contributor is reported as able to assign roles, with no
  `roleAssignments/write` and no alternate workload or identity route.
- An eligible PIM assignment is described as standing active access.
- A Conditional Access policy exists but is report-only, excluded, or does not
  cover the principal or application under test.
- An app registration is mistaken for its service principal in another tenant.
- A managed identity exists, but the tester cannot control its host or obtain a
  token in the relevant context.
- An expired or revoked SAS, or credential metadata on its own, is reported as
  usable access.
- ARM access is assumed to hand over service data-plane access automatically.

## Tooling

### Azure CLI and Microsoft Graph

Use the official Azure CLI for resource context. For reviewed ARM and Graph
queries that no command group exposes cleanly, use `az rest`. Record the CLI and
API versions you used, and the permissions you asked for. Broad directory
inventory usually needs Microsoft Graph application permissions with admin
consent; an empty result under a weak token proves nothing about absence.

### Prowler (Conditional)

[Prowler](https://github.com/prowler-cloud/prowler) ships Azure configuration and
compliance checks. Install a reviewed, pinned release into an isolated
environment:

```bash
python -m pip install 'prowler==<reviewed-version>'
prowler azure --az-cli-auth --subscription-ids <subscription-id>
```

Its other documented modes cover service-principal, browser, and
managed-identity authentication. Run it as a dedicated read-only audit principal
that holds only the documented tenant and subscription permissions. Name the
subscription IDs explicitly, treat the reports as sensitive asset and identity
inventories, expect API volume and throttling, and leave cloud upload of
assessment data off unless someone approved it. A Prowler finding is a
configuration lead; trace the effective principal, action, and resource path
before calling anything exploitable.

## Summary

Azure security is one identity-and-scope graph that spans Entra and ARM. Test
directory roles, Azure RBAC, PIM, Conditional Access, service principals, managed
identities, delegated storage access, workload control, and the service data
planes as a single system, while never blurring the control planes themselves.
