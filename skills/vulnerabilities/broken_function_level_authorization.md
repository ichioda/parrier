---
name: broken-function-level-authorization
description: Testing action-level authorization failures (BFLA) across endpoints, admin functions, and API operations
---

# BFLA: Function-Level Authorization Failures

BFLA is authorization failing at the action level: a caller invokes a function it was
never entitled to invoke. Endpoints, mutations, and admin tools all count. The bug
appears wherever enforcement differs across transports, gateways, or roles, and
wherever a service believes a hint the client supplied. The fix and the test are the
same thing: bind subject × action at the service that performs the action.

## Surface

- Vertical authz: an ordinary user reaching a privileged, admin, or staff-only action
- Feature gates: the toggle sits at the edge or in the UI, never in the core service
- Transport drift: REST, GraphQL, gRPC, and WebSocket each checking something different
- Gateway trust: backends believing X-User-Id/X-Role headers injected by a proxy or edge
- Background workers performing an action with no authz re-check at all

## Actions Worth Targeting

- Identity and access: role/permission edits, impersonation/sudo, invites and org joins
- Money: approve/void/refund, credit issuance, price or plan overrides
- Data: export and report generation, deletion, account suspension or reactivation
- Configuration: feature flag toggles, quota/grant changes, license and seat changes
- Security settings: 2FA resets, overrides for email/phone verification

## Reconnaissance

### Enumerating the Surface

Admin and staff consoles and APIs are the obvious half, plus support tooling and
internal-only endpoints the gateway still routes. Then the subtler half: buttons
hidden or disabled behind a feature flag, mapped to endpoints that are live anyway;
GraphQL schemas with mutations and admin-only fields/types, plus gRPC service
descriptors via reflection; and mobile clients, whose bundles and network logs tend
to name the extra endpoints and roles.

### Signals

Watch for disagreement between layers. The plainest form is a UI 401/403 that returns
200 on a direct API call; status codes differing between transports is the same
signal. An action that succeeds through a background job while the direct call is
refused counts too, as does access that changes when only the role/org headers change
and the token stays the same.

## Where It Breaks

### Alias Endpoints and Verb Drift

Swap the method: GET that changes state, POST vs PUT vs PATCH diverging,
X-HTTP-Method-Override/_method doing another verb's work. Or find a second endpoint
for the same action with weaker checks behind it (legacy vs v2, mobile vs web).

### Mismatch: Edge vs Core

The edge refuses an action that the core service RPC takes directly; get to the
internal service through an exposed route or SSRF. The second pattern is identity
headers: a gateway-injected header outranks the token claim, so send conflicting
values and watch which one wins.

### Bypassing Feature Flags

A gate checked only in the client is no gate: call the backend endpoint yourself. An
admin-only mutation that exists but is hidden in the UI is reachable with GraphQL or
gRPC tooling.

### Job Pipeline Paths

Create an export/import job where creation is allowed but finalize/approve has no
authz, then finalize someone else's job. Webhook and background-task endpoints replay
the same way, and the test is whether privileged work runs without checking the
caller.

### Paths by Content-Type

JSON, form, and multipart handlers often get wired to different middleware. Deliver
the action through the most permissive parser.

## Advanced Angles

### GraphQL

Auth belongs at the resolver, per mutation and field, because top-level checks do not
cover nested mutations or admin fields. Aliases and batching slip privileged fields
through, and persisted queries sometimes skip the auth transforms entirely.

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

### gRPC

Interceptor checks must enforce audience/roles. Probe gRPC directly with a lower-role
token; reflection enumerates services and methods, so the admin methods the gateway
was hiding become callable.

### WebSocket

Handshake auth is not enough. Per-message authorization has to cover privileged events
(e.g., admin:impersonate), so try emitting those after joining ordinary channels.

### Multi-Tenant

Tenant-admin actions enforced only by header or subdomain fail when you switch the
selector and keep the same token. Try cross-tenant admin actions that way.

### Microservices

Internal RPCs assume the caller already checked. Reach them via exposed endpoints or
SSRF, then confirm each service re-enforces authz instead of trusting its caller.

## Getting Past Checks

### Header Trust

Supply X-User-Id/X-Role/X-Organization yourself, strip or contradict the token claims,
and note which source wins.

### Shadowed Routes

Legacy or alternate routes (e.g., /admin/v1 next to /v2/admin) that never joined the
newer middleware chain are the commonest gap.

### Retries and Idempotency

Retry or replay finalize/approve endpoints that apply state without re-checking the
actor on each call.

### Confused Cache Keys

Edge-cached authorization decisions reused across users. Probe with Vary and with
session swaps.

## Test Process

Build an Actor × Action matrix for unauth, basic, premium, and staff/admin, noting what
each role reaches, then collect one token or session per role. Fire every action on
every transport and encoding (JSON, form, multipart), method overrides included. Vary
the org/tenant/project selectors and compare the gateway path against
direct-to-service. Job creation and finalization, webhooks, and queues get the same
treatment, because re-validation has to be confirmed rather than assumed.

## Proving It

A clean proof compares principals: a lower-privileged caller invokes the restricted
action with identical inputs, the proper role succeeds, and a second low role fails.

Reinforce it with enforcement diverging across at least two transports or encodings,
and with client-side gates removed while the backend response stays the same. For
durable state change, show before and after snapshots, audit logs, or an authoritative
data source.

## Ruled Out

Three cases look like BFLA and are not: read-only endpoints labelled admin that the
vendor documents publicly, feature toggles deliberately open to every role under a
stated preview/beta policy, and simulated environments where admin endpoints are stubs
with no side effects.

## Consequences

Privilege escalates straight into admin and staff actions. Refunds, credits, and
approvals follow, then tenant-wide config changes, impersonation, and deleted data.
Compliance and audit problems come last, because the approval workflow that should
have left a trail got bypassed.

## Practical Tips

1. Drive from the role matrix; every action gets a basic token and an admin token, across REST/GraphQL/gRPC
2. Diff the middleware stack behind each route, since legacy or alternate encodings tend to carry the weaker chain
3. Look for identity-header injection at the gateway, and treat client-supplied identity as untrusted
4. Jobs and webhooks are first-class surfaces: finalize/approve must re-check the actor
5. Prefer a single request as the PoC, flipping a privileged field or calling an admin method with a basic token

## Takeaway

At the service boundary, authorization must tie the actor to that specific action
on every request and every message. UI gates, gateways, and earlier steps are no
substitute for function-level checks.
