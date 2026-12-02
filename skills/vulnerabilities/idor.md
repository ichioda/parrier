---
name: idor
description: Probing IDOR/BOLA — authorization that fails at the object level, and data reachable across accounts
triggers: "insecure direct object, idor"
---

# IDOR

Object-level authorization fails when the server confirms that a caller is authenticated but never confirms that the caller owns the object named in the request. That failure is BOLA, or IDOR. Another account's data comes back, or state changes without permission. REST APIs, web apps, mobile clients, and microservice meshes all suffer it. Treat every reference as unbound until you see subject, action, and object tied together.

## Attack Surface

**Scope.** Probe in four directions: horizontal (another subject's objects of the same kind), vertical (objects and actions reserved for admin or staff), cross-tenant (isolation a multi-tenant system depends on), and cross-service (a token or context one service accepts although it belongs to another).

**Where references live.** Paths, query parameters, JSON bodies, form data, headers, cookies. Also JWT claims, GraphQL arguments, WebSocket messages, and gRPC messages.

**Identifier shapes.** Plain integers, UUID/ULID/CUID, Snowflake, slugs. Composite keys built from parts, for example `{orgId}:{userId}`. Opaque tokens, base64 or hex blobs.

**Relationship fields.** parentId, ownerId, accountId, tenantId, organization, teamId, projectId, subscriptionId.

**Expansion and projection knobs.** `fields`, `include`, `expand`, `projection`, `with`, `select`, `populate`. Resolvers and serializers frequently skip authorization when one of these is in play.

## High-Value Targets

Exports, backups, and reporting endpoints concentrate the most data per request (CSV/PDF/ZIP). Messaging, mailboxes, notifications, audit logs, and activity feeds expose other people's content directly. Billing data matters too: invoices, payment methods, transactions, credits. So do health and education records, HR documents, and anything PII/PHI/PCI. Staff tooling and impersonation controls raise the stakes further.

Storage keys deserve their own pass: S3/GCS signed URLs and share links. Background jobs leak through import/export job IDs and their results. Multi-tenant resources (organizations, workspaces, projects) sit at the center of cross-tenant tests.

## Reconnaissance

**Parameter Analysis**
- Pagination and cursors (`page[offset]`, `page[limit]`, `cursor`, `nextPageToken`) often disclose or accept cross-tenant and cross-state values
- List, search, suggest, and export routes make good seeders; they regularly leak object IDs worth exploiting later
- Bring up undocumented parameters with `arjun -u <url>` (GET) or `arjun -u <url> -m POST`. Hidden
  filters such as `?include_deleted=1`, `?as_user=…`, `?owner_id=…` usually widen the IDOR
  surface considerably.

**Enumeration Techniques**
- Change the type: `{"id":123}` against `{"id":"123"}`, arrays against scalars, objects against scalars
- Boundary values: null, empty, 0, -1, MAX_INT, exponent notation, integer overflow
- Duplicate keys and parameter pollution: `id=1&id=2`, or duplicated JSON keys `{"id":1,"id":2}` resolved by parser precedence
- Casing and aliases: userId against userid against USER_ID; alternate names such as resourceId, targetId, account
- Traversal inside virtual filesystems: `/files/user_123/../../user_456/report.csv`

**UUID/Opaque ID Sources**
Logs, exports, JS bundles, analytics endpoints, emails, and public activity streams all hand out identifiers. Time-derived IDs (UUIDv1, ULID) can be guessable within a bounded window.

## Key Vulnerabilities

### Horizontal & Vertical Access

Hold your own token fixed and swap object IDs to test horizontal reach. Repeat with lower-privilege tokens for vertical reach. Aim at partial updates (PATCH, JSON Patch/JSON Merge Patch); unauthorized changes slip through there quietly.

### Bulk & Batch Operations

Mass update or delete endpoints often validate only the first entry, so bury cross-tenant IDs in the middle of the array. CSV or JSON imports that name foreign object IDs (ownerId, orgId) can slip past create-time checks.

### Secondary IDOR

Harvest valid IDs from list and search endpoints, notifications, emails, webhooks, and client logs, then read or mutate those objects directly. Manipulate pagination and cursors to jump past filters and pull other users' pages.

### Job/Task Objects

A job or task ID belonging to one user can retrieve another's results (`export/{jobId}/download`, `reports/{taskId}`). Naming someone else's task IDs cancels or approves their jobs.

### File/Object Storage

Object paths may be reachable directly, or through signed URLs scoped too loosely. Shift the key prefix, play with content-disposition, or reuse stale signatures across tenants. Swap a share token for one from another tenant, and try case changes and URL-encoding variants.

### GraphQL

Authorization has to live inside each resolver; a top-level gate does not cover the children. Confirm field and edge resolvers bind the resource to the caller at every hop. Batching and aliases pull nodes belonging to several users in one request. Relay-style global nodes: decode the base64 IDs and swap in raw ones. Overfetch through fragments on privileged types.

```graphql
query IDOR {
  me { id }
  u1: user(id: "VXNlcjo0NTY=") { email billing { last4 } }
  u2: node(id: "VXNlcjo0NTc=") { ... on User { email } }
}
```

### Microservices & Gateways

Shared JWT verification without audience and claim checks lets a token minted for Service A pass at Service B. Reverse proxies and API gateways inject or believe `X-User-Id` and `X-Organization-Id`; try overriding or dropping them. Async consumers (queues, workers) reprocess a request without checking authorization again.

### Multi-Tenant

Work out how tenant scoping arrives: headers, subdomains, path parameters (`X-Tenant-ID`, org slug). Pair one tenant's token with another tenant's resource. Exercise cross-tenant reports and analytics rollups, along with admin views that aggregate several tenants.

### WebSocket

Authorization belongs on each subscription. Channel and topic names (`user_{id}`, `org_{id}`) must resist guessing. Subscribe and publish checks go on the server, not only at handshake time. After subscribing to your own channels, push messages that name other users' IDs.

### gRPC

Protobuf fields sent directly (`owner_id`, `tenant_id`) often bypass HTTP-layer middleware entirely. Validate references with grpcurl, using tokens borrowed from other principals.

### Integrations

Webhooks and callbacks that reference foreign objects (say `invoice_id`) get processed with no ownership verification. Third-party importers sync data into the wrong tenant when the tenant binding is absent.

## Bypass Techniques

**Parser & Transport**
Switch content types between `application/json`, `application/x-www-form-urlencoded`, and `multipart/form-data`. Tunnel methods with `X-HTTP-Method-Override`, `_method=PATCH`, or GET against endpoints that wrongly accept state changes. Duplicate JSON keys and array injection defeat naive validators.

**Parameter Pollution**
Repeat a parameter in query or body to steer server-side precedence (`id=123&id=456`), trying both orderings. Mix casing and aliases so the gateway and the backend disagree (userId against userid).

**Cache & Gateway**
CDN or proxy responses keyed without Authorization or tenant headers hand cached objects to other users. Play with Vary and Accept headers. Redirect chains plus 304/206 behavior can leak content between tenants.

**Race Windows**
Time-of-check against time-of-use: swap the referenced ID between validation and execution using parallel requests.

**Blind Channels**
Differential responses (status, size, ETag, timing) infer existence. Error shapes often differ between objects you own and objects you do not. HEAD/OPTIONS and conditional requests (`If-None-Match`/`If-Modified-Since`) confirm existence without returning the content.

## Chaining Attacks

- Use IDOR with CSRF to drive victims into unauthorized changes on objects you already found
- Use IDOR with Stored XSS to pivot from data you reached into other users' sessions
- Use IDOR with SSRF to pull internal IDs, then reach the resources they name
- Use IDOR with a race to defeat spot checks through simultaneous requests

## Testing Methodology

Build a Subject × Object × Action matrix that records who may do what to which resource. Get at least two principals, an owner and a non-owner, and add admin or staff where relevant. Collect at least one valid object ID per principal from list, search, or export endpoints. Then run every action (R/W/D/Export) while swapping IDs, tokens, and tenants. Cover web, mobile, API, GraphQL, WebSocket, and gRPC. The rule must hold regardless of transport, content type, serialization, or gateway.

## Validation

Show access to an object the caller does not own, including content or metadata. Show the same request failing once authorization is enforced. Repeat the unauthorized access through a second transport (REST and GraphQL, for instance) to prove cross-channel consistency. Document any tenant boundary violations. Provide reproducible steps with owner and non-owner requests and responses side by side.

## False Positives

Public or anonymous resources by design are legitimate. So is soft-privatized data whose content is already public, or an idempotent metadata lookup that discloses nothing sensitive. Row-level checks that hold on every channel are correct. An empty array or null for another user's resource is enforcement working silently, not exposure; compare with the owner's view to prove the data is absent rather than shaped out of the response.

## Impact

Data exposed across accounts (PII/PHI/PCI). State changed without authorization (transfers, role changes, cancellations). Cross-tenant leaks that breach contractual and regulatory boundaries. Regulatory exposure (GDPR/HIPAA/PCI), fraud, and reputational damage.

## Pro Tips

Start with list, search, and export endpoints, which seed IDs most generously. Keep a reusable corpus from logs, notifications, emails, and client bundles. Change content types and transports; authorization middleware differs by stack. In GraphQL, check every resolver boundary, because a parent's auth does not cover its children. On multi-tenant apps, vary org headers, subdomains, and path parameters one at a time. Batch, bulk, and background job endpoints often omit per-item checks. Read gateways for header trust and cache-key construction. Treat UUIDs as untrusted: collect them through OSINT or leaks, then test the binding. Where content is masked, confirm with timing, size, and ETag differentials. Prove impact with precise before and after diffs, separated by role.

## Summary

Every request must bind subject, action, and the specific object, however opaque the identifier and whichever transport carries it. Miss that binding anywhere and the system is vulnerable.
