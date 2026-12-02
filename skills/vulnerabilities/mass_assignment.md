---
name: mass-assignment
description: Testing mass assignment for unauthorized field binding and privilege escalation through API parameters
---

# Mass Assignment

Mass assignment is what happens when client-supplied fields get bound straight
into models/DTOs with no per-field allowlist. Modern APIs and GraphQL turn that
into privilege escalation, ownership changes, and state transitions nobody
authorized.

## Attack Surface

Three sides to check. Where the data enters: REST/JSON, GraphQL inputs, urlencoded
and multipart bodies. Where it gets bound: controllers and resolvers, plus ORM
create/update helpers. Where it gets dangerous: nested relations that accept writes,
sparse/patch updates, and bulk endpoints.

## Reconnaissance

### Surface Map

- Controllers that bind automatically (e.g., request.json → model)
- GraphQL input types mirroring models; admin/staff tooling exposed over the API
- OpenAPI/GraphQL schemas: a good place to uncover hidden fields or enums
- Client bundles and mobile apps: mine forms and mutation payloads for field names

### Parameter Strategies

Candidate names fall into five families. Privilege lives in `isAdmin`, `role`,
`roles[]`, `permissions[]`, `status`, `plan`, `tier`, `premium`, `verified`,
`emailVerified`. Ownership and tenancy live in `userId`, `ownerId`, `accountId`,
`organizationId`, `tenantId`, `workspaceId`. Limits read `usageLimit`,
`seatCount`, `maxProjects`, `creditBalance`. Gates read `features`, `flags`,
`betaAccess`, `allowImpersonation`. Money reads `price`, `amount`, `currency`,
`prorate`, `nextInvoice`, `trialEnd`.

### Shape Variants

The same field can arrive in several shapes: an array where a scalar lives, nested
JSON, an object parked under an unexpected key. Path notation is its own axis:
`profile.role`, `profile[role]`, `settings[roles][]`. Duplicate keys raise the
question of which one wins: `{"role":"user","role":"admin"}`. And sparse/patch
formats (JSON Patch, JSON Merge Patch) let you slip forbidden paths in.

### Encodings and Channels

Send the same field through every content type the endpoint accepts:
`application/json`, `application/x-www-form-urlencoded`, `multipart/form-data`,
`text/plain`. On GraphQL, drop suspicious fields into input objects and overfetch
the response so a change becomes visible. Batch and bulk calls take arrays of
objects, which is where you find out whether per-item allowlists are being skipped.

## Key Vulnerabilities

### Privilege Escalation

Set role/isAdmin/permissions during signup or a profile update. Flip admin/staff
flags wherever they are exposed.

### Ownership Takeover

Repoint ownerId/accountId/tenantId to seize resources, and use the same lever to
shift objects across users or tenants.

### Feature Gate Bypass

Turn on premium/beta/feature toggles through flags/features fields, then push
limits/seatCount/quotas upward.

### Billing and Entitlements

Rewrite plan/price/prorate/trialEnd or creditBalance, and dodge whatever
recomputation the server ought to be doing.

### Writes Through Nested Relations

Writable nested serializers or ORM relations let a caller create or link related
objects beyond its own scope.

## Advanced Techniques

### GraphQL Specific

Input types often miss the field-level authz applied elsewhere, so try forbidden
fields inside mutation inputs. Pair that with aliasing/batching to compare effects,
and overfetch changed fields immediately after the mutation using fragments.

### ORM Framework Edges

- **Rails**: strong parameter misconfiguration, or deep nesting through `accepts_nested_attributes_for`
- **Laravel**: `$fillable`/`$guarded` misused; `guarded=[]` leaves everything open; casts mutating hidden fields
- **Django REST Framework**: writable nested serializer, gaps in read_only/extra_kwargs, partial updates
- **Mongoose/Prisma**: schema paths going unfiltered; `select:false` hides a field without blocking writes; upsert defaults

### Gaps in Parsers and Validators

Validation frequently runs after binding, so it never inspects the extra fields.
Unknown fields can vanish from the response while persisting underneath. And when
mobile, web, and gateway allowlists disagree, an alternative encoding walks
straight past the validation pipeline.

## Bypass Techniques

### Content-Type Switching

Move between JSON ↔ form-encoded ↔ multipart ↔ text/plain. Some code paths validate
only one of them.

### Key Path Variants

Reshape dots, brackets, and objects until a different binder reaches the nested
field.

### Batch Paths

Bulk operations that forget per-item checks are the classic. Hide one malicious
object inside a large batch.

### Race and Reorder

Race two updates: the first plants the forbidden field, the second normalizes
everything. The final state can still carry the forbidden change.

## Testing Methodology

Collect the create and update endpoints, GraphQL mutations included, and read the
responses: the fields coming back seed your candidate list.

Per resource, assemble a sensitive-field dictionary (role, isAdmin, ownerId, status,
plan, limits, flags). Send those mixed in with legitimate updates, across transports
and encodings, and diff state before and after for each role.

Then vary the structure: nested objects, arrays, unusual shapes, duplicate keys,
batch operations. Structure is where filters usually fail.

## Validation

The proof is a minimal request where one added sensitive field moves persisted state
for a caller with no privileges. Support it with before/after evidence: the response
body, a follow-up GET, or a GraphQL query showing the forbidden value landed.

Confirm the result holds across at least two encodings or channels. For nested and
bulk cases, show protected fields being written inside child objects or array
elements.

Quantify impact where you can (role flip, cross-tenant move, quota increase) and note
how reproducible it is.

## False Positives

A server that recomputes derived fields (plan/price/role) and discards client input
is not vulnerable. Neither are fields that are read-only and enforced identically
across encodings.

A change visible only in the UI, with nothing persisted, is a rendering bug.

## Impact

Privilege escalation opens admin functionality, and ownership fields move resources
across tenants or accounts. Billing manipulation and quota abuse usually follow the
same request. Flipping verification or status flags buys a policy/approval bypass.

## Pro Tips

1. Assemble the sensitive-field dictionary per resource, then fuzz it methodically
2. Alternate shapes and encodings are worth repeating; many validators cover one shape or one content type
3. On GraphQL, re-read the resource immediately after the mutation, since effects show even when the response is filtered
4. SDKs and mobile apps are the best source of hidden field names and nested write examples
5. Keep PoCs minimal and durable; UI-only effects stay out of the report

## Summary

Explicit mapping plus per-field authorization is what removes mass assignment.
Until an attribute is validated against an allowlist and the caller's scope, every
client-supplied field stays untrusted, nested and batch inputs above all.
