---
name: supabase
description: Testing Supabase apps across Row Level Security, PostgREST, Edge Functions, and exposure of service keys
triggers: "supabase, supabase.co"
---

# Supabase

Supabase applications break in predictable ways. Row Level Security (RLS) scoped
too loosely, an RPC that skips its checks, a leaked `service_role` key, Storage
policies that permit more than intended, and Edge Functions that read headers at
face value without tying them to an issuer, an audience, or a tenant.

## What You Can Reach

**Data access**
- PostgREST: table CRUD, filter operators, embedded relations, remote functions via RPC
- GraphQL: pg_graphql over the Postgres schema, interacting with RLS
- Realtime: replication subscriptions, broadcast and presence channels

**Storage**
- Buckets, objects, signed URLs, and policies that are public or private

**Authentication**
- Auth (GoTrue): JWT handling, session cookies, magic links, and the OAuth flows

**Server side**
- Edge Functions (Deno): server-side code talking to Supabase while holding secrets

## Architecture

**Endpoints**
- REST: `https://<ref>.supabase.co/rest/v1/<table>`
- RPC: `https://<ref>.supabase.co/rest/v1/rpc/<fn>`
- Storage: `https://<ref>.supabase.co/storage/v1`
- GraphQL: `https://<ref>.supabase.co/graphql/v1`
- Realtime: `wss://<ref>.supabase.co/realtime/v1`
- Auth: `https://<ref>.supabase.co/auth/v1`
- Functions: `https://<ref>.functions.supabase.co/`

**Headers**
- `apikey: <anon-or-service>` names the project
- `Authorization: Bearer <JWT>` identifies the caller

**Roles**
- `anon` and `authenticated` are the ordinary roles
- `service_role` steps around RLS, and must never reach a client

**The rule that matters**
- `auth.uid()` returns the current user's UUID from the JWT. No policy should prefer an ID the client supplied over that server-side context.

## Targets Worth Prioritizing

Rows that matter first: users, orders, payments, PII. Then RPC functions, above
all any marked `SECURITY DEFINER`, and Storage buckets meant to stay private.
Edge Functions carrying `service_role` access rank next. Export and report
endpoints that mint signed artifacts, admin and staff routes, and anything that
grants privilege round out the list.

## Recon Steps

**Map the surfaces**
```
/rest/v1/<table>
/rest/v1/rpc/<fn>
/storage/v1/object/public/<bucket>/
/storage/v1/object/list/<bucket>?prefix=
/graphql/v1
/auth/v1
```

**Collect principals**
- Unauthenticated, holding only the anon key
- Users A and B
- Admin or staff, where one exists
- Any `service_role` key sitting in a client bundle or echoed back by an Edge Function

## Vulnerability Classes

### Row Level Security

Switch RLS on for every non-public table. Leave it off, or ship permit-all
policies, and the entire table is exposed.

**Frequent mistakes**
- `auth.uid()` enforced on SELECT, with UPDATE/DELETE/INSERT left open
- No tenant constraint (`org_id`/`tenant_id`), so one tenant reads another's rows
- Policies that believe client-sent columns (`user_id` in the payload) rather than the JWT
- Complex joins where the policy applies after filtering, so counts leak what rows exist

**Probes**
```bash
# Compare row counts for two users
GET /rest/v1/<table>?select=*&Prefer=count=exact

# Cross-tenant probe
GET /rest/v1/<table>?org_id=eq.<other_org>
GET /rest/v1/<table>?or=(org_id.eq.other,org_id.is.null)

# Write-path
PATCH /rest/v1/<table>?id=eq.<foreign_id>
DELETE /rest/v1/<table>?id=eq.<foreign_id>
POST /rest/v1/<table> with foreign owner_id
```

### PostgREST and the REST Layer

**Operators**
- `eq`, `neq`, `lt`, `gt`, `ilike`, `or`, `is`, `in`
- Embedded relations, `select=*,profile(*)`: overfetching lands wherever a resolver skips per-row checks
- Search leaks: loose `LIKE`/`ILIKE` matching over a table with no RLS gives disclosure at scale, one wildcard query at a time

**Headers**
- `Prefer: return=representation` echoes writes back at you
- `Prefer: count=exact` turns counts into an exposure channel
- `Accept-Profile`/`Content-Profile` chooses the schema

**IDOR shapes**
```
/rest/v1/<table>?select=*&id=eq.<other_id>
/rest/v1/<table>?select=*&slug=eq.<other_slug>
/rest/v1/<table>?select=*&email=eq.<other_email>
```

**Mass assignment**
- With no RPC in the path, a PATCH can reach columns you never meant to expose
- Work out which columns database permissions or policies actually restrict

### RPC Functions

An RPC endpoint is a SQL function with a URL attached. `SECURITY DEFINER`
bypasses RLS unless the code is careful; `SECURITY INVOKER` keeps the caller's
rights.

**Anti-patterns**
- `SECURITY DEFINER` with no owner checks, which bypasses vertical and horizontal controls alike
- `set search_path` left at public, so the function resolves objects it should not touch
- Believing `user_id`/`tenant_id` from the client instead of reading `auth.uid()`

**Probes**
```bash
# Call as different users with foreign IDs
POST /rest/v1/rpc/<fn> {"user_id": "<foreign_id>"}

# Remove JWT entirely
Authorization: Bearer <anon_token>
```
Confirm the function runs its ownership and tenant checks inside the SQL itself.

### Storage

**Buckets**
- Public or private, with objects in `storage.objects` governed RLS-style

**Misconfigurations**
```bash
# Public bucket with sensitive data
GET /storage/v1/object/public/<bucket>/<path>

# List prefixes without auth
GET /storage/v1/object/list/<bucket>?prefix=

# Signed URL reuse across tenants/paths
```

**Content-Type abuse**
- HTML or SVG uploaded, then served as `text/html` or `image/svg+xml`
- Check for `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment`

**Path confusion**
- Mixed case, URL-encoding, and `..` segments can pass the API while the UI rejects them
- Compare client-side path validation against server-side normalization

### Realtime

**Endpoint**: `wss://<ref>.supabase.co/realtime/v1`

**Risks**
- Channels named after a table, schema, or filter combination, exposing other users' updates wherever RLS or the channel guard is thin
- Broadcast and presence channels accepting cross-room joins, or publishes, without auth

**Probes**
- Subscribe to `public:realtime` changes on protected tables, then compare what arrives against RLS
- Try channels belonging to others: `room:<user_id>`, `org:<org_id>`

### GraphQL

**Endpoint**: `/graphql/v1`, with pg_graphql sitting on top of RLS

**Risks**
- Introspection gives away the schema and its relations
- Overfetching through nested relations whose resolvers skip per-row ownership
- Global node IDs leak, and keep working for other viewers

**Probes**
- Set REST and GraphQL answers side by side for one principal and query shape
- Request deeply nested fields and confirm RLS holds at every edge

### Auth and Tokens

GoTrue issues JWTs carrying `sub=uid`, `role`, and `aud=authenticated`.

**What verification needs**
- Issuer, audience, expiry, signature, and tenant context, all checked

**Traps**
- Tokens stored in localStorage, which hands them to any XSS
- `apikey` treated as identity, though it scopes a project and not a user
- A `service_role` key in a client bundle, or echoed by an Edge Function
- Sloppy refresh-token handling that keeps sessions alive past the intended TTL

**Probes**
- Replay a token into another service and see whether audience/issuer pinning holds
- Send expired or wrong-audience tokens to custom endpoints

### Edge Functions

These Deno functions often construct a Supabase client with `service_role`.

**Risks**
- Authorization or apikey headers taken on trust, with no check of the JWT's issuer and audience
- CORS with wildcard origins plus credentials, or Authorization reflected back
- SSRF through fetch, and secrets leaking in error traces or logs

**Probes**
- Invoke each function with Authorization and without, then compare
- Put foreign resource IDs in payloads and watch whether the server re-derives user and tenant from the JWT
- Try reaching internal endpoints (metadata services) through the function's fetch

### Tenant Separation

Queries should filter or join on `tenant_id`/`org_id` taken from JWT context, never
from a client-supplied value.

**Probes**
- Rotate the subdomain, header, or path tenant selector while the JWT tenant stays fixed
- On export and report endpoints, confirm the queries run inside the caller's scope

## Working Around Controls

- Content-type switching: `application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart/form-data`
- Parameter pollution: duplicate keys in JSON or query strings (PostgREST takes first or last depending on the parser)
- REST/GraphQL parity: the two drift apart, so request through whichever is weaker
- Race windows: parallel writes that slip past post-insert ownership updates

## Inferring Without Seeing

- `Prefer: count=exact`, ETags, and length differences reveal rows you may not be allowed to read
- `If-None-Match` conditional requests confirm that an object exists
- Storage signed URLs: timing and length deltas separate valid tokens from invalid ones

## Working Method

1. **Surfaces**: map the REST, Storage, GraphQL, Realtime, Auth, and Functions endpoints
2. **Principals**: anon, users A/B, and admin tokens, plus any `service_role` leak
3. **Matrix**: each resource and each action, for each principal
4. **REST and GraphQL**: run both, then work the parity gaps
5. **Identifiers**: begin at list and search endpoints to collect the IDs you need
6. **Cross-principal**: carry IDs, tenants, and transports across accounts

## Tooling

PostgREST runs on httpie/curl plus jq: enumerate tables, then fuzz filter
operators (`or=`, `ilike`, `neq`, `is.null`). GraphQL work uses graphql-inspector
and voyager, with deep queries to test field-level enforcement. Write a small ws
client for Realtime, subscribe to the suspicious channels, and diff payloads per
principal. For Storage, walk the bucket listing APIs and script signed URL
patterns. Auth and JWT checks (audience, issuer) go through jwt-cli or jose, then
replay into Edge Functions. Policy diffing means one request set per role,
compared release to release.

## What Proves a Finding

- Owner and non-owner requests over REST or GraphQL, showing unauthorized access to content or to metadata
- An RPC that is scoped too loosely, or a Storage signed URL usable by another user or tenant
- Realtime or GraphQL exposure that matches a policy check that is missing
- The minimal requests that reproduce it, with each role context recorded
