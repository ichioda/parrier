---
name: graphql
description: GraphQL security testing — introspection, resolver-level injection, batching attacks, and authorization bypass
triggers: "graphql, graphiql, apollo server, introspection query"
---

# GraphQL

Assessing a GraphQL API means testing authorization inside individual resolvers, testing what a caller can reach through fields and edges, testing batching, and testing the trust boundaries between federated graphs.

## Attack Surface

**Operations**
- Subscriptions, mutations, queries
- Persisted queries, including Automatic Persisted Queries (APQ)

**Transports**
- Multipart, for file uploads
- WebSocket, over either graphql-ws or graphql-transport-ws
- HTTP GET and POST, carrying `application/json` or `application/graphql`

**Schema features**
- Relay conventions: global node IDs, connections and cursors, interfaces and unions
- Custom scalars: Upload, JSON, DateTime
- Directives: `@defer`, `@stream`, and custom auth directives (@auth, @private)
- Introspection through `__schema` and `__type`

**Architecture**
- Gateway against subgraph authorization boundaries
- Federation through Apollo or GraphQL Mesh: `_service`, `_entities`

## Reconnaissance

**Endpoint discovery**
```
POST /graphql         {"query":"{__typename}"}
POST /api/graphql     {"query":"{__typename}"}
POST /v1/graphql      {"query":"{__typename}"}
POST /gql             {"query":"{__typename}"}
GET  /graphql?query={__typename}
```

Then check for GraphiQL or Playground left open with credentials enabled. Cross-origin access that carries cookies can leak data through postMessage bridges.

**Schema acquisition**

Introspection answers when it is on:
```graphql
{__schema{types{name fields{name args{name}}}}}
```

With introspection off, infer instead:
- Error taxonomy: distinct codes for "unknown field" against "unauthorized field" prove a field exists
- Type coercion errors that expose field structure
- "Expected one of" errors that reveal enum values
- Field suggestion errors: submit near-miss names and harvest what the server proposes
- `__typename` probes against candidate fields

**Schema mapping**

Map the root operations first, then object types, interfaces and unions, directives, and custom scalars. Mark anything sensitive: email, tokens, roles, billing, API keys, admin flags, file URLs. Then look for cascade paths, where a child resolver skips its own check because the parent appeared to have one.

## Key Vulnerabilities

### Authorization Bypass

**Field-level IDOR**

One request can compare an object you own against one you do not, using aliases:
```graphql
query {
  own: order(id:"OWNED_ID") { id total owner { email } }
  foreign: order(id:"FOREIGN_ID") { id total owner { email } }
}
```

**Edge/child resolver gaps**

The parent checks auth; the child assumes the check already happened:
```graphql
query {
  user(id:"FOREIGN") {
    id
    privateData { secrets }  # Child may skip auth check
  }
}
```

**Relay node resolution**

Global IDs are base64. Decode them, then swap the type and id pair:
```graphql
query {
  node(id:"VXNlcjoxMjM=") { ... on User { email } }
}
```
Per-type authorization belongs inside the resolvers themselves. Check that connection filters (owner, tenant) run before pagination, and that a tampered cursor cannot cross an ownership boundary.

**Mutation bypass**
- Test mutations accepting extra fields that then flow into downstream logic
- Probe mutations for partial updates that dodge validation (JSON Merge Patch semantics)

### Batching & Alias Abuse

**Enumeration via aliases**
```graphql
query {
  u1:user(id:"1"){email}
  u2:user(id:"2"){email}
  u3:user(id:"3"){email}
}
```
Per-request rate limits do not see this, and it exposes where auth is per-field instead of per-request.

**Array batching**

Some servers accept several operations in one body (non-standard). Send them together: partial failures appear, and limits get dodged.

### Input Manipulation

**Type confusion**
```
{id: 123}      vs {id: "123"}
{id: [123]}    vs {id: null}
{id: 0}        vs {id: -1}
```

**Duplicate keys**
```json
{"id": 1, "id": 2}
```
Which key wins depends on the implementation, and validation can be skipped as a result. Try default argument values too.

**Extra fields**

Add keys nobody declared to input objects. Backends pass them to resolvers, or further downstream, more often than they should.

### Cursor Manipulation

Cursors are usually base64. Decode them to:
- Cross ownership boundaries
- Bypass filters
- Manipulate offsets and IDs

### Directive Abuse

**@defer/@stream**
```graphql
query {
  me { id }
  ... @defer { adminPanel { secrets } }
}
```
Incremental delivery can carry gated data. Confirm support before relying on it.

**Custom directives**

@auth, @private and friends tend to document intent rather than enforce it. Read the actual logic on each resolver path.

### Complexity Attacks

**Fragment bombs**
```graphql
fragment x on User { friends { ...x } }
query { me { ...x } }
```
Probe the depth and complexity limits, any query cost analyzer, and the timeout.

**Wide selection sets**

Selection sets and fragments can drag sensitive subfields into a response that should not carry them.

### Federation Exploitation

**SDL exposure**
```graphql
query { _service { sdl } }
```

**Entity materialization**
```graphql
query {
  _entities(representations:[
    {__typename:"User", id:"TARGET_ID"}
  ]) { ... on User { email roles } }
}
```
Auth may live at the gateway while subgraph resolvers have none. Inconsistent ownership checks across subgraphs give you cross-subgraph IDOR.

### Subscription Security

- Filter args in subscription resolvers abused to reference foreign IDs
- Cross-tenant event leakage
- Subscribing to other users' channels by tampering with filter args
- Authorization performed at handshake, never per message

### Persisted Query Abuse

- Confirm the hash-to-operation mapping enforces principal and operation allowlists
- Hash brute force against common operations
- Privileged operations replayed with attacker-chosen variables
- APQ hashes recovered from client bundles

### CORS & CSRF

- `SameSite` and origin validation missing
- GraphiQL or Playground reachable cross-origin with credentials leaks data
- Cookie auth plus GET queries makes CSRF on mutations possible through query parameters

### File Uploads

The multipart spec for GraphQL allows:
- Server-side ownership and scoping enforced for returned URLs
- Unexpected content-types, oversize chunks
- Filename and path traversal tricks
- Several Upload scalars in one request

## WAF Evasion

**Query reshaping**
- GET versus POST versus `application/graphql`
- JSON variables instead of inline args
- Alias and fragment indirection
- Unicode escapes
- Comments and block strings (`"""..."""`)

**Fragment splitting**

Split fields across fragments and inline spreads. Naive signatures miss them:
```graphql
fragment a on User { email }
fragment b on User { password }
query { me { ...a ...b } }
```

## Bypass Techniques

**Transport switching**
```
Content-Type: application/json
Content-Type: application/graphql
Content-Type: multipart/form-data
GET with query params
```

**Timing & rate limits**
- Batching to step over rate limits
- HTTP/2 multiplexing plus connection reuse to widen timing windows

**Naming tricks**
- Aliases that mask sensitive field names
- Unicode homoglyphs (server-dependent)
- Case and underscore variation

**Cache confusion**
- Redirects and 304/206 behaviour leaking partial responses
- Variable manipulation that shifts the cache key
- CDN caching with no Vary on Authorization

## Testing Methodology

1. **Fingerprint** - find the endpoints and the transports they speak, name the stack (Apollo, Hasura, and so on), and check whether GraphiQL is exposed
2. **Schema mapping** - build the full type graph, by introspection or by inference
3. **Principal matrix** - collect tokens for unauth, user, premium, and admin, plus one valid object ID per subject
4. **Field sweep** - per resolver, send owned and foreign IDs together as aliases in one request
5. **Transport parity** - check that HTTP, WebSocket, and persisted queries enforce the same auth
6. **Federation probe** - run `_service` and `_entities` looking for subgraph auth gaps
7. **Edge cases** - cursors, @defer/@stream, subscriptions, uploads

## Validation Requirements

- Document the exact resolver paths where enforcement was missing
- Payloads kept minimal, with the exact selection sets and variable shapes
- Federation bypass: `_entities` reaching data without subgraph auth
- Transport parity proof: HTTP and WebSocket for the same operation
- Resolver-level bypass: parent checks in place, child field still exposing data
- Paired requests (owner against non-owner) demonstrating unauthorized access
