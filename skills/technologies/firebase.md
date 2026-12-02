---
name: firebase
description: Firebase security assessment spanning Firestore, Storage rules, Realtime Database, Auth, Functions, and client-side trust failures
triggers: "firebase, firestore, google-services.json"
---

# Firebase

Testing applications built on Firebase. Most findings land in five places:
Firestore rules and Realtime Database rules that lean on `request.auth != null`,
Cloud Storage left open, callable and onRequest Functions that take the client's
word, and ID token checks that never compare audience or issuer.

## Attack Surfaces

**Where data lives**
- Firestore: documents, collections, rules, REST and SDK
- Realtime Database: a JSON tree with rules attached
- Cloud Storage: rules plus signed URLs

**Identity**
- Auth ID tokens, custom claims, anonymous/sign-in providers
- App Check attestation (and its limits)

**Server-side code**
- Cloud Functions (onCall/onRequest, triggers)
- Admin SDK (bypasses rules)

**Edge and plumbing**
- Hosting rewrites, CDN/caching, CORS

## Architecture

**Endpoints**
- Firestore REST: `https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/<path>`
- Realtime DB: `https://<project>.firebaseio.com/.json`
- GCS JSON API: `https://storage.googleapis.com/storage/v1/b/<bucket>`
- Firebase Storage rules API: `https://firebasestorage.googleapis.com/v0/b/<bucket>/o`

Storage has two front doors, and they check different authorities:

| Entry point | Authorizing mechanism |
| --- | --- |
| `storage.googleapis.com/<bucket>/<object>` and `/storage/v1/b/<bucket>` | GCS IAM and per-object ACLs |
| `firebasestorage.googleapis.com/v0/b/<bucket>/o` | Firebase Storage Security Rules |

A `403` at a GCS URL tells you nothing about what the Firebase rules allow. Test
both doors every time.

**Auth**
- Google-signed ID tokens (iss: `accounts.google.com` or `securetoken.google.com/<project>`)
- Audience: `<project>` or `<app-id>`, identity in `sub`/`uid`
- Three rules engines run independently: Firestore, Realtime DB, Storage
- Wherever a Function uses the Admin SDK, rules no longer apply

## High-Value Targets

Sensitive collections come first: orders, users, payments. Then the Realtime
Database root and the nodes just under it, and Storage buckets holding private
files. Functions matter most where a trigger hands out roles or mints signed
URLs. Staff and admin routes, plus endpoints granting privilege, follow. Report
and export functions that produce signed output close the list.

## Reconnaissance

**Pull the project config**

From the client bundle:
```javascript
// apiKey, authDomain, projectId, appId, storageBucket, messagingSenderId
firebase.apps[0].options
```

**Get principals**
- Unauthenticated
- Anonymous (if enabled)
- Basic user A, user B
- Staff/admin (if available)

Collect an ID token for each.

## Key Vulnerabilities

### Firestore rules

Rules filter nothing for you. A query must carry constraints strong enough that
the rule holds for every document it returns.

**Places they go wrong**
- `allow read: if request.auth != null`: any authenticated user reads everything
- `allow write: if request.auth != null`: writes open to anyone with a token
- No per-field validation, so a caller can append `isAdmin`/`role`/`tenantId`
- Trusting the client's `ownerId`/`orgId` where `resource.data.ownerId == request.auth.uid` belongs
- Root-collection list rules set far too wide (per-doc checks may exist and the list still spills)

**Patterns that hold**
```javascript
// Restrict write fields
request.resource.data.keys().hasOnly(['field1', 'field2', 'field3'])

// Enforce ownership
resource.data.ownerId == request.auth.uid &&
request.resource.data.ownerId == request.auth.uid

// Org membership check
exists(/databases/(default)/documents/orgs/$(org)/members/$(request.auth.uid))
```

**What to try**
- Same query as A and as B, then diff IDs and counts
- Reach across tenants with `where orgId == otherOrg`, then repeat with the filter removed
- Work the write path: set/patch carrying a foreign `ownerId`/`orgId`, then toggle privilege flags

### Firestore queries

- Drive REST so SDK-side client constraints stop applying
- Probe composite index requirements (UI-driven queries hide rule-coverage gaps)
- Try `collectionGroup` queries that may step around per-collection rules
- Push rule edges and pagination cursors through `startAt`/`endAt`/`in`/`array-contains`

### Realtime Database

- Bad rules here routinely expose a whole JSON tree
- Ask `https://<project>.firebaseio.com/.json` for data with and without auth
- Rules should key off `auth.uid` and check paths at a fine grain
- `.read/.write: true` or `auth != null` at a high-level node is a red flag
- Attempt writes to privilege-bearing nodes (roles, org membership)

### Cloud Storage

**Frequent problems**
- Sensitive buckets or paths readable by anyone
- Signed URLs with long TTLs, no content-disposition controls, and validity across tenants
- Listing left open: `/o?prefix=` walks object keys
- Firebase Storage rules granting anonymous or very broad reads and writes

**Checking the Firebase Storage rules**

Test the rules entry point alone, separate from GCS IAM and ACLs:

1. Unauthenticated list: `GET https://firebasestorage.googleapis.com/v0/b/<bucket>/o?prefix=<known-prefix>`
2. An anonymous read of an object path you already know
3. An anonymous write or upload to a test object with a unique name
4. Where anonymous sign-in is enabled, redo list, read, and write as an anonymous-auth principal
5. Run the same matrix as a low-privilege authenticated user

Treat write access with the same care as read access, because it gets overlooked
regularly. Note the status, the response body, and whether the object existed
afterwards. Delete only the test objects your own principal created.

Where the rules source is available, flag:

- `allow read, write: if request.time < timestamp.date(...)`: the console's test-mode time gate, endlessly common
- `{allPaths=**}` catch-alls
- `request.auth != null` standing alone as the only gate
- Claim-presence checks like `request.auth.token.roles.size() > 0`, with no validation of role or tenant

Storage rules combine matching blocks with OR semantics, so a later permissive
block can reopen a path an earlier block denied. Review every matching path, not
just the one that looks most specific.

**Bucket discovery**

- Lift `storageBucket` from `firebase.apps[0].options`, and `NEXT_PUBLIC_FIREBASE_*` values from JavaScript bundles and source.
- Try the conventional names, `<project>.appspot.com` and `<project>.firebasestorage.app`.

**ACL and IAM are a separate question**

- Walk object ACLs for `allUsers` and `allAuthenticatedUsers`, including what an Admin SDK `makePublic()` call or a writer using `public: true` left behind. Tightening Firebase rules does not clear per-object public ACLs, so they persist on old prefixes.
- Check bucket IAM for `allUsers` and `allAuthenticatedUsers`.
- See whether Uniform Bucket-Level Access is off, since legacy object ACLs still count while it is.
- Remember a CDN may still cache formerly public objects; bust the cache when you check a revocation.

**What to try**
- Fetch GCS object paths over HTTPS without auth, then read Content-Type and `Content-Disposition: attachment`
- Mint signed URLs and reuse them across accounts and paths; try case and URL-encoding variants
- Upload HTML/SVG and confirm `X-Content-Type-Options: nosniff` is present; watch anything that executes

### Cloud Functions

`onCall` hands you `context.auth` without asking. `onRequest` must verify ID
tokens itself. The Admin SDK bypasses rules, which puts every ownership and tenant
check in code, or nowhere.

**Places they go wrong**
- `uid`/`orgId` read from the request body rather than `context.auth`
- `aud`/`iss` verification skipped where tokens are parsed by hand
- CORS too wide, letting credentialed cross-origin requests through
- onCreate/onWrite triggers granting roles off client-controlled document content

**What to try**
- Call onCall and onRequest endpoints with different tokens; the decisions should match
- Craft documents that fire privilege-granting functions
- Push SSRF through Functions toward project or metadata endpoints

### Auth and token problems

**Verification Requirements**
- Signature checked against Google JWKS, plus issuer, audience (project), and expiry
- App Check binding as well, wherever it is used

**Where it goes wrong**
- A JWT with a valid signature accepted despite the wrong audience or project
- `uid`/account IDs taken from the request body instead of `context.auth.uid`
- Session cookies and ID tokens mixed together, with unequal verification on each
- Custom claims copied into documents and then believed by application code

**What to try**
- Replay tokens across environments or projects; strict `aud`/`iss` rejection is the expected answer
- Call Functions with and without Authorization, then compare the checks

### App Check

App Check is not an authorization mechanism, and cannot stand in for one.

**Ways around it**
- REST calls straight to googleapis endpoints carrying an ID token work whatever App Check thinks
- Reverse engineer the mobile client: hook it, reuse the ID token flow, and attestation never comes into play

**What to try**
- Put SDK and REST side by side, with and without App Check headers
- Confirm App Check alone grants no elevated authorization

### Tenant Isolation

Multi-tenant models (`orgs/<orgId>/...`) are common. Take the tenant from server
context (a membership doc or a custom claim), never from the client payload.

**What to try**
- Change the org header, subdomain, or query while holding the token fixed; the server should refuse cross-tenant access
- Export and report Functions: confirm the queries run under the caller's scope

## Ways around the controls

Content-type switching (JSON, form, multipart) drags onRequest onto alternate
code paths. Parameter and field pollution works the same way: send duplicate JSON
keys, since most parsers keep the last, and slip privilege fields in behind them.

Caching and the CDN are the third route, through Hosting rewrites that key
responses without regard to Authorization or tenant headers. The fourth is a race
window: write, then read before background enforcement catches up.

## Enumerating blind

Firestore leaks existence through error shape, document counts, ETag, or length.
Storage leaks validity through length and timing differences between signed URL
attempts. Functions leak authorization branches whenever a constant-time
comparison runs against varying messages.

## How to test

1. **Config first**: recover project and bucket settings from source and client bundles
2. **Principals**: collect tokens for unauthenticated, anonymous, users A and B, and admin where authorized
3. **Matrix**: principal × resource × action, spanning Firestore, Realtime, Storage, and Functions
4. **Both Storage doors**: hit the Firebase Storage rules endpoints separately from the GCS IAM/ACL URLs
5. **SDK and REST**: run each action through both, looking for parity gaps
6. **Seed IDs**: begin at list and query paths to gather document and object paths
7. **Cross-principal**: carry document paths, tenants, and user IDs from one principal to the next


## Tooling

For SDK and REST work, httpie/curl with jq covers the REST side, and the Firebase
emulator with Rules Playground is the fast loop for rule changes. Rules analysis
is scripted probes aimed at the usual shapes (`auth != null`, missing field
validation). Fuzz onRequest across content types, with Authorization absent or
forged. For Storage, walk prefixes first, then study how signed URLs are produced
and reused.

## What validation must show

- Firestore queries run as owner and as non-owner, showing unauthorized access or a metadata leak
- Firebase Storage reads, lists, and writes past the intended scope, for an unauthenticated, anonymous, or low-privilege caller, with minimal reproducible requests and the deltas seen
- GCS object ACL or bucket IAM access past the intended scope, including public objects still public after a rules change
- A Function that accepts a foreign or forged identity (wrong `aud`/`iss`), or that believes the client's `uid`/`orgId`
- The requests that reproduce it minimally, each role and token named, with the deltas observed
