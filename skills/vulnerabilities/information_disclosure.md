---
name: information-disclosure
description: Testing what leaks — error text, debug endpoints, metadata spillage, and exposed source
---

# Information Disclosure

A leak makes every later step cheaper. Code, configuration, identifiers, and the shape of trust boundaries fall out of responses, artifacts, and headers. Read all of it as intelligence, then trim, normalize, and scope what the application gives away on each channel.

## Attack Surface

Failure surfaces come first: exception pages leak stack traces, file paths, SQL, and framework versions, and debug or dev tooling (debuggers, profilers, feature flags) sometimes stays reachable in production.

Version-control and build residue follows: .git, .svn, .hg, .bak, .swp, archives, and temp files from deployments. Settings and secrets sit in .env, phpinfo, appsettings.json, and Docker/K8s manifests. Schemas and introspection come from OpenAPI/Swagger, GraphQL introspection, and gRPC reflection.

Client-side exposure includes webpack/Vite maps, embedded env, `__NEXT_DATA__`, and static JSON. Headers carry Server/X-Powered-By, tracing, ETag, Accept-Ranges, and Server-Timing. Storage and exports cover public buckets, signed URLs, and export/download endpoints.

Observability and admin expose /metrics, /actuator, /health, tracing UIs (Jaeger, Zipkin), Kibana, and Admin UIs. Directory listings and indexing arrive through autoindex, sitemap/robots pointing at routes nobody linked.

## High-Value Surfaces

### Errors and Exceptions

Read failures closely. SQL and ORM errors name tables, columns, the DBMS, and query fragments. Stack traces give absolute paths, class and method names, framework versions, and developer emails. Template probes (`{{7*7}}` and `${7*7}`) identify the templating stack. Type mismatches in JSON and XML parsing expose internal model names.

### Debug and Env Modes

Production sometimes still serves Django DEBUG pages, Laravel Telescope, Rails error pages, the Flask/Werkzeug debugger, or ASP.NET with customErrors Off. Profilers leave `/debug/pprof`, `/actuator`, `/_profiler`, and custom `/debug` APIs. Toggles appear in JS or response headers.

### DVCS and Backups

`/.git/` (HEAD, config, index, objects), `.svn/entries`, and `.hg/store` allow a source rebuild, secrets included. Temps and backups worth probing: `.bak`/`.old`/`~`/`.swp`/`.swo`/`.tmp`/`.orig`, database dumps, zipped deployments. Build output may retain `.map` files, printed env, and internal URLs.

### Configs and Secrets

Names to try: web.config, appsettings.json, settings.py, config.php, phpinfo.php. Container and cloud files matter too: Dockerfile, docker-compose.yml, Kubernetes manifests, service account tokens. Expect credentials, connection strings, internal hosts and ports, and JWT signing secrets.

### API Schemas and Introspection

`/swagger`, `/api-docs`, and `/openapi.json` expose hidden and privileged operations. GraphQL introspection may still be enabled; field suggestions and invalid-field errors disclose as well. gRPC reflection lists services and messages.

### Client Bundles and Maps

`.map` files expose original sources, comments, and internal logic. `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` variables leak environment values, and secrets sometimes ship inside the bundle. `__NEXT_DATA__` and pre-fetched JSON carry internal IDs, flags, or PII.

### Headers and Response Metadata

Server, X-Powered-By, and X-AspNet-Version fingerprint the stack. X-Request-Id, traceparent, Server-Timing, and debug headers trace requests. ETag/If-None-Match, Last-Modified/If-Modified-Since, and Accept-Ranges/Range act as caching oracles.

### Storage and Exports

World-readable ACLs or guessable keys in S3/GCS/Azure blobs allow direct reads. Signed URLs are often long-lived, poorly scoped, or reusable across tenants. Export and report endpoints return other tenants' data sets or unfiltered fields.

### Observability and Admin

Prometheus `/metrics` leaks internal hostnames and process arguments. Spring Boot exposes `/actuator/health`, `/actuator/env`, and info endpoints. Jaeger, Zipkin, Kibana, and Grafana sometimes run without auth.

### Cross-Origin Signals

A weak or missing referrer policy leaks paths, query strings, and tokens to third parties. Loose `Access-Control-Allow-Origin`/`Expose-Headers` settings expose data cross-origin; preflight error shapes disclose too.

### File Metadata

EXIF and PDF/Office properties hold authors, paths, software versions, timestamps, and embedded objects.

### Cloud Storage

S3/GCS/Azure may disable anonymous listing yet allow object reads, and metadata headers leak owner and project identifiers. Pre-signed URLs often fail to bind an audience; check key scope and lifetime in the URL parameters.

## Key Vulnerabilities

### Differential Oracles

Compare owner, non-owner, and anonymous against one resource. Watch status, length, ETag, Last-Modified, and Cache-Control. HEAD versus GET shows header-only differences that still prove existence, and 304 against 200 reveals existence or state.

### CDN and Cache Keys

Identity-agnostic caches cause most of these leaks: keys that omit Authorization and tenant headers. Vary on user-agent or language without varying on auth is the same bug. A 206 partial response from a stale cache spills object fragments.

### Cross-Channel Mirroring

Hardening often differs across REST, GraphQL, WebSocket, and gRPC. SSR against CSR is another gap: the server-rendered page drops fields that the JSON API still returns.

## Triage Rubric

Rate Critical when secrets disclosed directly give broad privileged control and you have safely validated that they work. High covers highly sensitive or cross-tenant data, or credentials, with serious access demonstrated. Medium is unauthorized reach into a limited set of genuinely restricted data, or a fully validated chain from disclosure to a concrete security consequence. Low is limited unauthorized disclosure of modest sensitivity with no serious direct consequence. Informational or no report covers public or intended client data, generic headers, internal names or private addresses, versions without a reachable exploit, and source maps or diagnostics that give up no secrets and no restricted source.

Confidentiality is not Low merely because the information helps reconnaissance. CVSS C:L means actual access to restricted information. When a path, hostname, version, source map, schema, or debug value only hints at a second vulnerability, validate the whole chain and score the demonstrated outcome, or keep C:N and leave the report unwritten.

## Exploitation Chains

### Credential Extraction

DVCS and config dumps hand over DB, SMTP, JWT, and cloud secrets. Keys then open the cloud control plane.

### Version to CVE

Pin versions from headers, errors, and bundles, map them to known CVEs, confirm reachability, then run the smallest proof against the disclosed component.

### Path Disclosure to LFI

Stack traces and templates map the filesystem; paths from there reach config or keys through LFI/traversal.

### Schema to Auth Bypass

A schema gives up hidden fields and endpoints. Send requests using them and confirm authorization is missing.

## Testing Methodology

Map every channel: web, API, GraphQL, WebSocket, gRPC, mobile, background jobs, exports, and CDN. Build a diff harness that compares owner, non-owner, and anonymous on status, body length, ETag, and headers. Trigger controlled failures with wrong types, boundary values, absent parameters, and alternative content types. Enumerate artifacts: DVCS folders, backups, config endpoints, source maps, client bundles, API docs. Correlate to impact: versions to CVE, paths to LFI/RCE, keys to cloud access, schemas to auth bypass.

## Validation

Provide raw evidence (headers, body, artifact) and name exactly what data it exposes. Establish intent by checking docs and UX, then classify against the rubric. Attempt the smallest reversible exploitation, or lay out a concrete step-by-step chain. Show reproducibility with the minimal request set. Bound scope (user, tenant, environment) and sensitivity. Tie every non-None CVSS impact metric to evidence of actual restricted disclosure, modification, or service interruption.

## False Positives

Documentation that is public on purpose, or non-sensitive metadata with no exploitation path, is not a finding. Neither are generic errors with nothing actionable, redacted fields that leave differential oracles unchanged, version banners with no vulnerable surface and no chain, or details only the owner can see that never cross an identity or tenant boundary.

## Impact

Exact versions and paths bring RCE/LFI/SSRF faster. Exposed credentials or secrets give an outsider persistent compromise. Cross-tenant data leaves through exports, caches, or loosely scoped signed URLs. Privacy and regulatory exposure follows, along with leaked business intelligence.

## Pro Tips

Artifacts (DVCS, backups, maps) pay off sooner than payloads, so chase them first. Normalize responses and diff by digest when comparing roles. Source maps and client data JSON carry internal IDs and flags. Check caches and CDNs for keys that ignore identity, and confirm Vary covers Authorization and tenant. Read introspection and reflection results as configuration findings for GraphQL and gRPC. Observability endpoints are noisy but generous when misconfigured; mine them last. Chain to a concrete risk quickly, then stop, keeping proof minimal and reversible.

## Summary

Disclosure amplifies whatever else is present. Convert a leak into a precise minimal exploit, or describe the architectural risk in plain terms.
