---
name: grpc
description: gRPC and grpc-web security testing — HTTP/2 endpoint discovery, reflection-based service enumeration, per-method authentication and authorization gaps, gateway/transcoding injection, plaintext services, error-detail leaks, and protocol-level abuse on API targets
triggers: "grpc, protobuf, grpcurl"
---

# gRPC Testing

gRPC stays invisible to ordinary web tooling. The wire format is protobuf over HTTP/2, frames are binary, and status codes ride in trailers. Defenders pay for that opacity: internal service meshes often publish gRPC endpoints with no per-method authentication, while REST-facing gateways (grpc-gateway, transcoding) expose the same service again as text an attacker can inject into. Treat each open gRPC port as an API whose gateway went missing.

`api_spec_testing` covers method hunting from a schema. After methods answer, look to `idor` and `broken_function_level_authorization` for the authorization classes.

## Attack Surface

- A plain gRPC listener on TCP `:50051`, sometimes 9090, or 443/8443 where ALPN advertises `h2`; prior-knowledge HTTP/2 on one side, TLS on the other
- Transcoded surfaces: grpc-web under `/grpc/` and `/_proto/`, plus grpc-gateway's REST-shaped routes (JSON accepted, protobuf returned)
- Server reflection, `grpc.reflection.v1alpha` and `v1`
- Well-known services: `grpc.health.v1.Health`, `grpc.channelz`, `grpc.reflection`
- Streaming shapes (server, client, bidi), deadlines, and the message-size ceiling

## Discovery

```bash
# Fingerprint a prior-knowledge endpoint (HTTP/2 without TLS)
curl --http2-prior-k -v http://target:50051/            # grpc-status/message trailers
nmap -Pn -p 50051,9090,443,8443 --script http2-* target

# Reflection — the single highest-value primitive when enabled
grpcurl -plaintext target:50051 list                     # all services
grpcurl -plaintext target:50051 list myapp.v1.UserService
grpcurl -plaintext target:50051 describe myapp.v1.UserService.GetUser
```

With reflection unavailable, find the API another way: proto files committed to the repo or packed into web bundles (`rg -l 'syntax\s*=\s*"proto3"'`), REST routes on the gateway (anything shaped like `/v1/users/1`), error strings that name a service, or the gateway reflecting them for you. Install `grpcurl` on demand with `go install`; inside the sandbox, python `grpcio` and `grpcio-reflection` do the same job.

## Key Vulnerabilities

### Reflection Enabled

`grpc.reflection.v1` on a port the internet can reach gives away every method and message. That internal API map costs nothing to collect. It is information disclosure by itself, and it enables everything else in this file.

### Missing / Stripped Authentication

- Admin deletes and user fetches that need no `authorization` metadata at all
- Auth that lives only at the gateway, so a direct connection to the gRPC port or a second listener walks straight past it
- Services meant to stay internal (`InternalUserService`, admin tooling) answering from outside
- No per-method check at all: one low-priv token can call every method. That is function-level authorization failure (pair `broken_function_level_authorization`)

### Object-Level Authorization (IDOR over gRPC)

Same REST bug, different encoding: object IDs in protobuf fields, sequential or UUID. Reflection hands you the names (`user_id`, `account_id`). Take a captured call and replay it with a second tenant's ID (pair `idor`).

### Gateway / Transcoding Injection

JSON goes in at grpc-gateway and transcoding layers; protobuf comes out. Four things to try:
- **Field-mask abuse**: `updateMask` paths that name fields the REST layer never meant to expose (`role`, `is_admin`). Mass assignment, applied through a mask.
- **Unknown-field confusion**: protobuf itself drops unknown fields without complaint, but the gateway may pass JSON keys along to a downstream consumer that does read them, changing behaviour there (pair `semantic_confusion`)
- **Query-param type juggling**: repeated parameters and numeric edge values (`0`, `-1`, huge) that map onto enum or int fields differently from the REST API's own rules
- **Enum/nested injection**: nested JSON that lands in a `google.protobuf.Struct` field turns into free-form server-side data

### Plaintext gRPC

If `grpcurl -plaintext` works in production, TLS is absent. Metadata, tokens included, travels in the clear. Report it, and capture it: anyone on-path can read the same bytes.

### Error and Detail Leaks

Status details, `grpc-message`, and `debug` error info carry SQL fragments, internal paths, stack frames, and proto definitions. `InvalidArgument` messages usually repeat the validator's view of the field, so errors double as schema enumeration (pair `information_disclosure`).

### Protocol-Level Abuse

- **HTTP/2 Rapid Reset** (CVE-2023-44487): pre-auth DoS against servers that have not patched. Fingerprint the version first, and never stress-test without explicit scope.
- **Message-size and streaming floods**: `max_receive_message_length` at its 4MB default (often raised in practice), plus decompression bombs
- **Deadline propagation abuse**: a method that keeps working after the client cancels, leaving background writes behind

## Testing Methodology

1. **Find listeners**: scan the gRPC ports, then probe with `curl --http2-prior-k` and `grpcurl` on plaintext and on TLS.
2. **Enumerate**: reflection if it answers; otherwise protos from source, gateway routes, and error leaks.
3. **Baseline a call**: make one legitimate call with your test credentials and record the metadata it requires.
4. **Strip auth**: replay without `authorization`, replay with an expired token or another user's, and call services marked admin.
5. **IDOR sweep**: two tenants, mutate object IDs method by method.
6. **Gateway layer**: repeat the same operations through the REST transcode path, using field masks and unknown fields.
7. **Read the errors**: treat each `InvalidArgument` or `NotFound` as schema intel and feed it back into step 5.

## Validation

1. Method-call transcript: request (service, method, metadata, JSON payload) and response, with `grpc.status = 0` and the data returned.
2. Authorization gap: the identical call under two identities, one allowed and one denied, both transcripts kept.
3. Gateway injection: the REST request, the field you mutated, and the change that persisted or came back, for example a `role` accepted through `updateMask`.
4. Plaintext: a metadata frame off the wire with a token inside it.

## False Positives

- Reflection disabled, which is ordinary hardening. No inventory means nothing to enumerate; not a finding.
- Auth enforced per method on the server, so gateway-bypass attempts fail against the direct port.
- Unknown fields dropped end-to-end, the protobuf default. Prove a real consumer reads them before claiming injection.
- Rapid Reset declared from a version string without a patch check. Confirm the patch level; fixes arrive in HTTP/2 library layers.
- Size-limit findings on internal-only listeners that were only reachable through the gateway. The gateway is the exposure; the limit is not.

## Impact

- Full API takeover: admin methods callable unauthenticated, data crossing tenants
- Mass assignment through field masks changing roles and permissions
- Token exposure over plaintext links
- Pre-auth DoS against frontends exposed to Rapid Reset

## Tooling

The sandbox already has `curl --http2-prior-k` and `nmap`, python with `grpcio`/`grpcio-reflection` via pip, and the proxy for gateway and REST paths. Ask for `grpcurl` (go install) when reflection or binary frames matter, `protoc` to craft messages with no reflection available, and `ghz` for load work under explicit scope. Humans tend to use Burp for HTTP/2; binary frames force the transcoded route or grpcurl.

## Summary

Find the listener. Enumerate through reflection, or through protos recovered from source. Then treat every method as an endpoint with no guard: drop the auth metadata, change object IDs, and push field masks through the REST gateway. Two-identity transcripts make the proof. Treat gRPC error text as free schema. Plaintext gRPC is both a finding and your capture point.
