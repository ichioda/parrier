---
name: websocket
description: WebSocket security testing — handshake and Origin enforcement, cross-site WebSocket hijacking, authentication and authorization across message frames, injection into WS-mediated state, and race/replay behavior in stateful WS APIs
triggers: "websocket, wss://, ws://, socket.io"
---

# WebSocket

Every WebSocket is a second channel into the same application, and it keeps state. Two failures account for most findings. The handshake authenticates once and nothing re-checks the frames that follow. And a browser will attach the victim's cookies to a cross-site WS connection, because no CORS gate stands in the way. Treat the upgrade as you would an HTTP endpoint, and treat the frame stream as an internal API that shipped without a gateway.

## Attack Surface

- The upgrade itself: `GET` with `Upgrade: websocket`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, and optionally `Sec-WebSocket-Protocol`. Plaintext `ws://` against `wss://`.
- Whether `Origin` gets validated during that upgrade.
- How credentials arrive. Cookies come along automatically; bearer tokens show up in the query string or in the first frame.
- Frame format: JSON-RPC, a homegrown `{"type": ..., "data": ...}` envelope, or raw binary.
- What the server pushes: state changes, other users' events, background job results.

## Key Vulnerabilities

### Cross-Site WebSocket Hijacking (CSWSH)

Cookie-authenticated handshake plus no `Origin` check equals CSWSH. Any page the victim loads can open the socket under the victim's session and then script it.

```bash
# Send a handshake with a hostile Origin — a 101 means it was accepted
curl -si --http1.1 \
  -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Origin: https://evil.example" \
  https://target.example/ws | head -5
```

Browser-side proof, with agent-browser serving a local page:

```js
const ws = new WebSocket("wss://target.example/ws");
ws.onopen = () => ws.send(JSON.stringify({type: "profile.get"}));
ws.onmessage = (e) => document.title = e.data.slice(0, 100); // victim data, attacker page
```

### Missing Handshake Authentication

Look for a 101 that arrives with no cookie and no token, then watch whether privileged frames still get answered. Set that against the HTTP API: an endpoint that demands auth there may have a WS twin that demands nothing.

### Per-Message Authorization Gaps

Identity comes from the handshake. Authorization does not, and every frame needs its own check.

- Object IDs inside frames (`{"action": "getOrder", "id": 1042}`) give you IDOR over WS. Replay a captured frame with another tenant's ID (pair `idor`).
- Privileged actions (`admin.*`, `user.delete`, `config.update`) answering on an ordinary user's connection (pair `broken_function_level_authorization`).
- Role checks that only exist in the client, as in "don't send admin messages unless you're an admin".

### Injection Through Message Frames

- Server side: a frame field reaching SQL, a template, a command, or a file path. Same sinks as HTTP injection, left unvalidated on the theory that "it's the internal protocol".
- Client side: pushed data rendered into another user's DOM, which is stored XSS delivered over WS (pair `xss`). Push payloads rarely get escaped.
- Downstream: a WS gateway forwarding frames verbatim into internal APIs.

### Race, Replay, and Protocol-State Abuse

- Two frames racing a check-then-act handler (`balance.check` → `withdraw`). Classic TOCTOU, now over a single socket (pair `race_conditions`).
- Sensitive frames replayed (payments, invites) with no nonce and no idempotency.
- Sequence skipping: a challenge → response → grant flow where you can jump straight to `grant`.
- State confusion: the token is revoked mid-connection and the socket keeps working.

### Transport Weaknesses

- `ws://` in production puts everything on the wire in cleartext.
- A token in the handshake query string (`wss://host/ws?token=...`) lands in proxy logs, server logs, and Referer-like surfaces.

## Testing Methodology

1. **Find the sockets**: grep JS for `new WebSocket(...)`, then probe `/ws`, `/socket.io/`, `/graphql` (subscriptions), SockJS and SignalR endpoints, plus whatever upgrade requests the proxy already recorded.
2. **Record a baseline session**: log in normally and keep both the handshake and a message transcript from the proxy.
3. **Handshake probes**: hostile `Origin`, absent `Origin`, no cookies, and a second connection reusing the same token.
4. **Message fuzzing**: replay captured frames with altered IDs, roles, sequence numbers, and extra fields. Push privileged frames through a low-priv connection.
5. **Cross-identity test**: two accounts, two sockets, and the A connection asking for B's objects.
6. **Race**: send the TOCTOU pair as parallel frames, from one connection or several.

## Validation

1. A replay client (Python `websockets` or equivalent) plus the captured frames. The PoC is a transcript, not a screenshot.
2. CSWSH: the 101 returned for a hostile `Origin`, and victim data leaving through the browser page.
3. Authorization gaps: the frame you sent, the server's acceptance of it, and the identity the connection carried.
4. Races: both orderings' outcomes (sequential rejected, parallel both succeeded) and any balance or state delta.

## False Positives

- `Origin` checked against an allowlist. Test subdomain wildcards before you clear it.
- Per-message auth genuinely enforced. A rejected privileged frame is a pass.
- `ws://` only on localhost or dev, or an endpoint that drops unauthenticated sockets on connect.
- A socket that carries no messages at all (metrics, health). Confirm before reporting.
- A token in the query string that is a short-lived one-time ticket. Hardening note, not a finding.

## Impact

- Account takeover through CSWSH, with an attacker page driving the victim's session
- Cross-tenant reads and privilege escalation from per-message authorization gaps
- Stored XSS arriving through server push
- Money and logic abuse by replaying or racing frames

## Tooling

Inside the sandbox you have the proxy, which records the WS upgrade and every frame, `agent-browser` for CSWSH proof pages and JS-driven tests, `nuclei` with its WebSocket templates, and Python once you `pip install websockets` for scripted clients. Burp's WebSocket interception is the human-world equivalent; the proxy transcript stands in for it.

## Summary

The upgrade is an HTTP endpoint: check Origin, cookies, tokens. The frames are an internal API with no gateway: check per-message authz, IDOR, injection, races. Write PoCs as replayable transcripts. Two identities and two sockets will surface most of these classes in minutes.
