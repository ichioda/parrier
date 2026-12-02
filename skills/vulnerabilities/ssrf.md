---
name: ssrf
description: SSRF testing aimed at cloud metadata, discovery of internal services, and smuggling through protocols
---

# SSRF

Server-side request forgery makes the target issue requests you cannot, from a
network position you cannot occupy. The payoff concentrates in four places: cloud
metadata, service meshes, Kubernetes, and protocol abuse.
One well-placed fetch returns credentials, opens a lateral path, and sometimes
finishes as code execution.

## Where It Applies

Find every path where a user value decides the connection target:

**Scope**
- Outbound HTTP/HTTPS fetchers: proxies, link previewers, importers, webhook testers
- Non-HTTP schemes behind URL handlers: gopher, dict, file, ftp, smb wrappers
- Hops from one service to the next through gateways and sidecars (envoy/nginx)
- Cloud and platform metadata, instance services, control planes

**Direct URL parameters**
- `url=`, `link=`, `fetch=`, `src=`, `webhook=`, `avatar=`, `image=`

**Indirect sources**
- Open Graph and link previews, PDF/image renderers
- Server-side analytics (Referer tracking), import/export jobs
- Webhook and callback verifiers

**Services that translate protocols**
- PDF rendering via wkhtmltopdf or headless Chrome, image pipelines
- Document parsers, SSO validators, expanders for archive formats

**Less obvious**
- GraphQL resolvers that fetch a URL you supply
- Background crawlers, repository and package managers (git, npm, pip)
- Calendar (ICS) fetchers

## High-Value Targets

### AWS

IMDSv1 answers a plain GET at `http://169.254.169.254/latest/meta-data/`;
`/iam/security-credentials/{role}` and `/user-data` are the leaves. IMDSv2 refuses
that: you need a token from PUT `/latest/api/token` carrying
`X-aws-ec2-metadata-token-ttl-seconds`, and then `X-aws-ec2-metadata-token` on
every later GET. When the sink cannot set headers or pick a method, hunt for an
intermediary that can.

ECS and EKS hand out task credentials at
`http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`.

### GCP

`http://metadata.google.internal/computeMetadata/v1/` is the base and demands
`Metadata-Flavor: Google`. The leaf worth having is
`/instance/service-accounts/default/token`.

### Azure

Query `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with
`Metadata: true`. MSI tokens come from `/metadata/identity/oauth2/token`.

### Kubernetes

Kubelet listens on 10250 (authenticated) and 10255 (deprecated, read-only); probe
`/pods`, `/metrics`, the exec and attach endpoints. The API server sits at
`https://kubernetes.default.svc/` and usually wants a service account token, which
an SSRF forwarding headers or cookies may inherit. For discovery, try cluster DNS
names (`svc.cluster.local`) and the default services: kube-dns, metrics-server.

### Internal Services

Docker's API answers at `http://localhost:2375/v1.24/containers/json`; the no-TLS
variants usually stay internal-only. Redis/Memcached answer on
`dict://localhost:11211/stat` or gopher payloads to Redis on 6379.
Elasticsearch/OpenSearch list indices at `http://localhost:9200/_cat/indices`.
Admin surfaces too: RabbitMQ, Kafka REST, Celery/Flower, Jenkins crumb APIs. Where
the app routes to PHP-FPM, `gopher://localhost:9000/` takes hand-built FastCGI
records for file write or exec.

## Core Flaws

### Protocol Exploitation

**Gopher**
- Speak raw text protocols end to end: Redis, SMTP, IMAP, HTTP, FCGI
- Built for multi-line payloads, cron scheduling through Redis, and hand-assembled FastCGI requests

**File and wrappers**
- `file:///etc/passwd` and `file:///proc/self/environ` work wherever the library ships file handlers
- `jar:`, `netdoc:`, `smb://`, plus the language-specific wrappers (`php://`, `expect://`) when they are enabled

### Address Variants

Filters enumerate a handful of literals, so vary the literal. Loopback has many
spellings: `127.0.0.1`, `127.1`, `2130706433`, `0x7f000001`, `::1`,
`[::ffff:127.0.0.1]`. Internal ranges are 10/8, 172.16/12, 192.168/16, and
link-local 169.254/16. Try IPv6-mapped forms and notation that mixes the styles
above.

### URL Confusion

Confuse the string the validator reads. Userinfo and fragments do it
(`http://internal@attacker/`, `http://attacker#@internal/`), as do scheme-less and
relative forms the server completes itself (`//169.254.169.254/`). Trailing dots and
case (`internal.` vs `INTERNAL`) and Unicode dot lookalikes work on the same principle.

### Redirect Abuse

A 302 from a host you own lands on the internal one when the allowlist is consulted
only before the redirect. Bring multi-hop chains and protocol switches
(http→file/gopher via custom clients) to the same test.

### Header and Method Control

Some sinks reflect input into the request line or headers, CRLF included. Get arbitrary headers or methods through, and IMDSv2, GCP, and Azure
all come into reach at once.

## Workarounds

**Address encoding.** Spell the same IP differently: decimal, hex, octal, IPv6
variants, IPv4-mapped IPv6, mixed notation.

**DNS rebinding.** Answer once with an allowed IP, then answer again with the
internal target. Short-TTL records from a zone you control make that reliable.

**URL parser differentials.** The allowlist checker and the fetcher are usually two
parsers; exploit their disagreements over scheme, host, port, and path handling.

**Redirect chains.** Let the first URL pass the allowlist and put the internal target
at the end of the redirect. Protocol downgrade or upgrade along the way often helps.

## Blind SSRF

No response body comes back, so build a channel you can observe. Confirm egress
with OAST (DNS/HTTP). `interactsh-client -v` (running
  in the sandbox) hands you a unique `*.oast.fun` domain; put it in the
  URL parameter and watch interactsh stdout for the inbound DNS/HTTP hit.
  Every invocation yields a fresh domain: restart between payloads when
  you need hits tied to one specific request.

Read reachability out of side effects: timing, response size, TLS errors, ETag
differences. Ports fall to binary-search on timeouts; short timeouts give the cleanest diffs.

## Chains

Cloud first: metadata credentials to cloud API access, for bucket listing and secret
reads. Execution second: Redis, FCGI, or
Docker, then file write or command execution, then a shell. Kubernetes third: kubelet
or API server, pod list and logs, token or secret discovery, lateral movement.

## Workflow

Inventory first: every user-influenced URL, host, or path across web, mobile, API, and
background jobs. Then stand up a quiet oracle from OAST DNS/HTTP callbacks.

Walk the address space next: loopback, RFC1918, link-local, IPv6, hostnames. Vary the
protocol where the library allows it (gopher, file, dict), compare how frameworks,
CDNs, and language libraries parse the same value, and chase redirects through one
hop, several hops, then protocol switches.

Then ask how much of the request you control. Headers and the HTTP method decide
whether metadata services are reachable at all. Spend that control on targets
worth having: metadata, kubelet, Redis, FastCGI, Docker, Vault, internal admin panels.

## Proving It

Evidence has to show the server, not you, on the wire: an OAST interaction, or a
response difference that only exists from inside the network. Then reach something not
public (metadata, internal admin, service ports) and show it from the vulnerable
service.

Keep it minimal: a short-lived token or a harmless internal read. Make it repeat, and
record which parameters control scheme, host, headers, method, and redirect behaviour.

## Not a Finding

A fetch that never left the client is not a server-side request. Strict allowlists
pinned at the DNS layer, with no redirect following, close the hole. Simulators return
canned responses with no egress behind them, and uniform errors across every target
and protocol usually mean egress is blocked in both directions.

One trap deserves its own line. An OAST callback whose source IP is your own machine
came from a browser or a client-side fetch, not from the backend.

## Consequences

Cloud credentials come with the control plane and its APIs. Internal control panels
and data stores that were never public follow, then movement into Kubernetes, service
meshes, and CI/CD pipelines. Execution closes it out: protocol abuse (FCGI, Redis),
Docker daemon access, or a scriptable admin interface.

## Field Notes

1. OAST callbacks first, internal addressing and protocols after
2. Filters routinely miss IPv6 and mixed-notation addresses
3. Behaviour shifts between libraries and jobs (curl, Java HttpClient, Node, Go); note which one you hit
4. Own both ends of a redirect: the allowlisted host and the hop after it
5. Metadata wants particular headers and methods; find out whether your sink sets them or an intermediary does
6. Small payloads with tight timeouts map ports with the least noise
7. On a masked response, length, ETag, status, and the shape of the TLS error tell you whether you arrived
8. Convert to durable impact fast with short-lived tokens or a harmless internal read, then stop

## Closing

Any feature that fetches remote content for a user is a potential tunnel into
internal networks and control planes. Pin scheme, host, port, and headers
explicitly, or expect an attacker to route through them.
