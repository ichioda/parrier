---
name: infrastructure-lifecycle
description: Discovery and security analysis of abandoned or ownership-drifted infrastructure still trusted by software, firmware, DNS, mail, update systems, packages, scripts, telemetry, and deployed agents
---

# Infrastructure Lifecycle Trust

Use this skill when a product, application, device, image, or organization keeps
depending on an external name or provider resource whose ownership can lapse, be
deleted, change hands, or drift outside the intended organization.

Subdomain takeover covers only part of the ground. The weak asset might be a
retired update bucket, JavaScript served from an abandoned domain, mail aimed at
an expired MX domain, a query to a reassigned WHOIS/RDAP server, an install from
a package namespace nobody registered, or a beacon to a telemetry/control
endpoint compiled into the build. One question sits underneath all of them: did
ownership hold for the entire lifetime of every consumer that trusts the thing?

## Trust-Consumer Graph

Model each dependency:

```text
consumer/version/deployment
  -> embedded logical name or URL
  -> DNS/provider/package resolution chain
  -> current owner/controller
  -> content/protocol accepted
  -> privilege and trigger in the consumer
```

Record these separately:

- where the reference sits: source, binary, firmware, image layer, config, database, IaC, documentation, update metadata
- the versions that shipped, and whether anyone still runs that consumer
- what kind of endpoint it is, the resolution path, the TLS/signature/authentication checks in force, and the order of fallbacks
- today's owner of the registration/provider resource, and the owner before that
- the trigger behind the request, its frequency, the payload or data leaving the host, and how the reply gets read
- privilege held by the consumer, whether browser origin, installer/root, CI runner, mail receiver, parser, agent, or telemetry process
- ownership of decommissioning, the renewal and update process, and whether monitoring watches over it

A domain or bucket that resolves today answers half of it. The other half is a
live in-scope consumer that still trusts it, plus what that consumer will accept.

## Control and Claimability Levels

Keep these apart instead of collapsing them into one claim:

| Level | Evidence |
|---|---|
| Indicator | NXDOMAIN, lapsed registration, provider tombstone, a package/resource that does not exist |
| Authoritative availability | The registrar/provider/package authority itself confirms that this exact name or resource can be acquired or bound |
| Acquisition/control | The authorized tester holds the registrable domain, resource, namespace, or provider binding |
| Protocol identity | The required DNS, custom-host binding, TLS certificate, authentication, or protocol handshake actually completes |
| Consumer acceptance | A live consumer inside scope reaches the controlled endpoint and behaves according to the response semantics it gets |

Write down the strongest level actually proved, per consumer. Before acquiring
anything or binding a provider resource, work out whether control would start
receiving third-party traffic that already exists, then follow the Passive Sensor
and Sinkhole plan below.

## High-Value Dependency Classes

### Update and Code Distribution

- update URLs and manifests for firmware and software, package indexes, installers, drivers, VM/container images
- CDN or object-storage buckets serving binaries, scripts, templates, rules, signatures, or configuration
- browser JavaScript/CSS imports, plus the auto-update channels used by desktop and mobile clients
- bootstrap and installation scripts, and the CI, devcontainer, and build pipelines around them
- update channels for model/agent skills, plugins, prompts, MCP servers, and tool definitions

State which integrity control applies: signature, hash, certificate, pinning,
version/rollback handling, content-type enforcement. TLS names whoever holds the
domain at request time. It says nothing about continuity with the original
publisher.

### Naming and Package Resolution

- unregistered public/private package names, scoped package against executable alias, plugin/module/template namespaces
- resolution order across `PATH`, autoload, search path, registry, cache, mirror, and remote fallback
- provider-generated hostnames or globally unique resource names released when deleted
- legacy aliases surviving in manifests, lockfiles, scripts, or already-installed products

Publishing or registering candidate names just to watch what happens is off
limits without explicit authorization and a containment plan. Establish how the
consumer resolves names first.

"Missing" from a registry is not "claimable". Naming-similarity rules,
reservation, security holds, disputes, and unpublishing can each block a name
that answers `404`, so ownership and registry policy are two separate questions.
Load `npx_confusion` once a missing executable leads the consumer to treat it as
an npm package spec. Every other ecosystem gets modelled on its own terms; npm's
resolution order does not transfer.

### Mail and Identity

- expired organizational, supplier, recovery, notification, or former-employee domains
- MX targets and catch-all aliases still written into applications, address books, SSO, password recovery, certificates, or vendor accounts
- OAuth redirect/logout URIs, SAML endpoints, webhook callbacks, CORS/CSP allowlists, and trusted-origin lists still aimed at retired hosts
- tenant verification keyed on domain names, plus support/administrative identity flows built the same way

Separate two capabilities that differ sharply: receiving a message the tester
created, and intercepting genuine correspondence. Unrelated mail stays unopened,
and secrets or credentials found in mail stay unused.

### Telemetry, Control, and Protocol Infrastructure

- endpoints for crash reporting, analytics, licensing, activation, NTP/DNS, support, and health checks
- agent/controller, webshell/C2, webhook, exfiltration, or callback domains hardcoded into deployed systems
- retired WHOIS/RDAP endpoints, certificate validation services, keyservers, mirrors, proxies, and service-discovery dependencies still hardcoded
- management domains (local or remote) inside appliances, mobile apps, extensions, and container images

Unexpected inbound traffic may be sensitive. Receiving it passively grants no
permission to interact, issue commands, use credentials, or reach past what the
approved sensor exists for.

## Discovery

### Source, Image, and Firmware Corpus

Harvest hostnames, URLs, email domains, bucket names, package names, registry
endpoints, and certificate subjects from:

- exposed source and build artifacts, release assets, SBOMs
- container/VM layers, deleted-file history included
- firmware rootfs, string/resource tables, scripts, configs, sample files, and updater code
- JavaScript/mobile/desktop bundles, extensions, templates, and docs
- logs and packet captures taken during controlled normal operation

Stage the work rather than reaching for one giant regex:

```bash
# URLs and email addresses
rg -n -i 'https?://|wss?://|s3[.-]|blob\.core\.|[A-Z0-9._%+-]+@[A-Z0-9.-]+' extracted/

# Then query format-aware config keys, DNS/MX data, certificate metadata,
# package manifests, and binary strings for bare hostnames/namespaces.
```

Sort the bare-hostname candidates for false positives out of prose, source maps,
tests, and generated data. Collapse content-addressed layers and repeated vendor
boilerplate so prevalence stays honest. Each candidate keeps the file it came
from, the artifact hash, the version, and its surrounding context.

### Ownership and Resolution History

- Query A/AAAA/CNAME/NS/MX/TXT/CAA and keep every chain whole.
- Check authoritative sources for the registrar/provider resource state as it stands, custom-domain binding and reservation rules included.
- Reconstruct ownership drift from historical DNS, CT, WHOIS/RDAP, package metadata, source history, and release timelines.
- Watch for wildcard/catch-all answers, parked domains, provider tombstones, and recycled cloud IPs imitating availability.
- Diff vulnerable and current builds: deleted reference, swapped reference, or cryptographic hardening. Include CAA, DNSSEC/DANE where they apply, certificate issuance and custom-host requirements, pinning, embedded trust stores, and any independent content signature.

An HTTP `404`, an NXDOMAIN, or a "NoSuchBucket" reply settles nothing by itself.
Providers hold names back, insist on ownership verification, or answer private and
public resources in exactly the same way.

### Live Consumer Confirmation

Inside scope, watch a controlled consumer through:

- offline code/dataflow tracking, from trigger to the code consuming request and response
- DNS/HTTP proxy logs inside a lab
- a packet capture or process/network trace captured during ordinary test operation
- a canary endpoint the tester owns, wired in through a supported setting
- sensor/sinkhole telemetry already authorized for reading

Note the request method and protocol, SNI/Host, headers, authentication, body
sensitivity, retry cadence, TLS verification, and what becomes of the response
once parsed or executed.

## Security Analysis

Ask these in order:

1. Can an unrelated party genuinely take ownership/control?
2. Would a deployed, in-scope consumer still resolve or contact it?
3. Which authenticity/integrity checks outlive an endpoint takeover?
4. What fields, content, or protocol messages can the endpoint holder shape?
5. With what identity and privilege does the consumer process them?
6. Is the trigger automatic, scheduled, admin-driven, user-driven, or update-only?
7. Which versions stay exposed, and how big is that population?
8. Which claimability level is proven, and would acquisition still add anything?
9. Could acquisition bring out-of-scope traffic or data with it?
10. How many distinct consumers does the name serve, each needing its own semantics and impact analysis?

The patterns that weigh most:

- unsigned or weakly signed update/package content processed under system/administrator privilege
- JavaScript executing from a trusted web origin or a CSP allowlist
- mail, recovery, or identity messages landing at a domain somebody re-registered
- secrets or device metadata pushed automatically toward a reassigned endpoint
- control/telemetry responses parsed as commands, config, templates, or executable content
- CA/domain verification, service discovery, or protocol logic whose behavior hinges on external ownership someone else controls

## Passive Sensor and Sinkhole Handling

A domain or provider resource that will receive real third-party traffic is a
data-handling activity of its own, not ordinary proof-of-concept hosting. Settle
the following before switching it on:

- written authorization, plus a named legal/privacy owner
- the protocols accepted and a policy of non-interaction
- data minimization, encryption, access control, retention, deletion, and redaction
- how credentials, personal data, malware, or out-of-scope victims will be handled
- notification/escalation paths and coordination with the provider/registrar
- a firm ban on commands, authentication attempts, payload delivery, and use of secrets that arrive

Prefer aggregate metadata, or a canary unique to the tester. Deliberately
exposing a genuinely vulnerable product to harvest opportunistic exploitation
needs separate deployment authorization and a containment review.

## Relationship to Other Skills

- `subdomain_takeover` covers dangling DNS records and custom-domain provider bindings. Plain expiration and re-registration of a registrable domain, an MX identity, or an embedded software endpoint stays here.
- `agentic_system_security` applies only where the endpoint supplies or governs AI skills, plugins, MCP/model adapters, tool definitions, or effective agent authority.
- `semantic_confusion` applies only where a security decision and a privileged consumer see different endpoint/package/alias representations or resolution results. Temporal ownership drift alone does not need it.

## Validation Deliverable

The write-up covers:

1. the artifact, version, and deployment of the consumer, plus the location of the reference
2. proof of present ownership, alongside the full resolution path through DNS, provider, and package layers
3. a timeline covering earlier ownership and decommissioning
4. which response semantics the consumer accepts, and what triggers the request (seen live, or confirmed in source)
5. the behavior of TLS, signatures, hashes, and authentication
6. the privilege level the consumer runs at, who is impacted, and any configuration prerequisites
7. evidence of control (or of a canary) wherever authorization permits
8. the highest claimability level reached, with confidence levels for the live-consumer and prevalence findings
9. authorization covering sensor/data handling where acquisition could receive live traffic
10. impact analysed per consumer type (mail, identity, update, telemetry, code, control)
11. remediation for the endpoint, and for every consumer that still relies on it

## Common False Positives

- A name that cannot be registered or bound, whatever its NXDOMAIN or provider tombstone suggests.
- A URL hardcoded in dead code, examples, tests, or a version that never shipped.
- Traffic reaching a vendor wildcard/catch-all while one specific resource appears absent.
- Independent signing on update content, where the reassigned endpoint cannot mint an artifact the consumer accepts. Forged code usually dies there, but metadata exposure, suppressed updates, unsigned manifest fields, and rollback/version behavior still warrant analysis.
- An expired domain mentioned only in documentation, absent from authentication, mail, software, and deployed configuration.
- An unregistered package name whose consumer pins a private registry with no public fallback, routes that scope through `.npmrc`, or already satisfies the command from a local binary.
- A name left unregistered while registry policy, reservation state, a dispute, or unpublish rules block the contested registration.
- Inbound sensor traffic with no link to an in-scope consumer or version.

## Summary

External names stay security dependencies for years. Trace every consumer to
whoever controls it now, prove that shipped software still trusts the endpoint,
weigh the authenticity checks against the privilege doing the processing, and keep
ownership managed for as long as any supported or abandoned client can still call
home.
