---
name: asset-discovery
description: Passive asset and attack-surface discovery through certificate transparency, TLS SAN pivoting, passive DNS, and ASN/IP enumeration to reach hosts beyond subdomain brute force
---

# Asset Discovery

Most engagements start from something thin: one domain, or an org name. The
genuine attack surface runs much wider, holding forgotten hosts, staging and
internal-named services, acquisitions, and infrastructure no wordlist will ever
list. The work is to build a broad, deduplicated inventory out of passive
intelligence (certificate transparency, TLS certificate metadata, passive DNS,
ASN/IP data), then cut it down to a probed, classified surface. Coverage and
pivoting matter equally, because each certificate, DNS record, and IP is a lead
toward more assets.

Use this skill only when every subdomain and related asset of the target sits
inside scope. Broad discovery pulls in hosts well beyond the seed.

## Attack Surface

- Hosts that show up in issued certificates (CT logs) and nowhere in DNS brute force
- Internal, staging, and pre-prod hostnames exposed by certificate SAN lists
- Sibling and acquisition domains tied to the seed through shared certificates, ASNs, or IP ranges
- Wildcard and short-lived certs that leak naming conventions (`*.internal.example.com`, `k8s-*`, `argocd.*`)
- ASN-owned IP ranges carrying services with no DNS name attached
- Several apps sharing one IP behind different virtual hosts
- Non-HTTP services on discovered hosts (databases, brokers, admin ports)

## High-Value Sources

### Certificate Transparency (CT)

Nearly every publicly-trusted certificate ever issued sits in a CT log. Query by
domain (which matches SAN/CN) and by organization name.

- **crt.sh** costs nothing and needs no key:
  - Domain plus subdomains: `curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u`
  - Organization: `https://crt.sh/?O=Example+Inc&output=json`
- **Censys / Shodan / Fofa** (API keys) let you search certs by
  `parsed.names`, `parsed.subject.organization`, or a specific
  `fingerprint_sha256`, then pivot onto every host presenting that certificate.
- Check more than one index (`certspotter`, Google CT, `chaos`); no single log
  holds everything.
- **Wildcards** (`*.corp.example.com`) give away an internal naming scheme even
  when individual hosts resolve only inside a private network. Use them to seed
  targeted guesses (`grafana.corp`, `ci.corp`, `vault.corp`).

### TLS Certificate SAN/CN

- **SAN expansion**: one certificate commonly lists many hostnames (marketing +
  api + admin + internal). Harvest every SAN, not only the name you asked about.
- **Shared-cert pivot**: one certificate fingerprint serving several IPs ties
  otherwise unrelated assets to a single owner.
- **Issuer/org pivot**: certificates sharing `subject.organization` or
  `organizationalUnit` usually belong to the same target.
- **Active read** catches names that never reached public CT: `echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'`
- **Internal leak signal**: a public cert carrying SANs like `localhost`,
  `*.internal`, `*.svc.cluster.local`, `*.local`, or RFC1918-style names exposes
  internal naming, and sometimes internal services fronted publicly.

### Passive DNS

- Forward-resolve every name (A/AAAA/CNAME) and keep the CNAME chains whole; they
  name third-party providers and CDNs.
- **Reverse DNS (PTR)** against discovered IPs turns up co-located hostnames.
- **Historical/passive DNS** (SecurityTrails, VirusTotal, `chaos`, passivedns
  providers) recovers names that no longer resolve but may still front live
  infrastructure.

### ASN & IP Ranges

- Trace a known IP to its ASN and netblock with `whois -h whois.cymru.com " -v <IP>"` or a BGP/ASN lookup.
- Where the org runs its own ASN, enumerate every announced prefix and treat the whole set as candidate assets.
- A cloud-hosted target's IP belongs to the provider, not the org, so pivot through cert/vhost rather than netblock.

## Recommended Tooling

All of the following are in the sandbox already, and all emit JSON that pipelines cleanly:

- **`subfinder`** aggregates passive subdomains from many sources, CT among them: `subfinder -d example.com -all -recursive -silent -oJ -o subs.jsonl`
- **`httpx`** probes live hosts and grabs certs/SANs in one pass: `httpx -l hosts.txt -tls-grab -json` (see methodology).
- **`naabu`** sweeps ports for non-HTTP services: `naabu -list hosts.txt -top-ports 100 -verify -silent`
- **`curl` + `jq`** query **crt.sh** for CT directly (no key needed), plus other index APIs.
- **`openssl s_client`** reads a live host's certificate and pulls out SANs/CN.
- **`dig`** / **`nslookup`** resolve in both directions (PTR included) and follow CNAME chains.
- **`whois`** handles ASN/netblock lookups (e.g. `whois -h whois.cymru.com`).

Combine sources: CT plus passive DNS plus `subfinder` beats any one alone. A
missing tool gets installed into the sandbox at runtime.

## Key Techniques

### Iterative Seed Expansion

Treat every new name, PTR answer, CNAME target, and cert SAN as a fresh seed.
Cycle CT → SAN extraction → passive DNS → ASN/range expansion until the asset set
stops growing.

### Cert-Fingerprint Pivoting

Search Censys/Shodan by a certificate's `fingerprint_sha256` and you find every
other host presenting it. No other link attaches acquisitions and shadow
infrastructure to the target as firmly.

### Naming-Convention Inference

Wildcard SANs and observed hostnames lay out the org's naming scheme. Generate
targeted candidates from it (`<service>.<env>.example.com`) rather than
brute-forcing blind.

### IP-First Discovery

For ASN-owned ranges, sweep IPs directly with `naabu`/`httpx` and read the
certificates served (`httpx -tls-grab`, or `openssl s_client`). That finds
services holding no DNS name at all.

### Origin IP Discovery (CDN/WAF Bypass)

When the live host sits behind a CDN/WAF (Cloudflare/Akamai/Fastly headers,
`httpx -cdn` flag), the real backend becomes a second attack surface: directly
reachable, and often unfiltered.

- **Historical DNS**: CT logs and passive DNS still hold the pre-CDN A records
  (crt.sh entries, SecurityTrails-class history, archived DNS datasets). Origins
  seldom move.
- **Certificate SANs on the ASN**: sweep the org's IP ranges with
  `httpx -tls-grab`; an origin serving a certificate with the site's hostname
  among its SANs identifies itself.
- **Favicon/content hashing**: an `httpx -favicon` hash matched across bare IPs
  finds the same app with no DNS name involved.
- **Mail/infrastructure tells**: MX and mail-flow records often point at the
  subnet the web origin occupies. Among discovered SANs, watch for `origin.`,
  `srv.`, `backend.`, `direct.` naming.
- **Leaked origin refs**: headers (`X-Origin`, upstream IPs inside
  `Via`/`X-Forwarded-For`), error pages, and exposed source or JS bundles naming
  internal hosts.
- **Validation**: `curl --resolve target.example:443:<candidate-ip> https://target.example/ -I`. An origin answering the production hostname (same cert/body) confirms itself. Hits on the origin then feed `ssrf`-class bypass testing while dodging the WAF entirely. Record the CDN-fronted and origin-fronted surfaces as separate entries.

## Advanced Techniques

Harvest SANs actively across whole ranges (`httpx -tls-grab`, or `openssl s_client`) and internal hostnames appear that never reached public CT. Hash favicons and responses (`httpx -favicon`, hash pivots in Shodan) to cluster one app across unrelated hostnames. Probe a single IP with several `Host:` values and co-located apps behind that address unmask themselves. Diff CT and DNS history over time and recently issued certs and newly appearing hosts stand out, which is strong signal for fresh or misconfigured deployments.

## Negative Controls: Status Codes, Wildcards, Resolvers

Any "found" asset and any "exposed" path needs a control proving the server is
not simply answering everything.

- **Random-path control (HTTP).** Request a random high-entropy path on the same
  host, `/a7f3c9e1b2d4f6a8` say. A 200 carrying the SPA shell, the marketing page,
  or the same body hash as your candidate means a catch-all is in place, so the
  200 proves nothing. Compare body hash, title, and length against the control;
  status on its own is worthless.
- **Random-subdomain control (DNS).** Resolve `<24-hex>.example.com` through the
  same path discovery uses. A hit (usually from `*.example.com` or a provider
  wildcard) means every brute-force candidate "resolves" and the list carries no
  signal. Drop entries that behave like the control, keep the ones answering
  differently, and note which control you used.
- **Multiple resolvers for CDN/anycast.** Ask the seed's authoritative NS and at
  least two public resolvers (`dig +short @8.8.8.8`, `@1.1.1.1`). Answers that
  differ per resolver point at CDN/geo/anycast distribution, not a moving origin:
  never declare a stale record, a takeover, or a single origin IP from one
  resolver's answer. A CNAME aimed at a CDN hostname names the provider; it is not
  target infrastructure.
- **An edge returning 502/503 says nothing about a live backend.** The gateway
  took the request; the origin then failed or refused it. That proves neither
  existence plus exploitability, nor absence.
- **403 is a control, not existence.** WAF rules, IP allowlists, and bot
  protection return 403 for paths that may not exist at all. Record which layer
  answered (response headers, WAF page, cert), and do not enter it in the
  inventory as a discovered admin panel.
- **404 equivalence.** A 404 carrying the app shell, a custom error body, or the
  same length as a random path comes from a generic handler. Only a clearly
  different body, content-type, or length justifies "this path exists".

Put the control result next to each candidate in the inventory
(`wildcard: app-shell` / `wildcard: no`), so nobody downstream has to work out
again whether a hit was real.

## Consolidation & Probing

1. **Dedupe** names and IPs into one inventory, noting the source(s) behind each asset for confidence.
2. **Live probe** with `httpx`, capturing status/title/tech/server and cert SANs in one pass. Every grabbed SAN becomes a new seed:
   `httpx -l hosts.txt -sc -title -server -td -tls-grab -json -o assets.jsonl`
3. **Classify** each asset by function from title/tech/path signals: app, API, marketing, auth, CI/CD, observability, storage, admin, VCS, mail. Function beats product name as a grouping key.
4. **Port sweep** the interesting hosts with `naabu` for non-HTTP services (DBs, caches, brokers, mgmt ports).
5. **Prioritize** on exposure and value, then route each finding to the specialist skill matching its class:
   - Dashboards, debug, observability, or metadata leaks left exposed → `information_disclosure`
   - Admin/login panels guarded by default or weak credentials → `password_attacks`
   - Dangling DNS or unclaimed provider resources → `subdomain_takeover`
   - Cloud consoles and metadata surfaces → `aws` / `gcp` / `kubernetes`

## Testing Methodology

1. **Seed** - domains, org/legal names, known IPs, email domains, the code-host org
2. **Certificate transparency** - per seed domain and org name, pull every logged cert (crt.sh, Censys/Shodan)
3. **SAN/CN extraction** - read each Subject CN and SAN through `httpx -tls-grab` (or `openssl s_client`); each new name is a seed
4. **Passive DNS** - forward and reverse resolution with `dig`, including historical records
5. **ASN/IP mapping** - `whois` the netblock/ASN, expand every owned range, then sweep it for live hosts
6. **Active TLS pivot** - `httpx -tls-grab` at live IPs/ports, collecting SANs public CT never saw
7. **Consolidate & probe** - dedupe, probe with `httpx`, classify, hand off to specialists

## Validation

1. Each discovered asset has to resolve and serve content for real: a live `httpx` result, not a passive hit
2. Ties to the target come from matching cert org, a shared cert fingerprint, or DNS under a seed domain
3. Fold vhost aliases and CDN edges into distinct origins; otherwise the surface count lies
4. Keep the source behind each asset, so the result reproduces
5. Every probe result must differ from its wildcard/random-path control; when responses match, the surface answered and the asset did not

## False Positives

- Provider default names and CDN/edge hostnames no org owns
- Shared-hosting neighbours on one IP (vhost co-tenancy, not the target)
- Historical DNS entries pointing at infrastructure that has since been reassigned
- Names implied by a wildcard cert that resolve or serve nothing

## Impact

- Attack surface that grows to cover forgotten, staging, and internal-named hosts brute force never reports
- Misconfigured or unauthenticated services sitting behind leaked internal hostnames
- Shadow infrastructure, acquisitions, and sibling domains attributed back to the target
- One prioritized, classified inventory that every downstream specialist skill can consume

## Pro Tips

1. Loop the pipeline: each SAN, PTR, and CNAME target becomes a new seed until the set converges.
2. crt.sh is the cheapest high-yield source going (no key). Keys for Censys/Shodan add cert-fingerprint and vhost pivoting.
3. Grab certs from every live host with `httpx -tls-grab` (or `openssl s_client`); active SANs catch internal hostnames that never reached public CT.
4. The strongest leads are internal-looking SANs (`*.internal`, `*.svc.cluster.local`, staging names).
5. Naming conventions hide in wildcard SANs, so guess from them instead of brute-forcing blind.
6. Group by function, not product name, and the workflow carries over to any exposed service.
7. Keep JSON at every stage so tools chain cleanly (`subfinder` → `dig` → `httpx` → `naabu`).

## Summary

Looping passive discovery (CT plus TLS SAN pivoting plus passive DNS plus ASN/IP
mapping, repeated until convergence) finds the assets brute force misses, above
all internal-named and forgotten services leaked through certificates. Assemble
the inventory with `subfinder`, `httpx`, `naabu`, and CT/DNS/cert queries, probe
and classify it in a product-agnostic way, then hand each interesting asset to
the specialist skill covering its class.
