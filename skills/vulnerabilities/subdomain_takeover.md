---
name: subdomain-takeover
description: Subdomain takeover testing — dangling DNS records and cloud resources that nobody has claimed
---

# Subdomain Takeover

Take over a resource nobody owns while DNS still points at it (CNAME/A/ALIAS/NS),
or abuse a provider configuration bound too loosely, and you can serve content
from a trusted subdomain. What follows scales with the trust placed in that name:
phishing on a legitimate origin, a cookie or CORS pivot, OAuth redirect abuse, or
CDN cache poisoning.

Scope note. Expired registrable domains, MX and recovery identity, update/control
endpoints, and long-lived software consumers belong to `infrastructure_lifecycle`.
Provider error fingerprints are leads, nothing more. Confirm present-day
claimability and any custom-domain ownership requirement against authoritative
provider behaviour or documentation before you write a finding.

## Where It Applies

- Dangling CNAME/A/ALIAS records aimed at third-party services (hosting, storage, serverless, CDN)
- Orphaned NS delegations (child zones whose nameservers were abandoned or expired)
- Decommissioned SaaS integrations (support, docs, marketing, forms) still referenced by CNAME
- CDN "alternate domain" mappings (CloudFront/Fastly/Azure CDN) with no ownership verification
- Storage and static-hosting endpoints (S3/Blob/GCS buckets, GitHub/GitLab Pages)

## Reconnaissance

### Enumeration Pipeline

Build the subdomain inventory first: certificate transparency (crt.sh APIs),
passive DNS feeds, internal asset lists, IaC/terraform outputs. Then resolve the
whole list with resolvers that handle IPv4 and IPv6, keeping three outcomes apart:
NXDOMAIN, SERVFAIL, and a provider-branded 4xx/5xx. Finally draw the record graph,
collapsing CNAME chains down to the external endpoint.

### DNS Indicators

Start with CNAMEs pointing at provider domains: `github.io`, `amazonaws.com`,
`cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `fastly.net`,
`vercel.app`, `netlify.app`, `herokudns.com`, `trafficmanager.net`,
`azureedge.net`, `akamaized.net`.

Orphaned NS is the highest-severity variant: a subzone delegated to nameservers on
a domain that has since expired or stopped hosting authoritative servers. Mail
offers a quieter signal, with MX still aimed at a third-party provider for a
decommissioned domain. Verification leftovers count too: TXT records such as
`asuid`, `_dnsauth`, `_github-pages-challenge` hint at a former external binding.

### HTTP Fingerprints

Unclaimed-resource messages, per service (examples):
- **GitHub Pages**: "There isn't a GitHub Pages site here."
- **Fastly**: "Fastly error: unknown domain"
- **Heroku**: "No such app" or "There's nothing here, yet."
- **S3 static site**: "NoSuchBucket" / "The specified bucket does not exist"
- **CloudFront**: 403/400 with "The request could not be satisfied"
- **Azure App Service**: default 404 for azurewebsites.net unless custom-domain verified
- **Shopify**: "Sorry, this shop is currently unavailable"

TLS carries its own tell: a certificate CN/SAN naming the provider's default host
instead of the custom subdomain.

## Core Flaws

### Claim the Third-Party Resource

Create the resource under the exact name required:
- Storage/hosting: an S3 bucket "sub.example.com" (website endpoint)
- Pages hosting: create the repo/site, then attach the custom domain
- Serverless/app hosting: create an app or site matching the target hostname

### CDN Alternate Domains

Attach the victim subdomain as an alternate domain on your own distribution where
the provider enforces no domain-ownership check. Upload a TLS certificate, or use
managed certificate issuance.

### NS Delegation Takeover

Where a child zone is delegated to nameservers under an expired domain, register
that domain and run authoritative NS yourself. Publish records from there, and
with them control every host under the delegated subzone.

### Mail Surface

If MX still points at a decommissioned provider, a takeover may let you receive
email for that subdomain.

## Advanced Techniques

### Blind and Cache Channels

Read CDN edge behaviour for 404/421 versus 403 differentials; those tell you
whether an alt name is partly configured. After a takeover, use cache keys to keep
malicious responses persisted.

### CT and TLS

Mine CT logs for unexpected certificate issuance against your subdomain. For a PoC,
issue a DV certificate after the takeover (within scope) so the evidence is
verifiable.

### OAuth and Trust Chains

A subdomain allowlisted as an OAuth redirect/callback, or present in
CSP/script-src, escalates a takeover to account takeover or script injection.

### Verification Gaps

Some providers bind a domain before the TXT check completes. Watch for race
windows too: re-claim resource names the moment the victim deletes them.

### Wildcards and Fallbacks

Wildcard CNAMEs to a provider expose an unbounded set of subdomains. Fallback
origins matter as well, because a CDN configured with several origins may emit
unknown-domain responses.

## Special Contexts

### Storage and Static

Bucket naming constraints on S3/GCS/Azure Blob static sites decide whether a bucket
can match the hostname at all. Website endpoints and API endpoints differ in both
claimability and fingerprints.

### Serverless and Hosting

GitHub/GitLab Pages, Netlify, Vercel, and Azure Static Web Apps each run a
different domain-binding flow. Most demand TXT nowadays, though older projects may
not.

### CDN and Edge

CloudFront/Fastly/Azure CDN/Akamai differ in alternate-domain verification. Some
products historically allowed an alt-domain claim with no proof at all.

### DNS Delegations

A child-zone NS delegation outranks the parent's records. Control the delegated NS
and you control every host below that label.

## Workflow

Enumerate first: CT logs, passive DNS, and the org's own inventory. Resolve the full
list across every RR type (A/AAAA, CNAME, NS, MX, TXT) and keep the CNAME chains
intact.

Probe HTTP and TLS next, recording status, body, error text, Server headers, and
certificate SANs, then map what you see against the known "unclaimed/missing
resource" signatures.

With authorization in hand, attempt the claim: create the missing resource under the
exact name required. Validate by serving a minimal unique payload and confirming it
over HTTPS.

## Proving It

Capture the before state first: DNS chain, HTTP response (status, body length,
fingerprint), TLS details. That is what makes the after state meaningful.

After the claim, serve unique content and verify it over HTTPS at the target
subdomain. Optionally issue a DV certificate (inside legal scope) and cite the CT
entry as evidence.

Close with the impact chain: CSP/script-src trust, OAuth redirect acceptance, cookie
Domain scoping.

## Severity

Severity comes from current claimability plus impact through a trusted origin. A
provider-branded error page on its own proves nothing.

When you weigh it, use `web_search` (where available) against that exact
provider/product to establish whether it now blocks takeover, e.g. TXT or
custom-domain ownership verification, or reserved-hostname protection. If search
is unavailable, the lack of it is not evidence that the provider prevents
claiming.

Flip that around carefully. If you have positively confirmed that the provider
currently blocks third-party claiming and you cannot get around that control, the
finding is low severity, not a confirmed takeover. An unconfirmed provider control
does not justify a downgrade.

Reserve high/critical for cases where you can claim the resource, or strongly prove
it claimable, and show meaningful impact: OAuth redirect abuse, cookie scope abuse,
CSP trust, email receipt, or NS delegation control. Elastic Beanstalk takeovers,
for instance, remain generally legitimate.

## Not a Finding

An "unknown domain" page that TXT/ownership checks will not let you claim is not a
takeover. Neither is a provider-branded default page on a resource that is valid and
owned.

Soft 404s from your own infrastructure or from catch-all vhosts are noise, not
findings.

## Consequences

Content injection under a trusted subdomain is the headline: phishing, malware
delivery, brand damage. The parent site widens it when it sets Domain-scoped cookies
or permits subdomain origins, which gives you a cookie and CORS pivot.

Allowlisted redirect URIs turn it into OAuth/SSO abuse. And where mail is involved,
the subdomain's delivery can be manipulated.

## Field Notes

1. Keep the pipeline running end to end: enumerate (subfinder) → resolve (dig) → probe (httpx) → fingerprint (nuclei or custom) → verify claims
2. Provider messages change often, so refresh the fingerprint corpus before you trust it
3. Smallest PoC wins: a static "ownership proof" page, plus DV certificate issuance where permitted
4. Watch CT logs for certificates on your subdomains that nobody ordered
5. In a decommission workflow, kill dangling DNS before you do anything else
6. An expired nameserver domain behind an NS delegation is critical, treat it that way
7. Cap certificate issuance with CAA while you triage

## Closing

Subdomain safety is lifecycle safety. Whatever DNS points at, you must own it and
verify that ownership on every provider and product path. Remove the record or
verify the ownership; there is no safe middle.
