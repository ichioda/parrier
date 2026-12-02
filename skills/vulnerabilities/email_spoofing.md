---
name: email_spoofing
description: Testing mail spoofing and domain impersonation — reading SPF, DKIM, and DMARC setups, spotting alignment and policy gaps, checking subdomain coverage, simulating sender forgery against a mailbox you own, and tracing spoof-to-phishing or reply-chain consequences
---

# Email Spoofing (SPF/DKIM/DMARC)

Forgery succeeds on any domain whose sender-authentication records let the message
through. Four conditions are enough: an SPF record with no `all` enforcement, no DMARC
record at all, `p=none`, or SPF and DKIM that never align. What you report is a DNS
misconfiguration. What the client faces is CEO fraud, password-reset lures that look
like they came from IT, and injections into live reply chains. Three DNS lookups
buy all of it.

Very few bug classes justify a report written from passive reading alone. This is one
of them. A live spoof probe into a mailbox you own settles the deliverability
question.

## Attack Surface: DNS Records That Matter

```bash
dig +short TXT target.example                     # SPF (v=spf1 ...)
dig +short TXT _dmarc.target.example              # DMARC policy
dig +short TXT default._domainkey.target.example  # DKIM (selector-based)
dig +short MX target.example                      # where inbound mail lands
dig +short TXT *._domainkey.target.example 2>/dev/null
```

Selectors worth trying, in no particular order: `dkim`, `smtp`, `mail`, `zoho`, `everlytickey1/2`, `s1`, `s2`, `k1`, `selector1`, `selector2`, `google`, `default`.

## Analysis

### SPF

Work through the mechanisms (`ip4:`/`ip6:`, `include:`, `a`, `mx`) and enumerate the
sender space that is genuinely authorized. Flag ranges that are too wide:
`ip4:0.0.0.0/0`, and `include:` chains resolving to something broad.

Enforcement lives entirely in the `all` qualifier. `-all` is a hard fail. `~all` is a
softfail: the mail gets marked and still passes, which is weak. `?all` is neutral and
means nothing at all. Omitting `all` completely is the worst case. `+all` declares
that everyone is authorized, which is rare and fatal.

**Lookup limit**: the mechanism set that triggers DNS lookups (`include`, `a`, `mx`,
`ptr`, `exists`, `redirect`) tops out at 10 per record. At 10 or more, the whole SPF
record evaluates to `permerror`, and some receivers then treat the domain as having
no SPF at all. Count them.

### DKIM

Publish no DKIM records and DMARC has only the SPF path left to align on (below). Keys
below 2048-bit RSA are a hardening note. A wildcard selector (`*._domainkey`) is a
misconfiguration signal.

### DMARC

Absent `_dmarc` record is the headline finding. `p=none` publishes monitoring and
nothing else, so spoofed mail is delivered. Both `p=quarantine` and `p=reject` weaken
when `pct=` routes only a slice of mail through them (`pct=10` gives the remaining 90%
the *fallback* policy), or once `sp=` is missing and subdomains drift toward `p=none`
semantics (check the exact rules: an absent `sp` inherits `p`). `rua=` present with no
`ruf=` is an operational detail, not something to report.

What a spoofer can actually achieve comes down to **alignment**. SPF-aligned means the
`Return-Path` domain matches the visible `From:` domain (relaxed compares org-domains,
strict demands an exact match). DKIM-aligned means the `d=` domain matches `From:`.
DMARC passes when *either* one aligns, so SPF `-all` plus a third-party sender absent
from SPF still works **if** that sender signs DKIM with an aligned `d=`. Check both
paths before you call a domain spoofable.

Macro abuse is worth a look as well: `p=${...}` misused, or duplicate DMARC records
(a spec violation, since receivers pick one unpredictably).

### Subdomains and Non-Sending Domains

The apex is usually protected while subdomains are not: `sp=` missing, subdomains
relaying through other providers. A domain that never sends mail (dev, marketing,
retired) should publish a null MX (`0 .`), `v=spf1 -all`, and a rejecting DMARC. Skip
those and it becomes the favourite spoof base (`invoices-dev.target.com`).

## Active Spoof Probe (authorized targets, your own mailbox)

The records establish the gap; delivery establishes the impact. Send to a mailbox
**you control**, forging the `From:` as the target domain:

```python
# via your own authorized relay/server (authorized engagement only)
import smtplib
from email.message import EmailMessage
m = EmailMessage()
m["From"] = "CEO <ceo@target.example>"          # forged
m["To"] = "your-controlled-inbox@example.net"   # your mailbox
m["Subject"] = "Spoof deliverability test (authorized scan)"
m.set_content("Authorized security test — please ignore.")
with smtplib.SMTP("your-relay.example", 587) as s:
    s.starttls(); s.login("your-account", "password"); s.send_message(m)
```

Then read the received headers in that mailbox: `Authentication-Results: spf=fail/passes? dkim=none dmarc=fail(action=none)`, and record whether the message landed in the inbox or the spam folder. **Never send to mailboxes belonging to victims or employees.** If the engagement gives you no outbound path, put the passive analysis in the report next to the exact forged message; the DNS records are the reproducible evidence.

## Testing Methodology

Pull every record you can: the apex, each sending subdomain found during recon
(`asset_discovery`), MX, SPF, DMARC, and whichever DKIM selectors you guessed.

Then score what came back. How strict is SPF's `all`, and how many lookups does the
record cost? What is the DMARC policy, pct, sp, and alignment? Does DKIM exist at all?

Third-party senders next: do the marketing or support platforms visible in recon
(Salesforce, Zendesk, Mailgun domains) show up in SPF, or sign DKIM in an aligned way?
Missing from both is a *deliverability* problem for them; present-with-alignment is
exactly what stops the domain being spoofed *through them*.

Repeat the sweep on every discovered host, remembering that domains which never send
should be nulled. Finish with a deliverability probe where authorized, and only into
an inbox you own.

## Validation

Quote the `dig` output for SPF, DMARC, and DKIM verbatim inside the finding.

Lay out the alignment reasoning: which DMARC path (SPF or DKIM) could pass, and for
which classes of sender. A spoofer controls neither path.

For an active probe, attach the received `Authentication-Results` header and where
the message finally landed (inbox, spam, or quarantine). Include the exact forged
message, headers and body, reproducible by the client against their own gateway.

## False Positives

`~all` alongside `p=reject` DMARC and aligned DKIM is not a finding. DMARC is carrying
the enforcement, and a softfail SPF on its own proves nothing.

Third-party senders missing from SPF but DKIM-aligned are legitimate: DMARC passes on
the DKIM path.

`p=quarantine pct=100` with `sp=reject` on subdomains is a healthy rollout. Check both
levels before writing anything up.

A **non-mail** domain with no DMARC but a null MX and no MX or SMTP anywhere has no
path to spoof through. That is a hardening note at most.

A probe that landed in spam or quarantine means delivery was degraded, not clean.
State the placement honestly; it remains a finding, at lower severity.

A spoofed *lookalike* domain (target-example.com) belongs to a different class
(domain registration), not to a sender-auth failure.

## Impact

Internal phishing that reads convincingly as the CEO, IT, or payroll, because the
trust is intrinsic to the domain and no lookalike is needed. Password-reset and
MFA-enrollment lures survive a casual read of the headers. Injection into existing
reply chains arrives once a compromised mailbox is in play (a separate finding, and
the two amplify each other).

Outward, the same gap enables vendor or invoice fraud aimed at the target's own
customers: spoofing *from* their domain rather than to their staff.

## Tooling

Inside the sandbox: `dig`/`dnsutils` and python (`dnspython` through pip for parsing
records, `smtplib` for the authorized probe). Out in the world: MXToolbox, dmarcian,
learnDMARC. Dig output plus a small parser replaces all of them headless.

## Summary

Read the three record families, weigh enforcement (the `all` qualifier, `pct`, `sp`,
alignment), sweep subdomains, and, when authorized and only into your own mailbox,
send the forged mail and read back `Authentication-Results`. The DNS records give you
reproducible evidence; landing in an inbox proves severity.
