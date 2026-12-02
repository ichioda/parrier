---
name: saml
description: SAML 2.0 SSO attack testing — AuthnRequest/Response decoding, XML Signature Wrapping (XSW), signature stripping, NameID comment injection, key confusion, unenforced Audience/Recipient/expiry, RelayState abuse, and metadata attacks against SPs and IdPs
mitre_attack: T1606.002
triggers: "saml, samlresponse, assertion consumer, sso redirect"
---

# SAML 2.0 Attacks

A SAML login is a signed XML assertion traded for a session. Attack surface is anything that opens space between the bytes that were signed and the bytes the SP acts on. Three routes get you there: wrap the assertion so the signature still validates while the app reads a copy you supplied, delete the signature and hope the SP fails open, or lean on a field the SP never inspects (audience, recipient, expiry, issuer). One working XSW against the SP takes over every federated account, admins included.

Where the flow mixes OIDC with SAML, read `oauth`. Metadata parsing sinks belong to `xxe`. If the IdP is ADFS, `active_directory` covers that side.

## Attack Surface

**Roles**: the IdP (Okta, ADFS, Auth0, Shibboleth, OneLogin, Ping) mints assertions. The SP, meaning the target app, validates them at its Assertion Consumer Service (ACS) URL.

**Artifacts to capture** (drive a login with the proxy recording):
- `AuthnRequest`: Redirect binding, arriving as a `SAMLRequest=` query param (DEFLATE plus base64), possibly unsigned
- `Response` and `Assertion`: POST binding, a form field aimed at the ACS URL, XML carrying `Signature`, `NameID`, `Attributes`, `Conditions` (NotBefore/NotOnOrAfter, AudienceRestriction), `SubjectConfirmationData` (Recipient, InResponseTo)
- `RelayState`: state that gets round-tripped, and is attacker-writable more often than not
- Metadata XML from either side: certificates, entity IDs, endpoints

**Decode helper** (parse safely, and always `defusedxml` on untrusted input):

```python
import base64, zlib, defusedxml.ElementTree as ET
raw = base64.b64decode(SAMLREQUEST)           # from the URL
print(zlib.decompress(raw, -15).decode())     # raw inflate for Redirect binding
# POST-binding responses are usually plain base64 XML, no deflate
```

## Key Vulnerabilities

### Signature Wrapping (XSW)

The `Signature` references the original `Assertion` by ID. Plant a second assertion and you own the session as whoever you name, provided the SP verifies the signed element but consumes a different one. SAML Raider in Burp labels the classic wraps, eight in total:

- **XSW 1/2**: evil assertion first, with the original signed assertion moved into the signature's `Object` or into `SubjectConfirmationData`
- **XSW 3/4**: the signed assertion pushed down so it becomes a child of the evil one
- **XSW 8**: evil assertion placed inside the `ds:Object` that holds the signature

The workflow: capture a valid Response, duplicate or relocate the assertion according to a wrap, set your own `NameID` and attributes, leave the original `Signature` alone, POST to the ACS. Different SPs fall to different wraps, so iterate. For headless runs, script the XML surgery with lxml against a captured response template; SAML Raider in Burp is the manual equivalent.

### Signature Stripping

Remove the `Signature` element entirely, or leave it and delete only `ds:SignatureValue`. When metadata says assertions are signed, a correctly configured SP must reject unsigned ones. Plenty accept them, because validation runs only when a signature is present. Test the Response-level and Assertion-level signatures separately.

### Comment Injection in NameID

Two parsers read a `NameID` value: the SAML library, and the application or IdP that reads it back during account linking or email matching. Force them to disagree:

```text
admin@target.com<!--x-->=@attacker.com
```

The first parser stops at `admin@target.com…`, the local-part check passes, and mail ends up at the attacker's address. `Attributes` and `issuer` take the same trick.

### Key / Issuer Confusion

- An SP that accepts assertions signed by any key it trusts, including the attacker's own IdP tenant. That is cross-IdP assertion reuse. Check whether it pins issuer entity ID plus cert fingerprint, rather than settling for "signature valid".
- Self-serve SSO configuration that lets a user upload their own IdP metadata or certificate. There you sign whatever you like.
- IdP-initiated SSO into a partner SP with no check on which IdP started it.

### Missing Field Enforcement

Replay a captured valid response with exactly one field changed. Every acceptance is a finding:
- `AudienceRestriction` unchecked, so an assertion minted for a different SP works here
- `Recipient` or `InResponseTo` unchecked, which lets you replay to another ACS or into an IdP-initiated flow
- `NotOnOrAfter` ignored, so an expired assertion still gets through (wait past expiry, then replay)
- `InResponseTo` satisfied by a fresh unsolicited response you forged, in an IdP-initiated flow where the SP expects SP-initiated
- `SubjectConfirmationData` `Address` (proxy restrictions) ignored

### RelayState and Redirect Abuse

- `RelayState` reflected into a redirect after login completes, which gives an open redirect or a token leak to an attacker origin (pair `open_redirect`)
- `AssertionConsumerServiceURL` in the `AuthnRequest` honoured with no metadata match, so the assertion lands at an ACS of the attacker's choosing
- Logout endpoints (`SingleLogoutService`) exposing open redirect or SSRF

### Metadata Attacks

- SP or IdP metadata endpoints that fetch attacker-supplied URLs (SSRF), or parse attacker XML without XXE hardening (pair `xxe`)
- Metadata accepted on refresh while it is unsigned and mutable

## Testing Methodology

1. **Find the SAML flow**: from the login page to the IdP redirect carrying `SAMLRequest`, or look for `/saml/acs`, `/saml/SSO`, `/Shibboleth.sso`, `/api/saml`, `?SAMLResponse=` POST.
2. **Capture a baseline**: log in once as your test user, keep the Response XML, and record the signed elements plus every `Conditions` field.
3. **Decode and map**: list which fields exist and establish which ones the SP actually acts on. Point NameID at a second test account and see whose session you get.
4. **XSW loop**: cycle the wraps against the ACS using a benign marker user.
5. **Strip and replay**: signature-stripped response, expired response, cross-SP replay where one IdP fronts several SPs.
6. **One field at a time**: audience, recipient, issuer, expiry, with a single mutation per request.
7. **Chain to impact**: a session as admin, or as another user, proves the whole class.

## Validation

1. A full chain transcript: the crafted `SAMLResponse` POST plus the authenticated page or load for the impersonated test account.
2. Name the exact check that failed: "Assertion-level signature validated but unsigned sibling consumed (XSW 3)", "unsigned Response accepted", "`NotOnOrAfter` not enforced".
3. A decoded before/after XML diff showing the single mutation.
4. For comment injection, both parses side by side: IdP or library output, and application output.

## False Positives

- The SP rejecting stripped, wrapped, or replayed responses. Validation works; a clean rejection is a pass, not a finding.
- Clock-skew tolerance on `NotBefore`, where a few minutes is normal. Only expiry ignored entirely counts.
- Errors from an `AudienceRestriction` mismatch, which is the system working correctly.
- Unsigned `AuthnRequest`, standard in most deployments; only responses must be signed.
- A signature validating against a different but legitimate key the SP genuinely trusts, as with multiple IdPs by design. Check issuer pinning before calling it confusion.

## Impact

- Complete takeover of any federated account, administrators included, with no credentials and no user interaction
- Cross-SP access launched from one weak SP, since federation trust is only as strong as its worst consumer
- Persistence: forged assertions keep working until keys rotate

## Tooling

Inside the sandbox: `python3` with `lxml` to craft and `defusedxml` to parse (never plain-parse untrusted SAML), `base64` and `zlib` for the bindings, and the proxy for capture and replay. On demand: `xmlsec1` for signing and verification experiments. Manual work: SAML Raider in Burp, and SAMLExtractor. Port their wraps into lxml surgery for headless runs.

## Summary

SAML breaks wherever verification and consumption diverge. Wrap the assertion (XSW), strip the signature, or lean on a field nobody checks (audience, recipient, expiry, issuer). Capture one login, mutate one thing per request, and prove it with a session as a second test account. Send every captured document through defusedxml, and never read "signature valid" as "assertion consumed".
