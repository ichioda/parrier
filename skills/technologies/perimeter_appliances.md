---
name: perimeter_appliances
description: Testing enterprise perimeter appliances — Exchange/OWA, SharePoint, the SSL-VPN lineup (FortiGate, Ivanti, Pulse, Citrix, Palo Alto, F5), VMware vCenter, and Zimbra — via version fingerprinting, CVE matching against known unauth chains, NTLM Type-2 information disclosure, and nuclei-driven validation that stays safe against internet-facing IP/domain targets
mitre_attack: T1190
---

# Perimeter Appliances

This is internet-facing infrastructure software, and unauthenticated RCE has
accumulated in it for years. The pattern never changes: identify the product and
its build over paths that accept anonymous requests, match that build against the
CVE chain published for it, and confirm with proof that cannot break anything (a
version match, a template hit, a file read, an SSRF oracle). Arming a full exploit
waits for explicit authorization. An appliance crash is a customer outage, so
treat every probe as production traffic, because that is what it is.

`active_directory` belongs in the mix (Exchange and SharePoint both integrate with
it), as does the `nuclei` tooling skill, since templates exist for most of the
products below.

## Fingerprint First

```bash
nuclei -u https://target -tags panel,tech        # product + panel detection
nmap -Pn -sV -p 80,443,4443,8443,9443 target     # service banners
curl -sI https://target/ | grep -iE 'server|x-powered|x-aspnet|location'
```

Read the paths. Exchange answers at `/owa/`, `/ecp/`, and `/autodiscover.json`.
SharePoint at `/_api/web/` and `/_layouts/`. FortiGate SSL-VPN serves
`/remote/login`; Ivanti/Pulse serves `/dana-na/auth/`; Citrix serves
`/vpn/index.html`; Palo Alto serves `/global-protect/`; F5 BIG-IP serves `/tmui/`.
A `/ui/` tree carrying `vsphere` assets belongs to vCenter, and `/zimbra/` means
Zimbra.

For builds: Exchange exposes `/owa/auth/<ver>.png` and `/ecp/Current/` script
paths; FortiGate answers the unauthenticated `/remote/info` API; vCenter states
its build through `/ui/vsphere-client/` assets; SharePoint gives it up via
`/_api/web/$metadata` or in response headers.

## CVE Matrix: Version, Match, Then a Proof That Breaks Nothing

### Exchange and OWA

ProxyLogon (CVE-2021-26855, an SSRF) combined with ProxyShell
(CVE-2021-34473/34523/33063) forms a chain that runs pre-auth SSRF into RCE
through `/autodiscover.json`. ProxyNotShell (CVE-2022-41040/41082) attacks that
same `/autodiscover.json` path on the PowerShell backend. Establish the build
number from `/owa/auth/`, then confirm with an SSRF oracle on autodiscover paths.
The RCE side stays gated.

Any IIS that fronts Exchange or SharePoint will answer an anonymous
`WWW-Authenticate: NTLM` challenge with a Type-2 message. Decoding it discloses
the NetBIOS domain, the DNS forest name, and the server name, which is free
material for `active_directory` recon.

Older `/mapi/` and `/ecp/` auth differentials still disclose whether a given user
exists.

### SharePoint

ToolShell (CVE-2025-53770) is a deserialization chain reachable before
authentication on `/_vti_bin/` for farms installed after July 2025, so gate it on
version.

Older ground worth checking: a login bypass through `Authentication.asmx`,
version strings under `/_layouts/diagnostics.aspx`, and SafeControl enumeration
via Picker.aspx.

### SSL-VPN Lineup

| Product | Fingerprint | Signature chain |
|---|---|---|
| FortiGate FortiOS | `/remote/login`, `/remote/info` | CVE-2024-55591 (websocket auth bypass in node.js → admin access), CVE-2023-27997 (pre-auth heap overflow, detect only) |
| Ivanti Connect Secure | `/dana-na/auth/` | CVE-2023-46805 (auth bypass) with CVE-2024-21887 (RCE), the classic pairing; read `/api/v1/configuration` for mitigation state |
| Pulse Secure | `/dana-na/` (legacy) | CVE-2019-11510 arbitrary file read (the `/dana-na/../dana/html5acc/guacamole/..` class); a file read proves it |
| Citrix ADC/NetScaler | `/vpn/`, `/logon/` | CVE-2019-19781 directory-traversal RCE (`/vpn/../../../..`), old yet still standing |
| Palo Alto GlobalProtect | `/global-protect/` | CVE-2024-3400 command injection (path-based, pre-auth); gate strictly on version |
| F5 BIG-IP | `/tmui/` | CVE-2022-1388 iControl REST auth bypass (`/mgmt/tm/util/bash`); a REST oracle proves it |

Discipline matters more than product here. The least-destructive validation
combines a version match with an oracle that changes nothing: reading a public
file, or an auth bypass that lands on a read-only endpoint. Report heap overflows
and other memory-corruption chains from the version alone, and never fire them.

### VMware vCenter and vSphere

A build fingerprint from `/ui/` opens the vCenter options: CVE-2021-21972
(unauthenticated file upload in vRealize leading to RCE), CVE-2021-21985 (vSAN
plugin RCE), and CVE-2022-22954 (SSTI in Workspace ONE, proven with a template
oracle).

Try default credentials next: `administrator@vsphere.local` paired with whatever
password the organisation standardised on. Keep attempts bounded and stay inside
test-account discipline.

`/websso/SAML2/` discloses the SSO endpoint, which feeds `saml` testing.

### Zimbra

Webmail lives at `/zimbra/` and SOAP endpoints at `/service/`. Enumerate users by
comparing `AuthRequest` responses.

CVE-2022-37042 is unauth RCE in mboximport on older builds. CVE-2024-45519 is
unauth command injection in postjournal, reachable only where mail flow exists;
detect it from the version plus exposure of the journal service.

## NTLM Type-2 Leakage (Every IIS)

```bash
# anonymous NTLM negotiate → Type-2 challenge leaks domain/DNS/computer name
curl -s --ntlm -u : https://target/ -v 2>&1 | grep -i www-auth
# or python: send Negotiate (base64 Type-1), decode Type-2 AV_PAIRS: NetBIOS domain, DNS forest, timestamp
```

Nothing authenticates, nothing on the server changes. That makes it the cleanest
finding you can take off a Windows perimeter box, and it supplies context for
`active_directory`, `okta`, and `azure` work.

## Working Method

1. **Fingerprint** every candidate: panels, versions, build numbers, using nuclei's `panel`/`tech` tags plus manual probes.
2. **Gate on version**: compare builds against the matrix and pin the real patch level, because partial patching is the norm.
3. **Prove with the lightest touch**: read a known public file, fire an SSRF oracle, or reach a read-only endpoint through an auth bypass. One request, one look, stop.
4. **Sweep NTLM** across each IIS/Windows front end you find.
5. **Run nuclei**: `nuclei -u https://target -tags cve -severity high,critical`, product pinned (templates cover this whole matrix).
6. **Chain onward**: appliance RCE or auth bypass → internal network → `active_directory`. These boxes hold service credentials and AD membership.

## What Proves It

1. Build and version strings quoted verbatim, with the path they came from.
2. The advisory, the exact range it covers, and the version you observed.
3. Oracle proof: a request and the differing response (file contents returned, an SSRF fetch observed, a read won through an auth bypass). For memory-corruption chains the version match is the end of the road, and the report says so.
4. For NTLM, the decoded Type-2 fields: NetBIOS domain, DNS name, timestamp.

## Not Vulnerabilities

- A version outside the vulnerable range, which is the common outcome. Compare build numbers exactly and ignore marketing versions.
- Virtual patching: a WAF blocking the known paths whatever the backend's patch level. Record what actually stopped the request.
- A panel that wants credentials you do not hold. That is a fingerprint, not a wire-level vulnerability.
- Honeypots, and lab appliances left deliberately vulnerable (odd ASNs, no attribution to the org). Confirm the asset really belongs to the target first.
- CVE-2024-21887-style chains on an Ivanti box where the vendor mitigation (the IOC-check endpoints) already ran. Verify mitigation state before claiming anything.

## Impact

- Unauthenticated RCE at the perimeter, giving a foothold inside with appliance-level credentials attached.
- Domain information disclosed and pre-auth recon gathered, both feeding targeted identity attacks.
- A compromised VPN handing over every remote user's session, and the internal segment along with it.

## Tooling

The sandbox carries `nuclei` (the CVE engine, with templates for most of this
matrix), `nmap -sV`, `curl` for NTLM and oracle probes, and python for Type-2
decoding. Vendor PoCs from the advisories run on demand only, gated behind
authorization, and oracles remain the default.

## Summary

Establish the appliance and its exact build, gate each CVE claim on the published
version range, prove with the lightest oracle available (file read, SSRF, a read
through an auth bypass), and leave memory-corruption chains unfired. NTLM against
every Windows front gives domain intel for free. One unpatched quarter puts these
boxes at pre-auth RCE, and often the version string alone carries the finding.
