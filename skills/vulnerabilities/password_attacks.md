---
name: password-attacks
description: Password attacks against live targets — default and predictable credentials, credential stuffing, password spraying, and brute-force tooling (ffuf, NSE, custom Go with JA3 spoofing) that lands valid authenticated access
---

# Password Attacks

Default and weak passwords remain one of the most common ways an engagement is won, and one of the most damaging. The work here is getting valid access: dictionary attacks, credential stuffing, guessing system-generated passwords, and brute-force tooling. On a live target you prove a weak password by logging in with it.

## Attack Surface

- Web, API, mobile, SSH, FTP, Telnet, and RDP login portals
- Admin panels, dashboards, and management consoles
- Defaults shipped with the product or hardcoded in apps and devices
- Registration flows whose password rules are weak
- Reset flows that generate predictable tokens or passwords
- API key and token authentication built on weak secrets

## Reconnaissance

### Identify Authentication Endpoints

- Standard login paths: `/login`, `/signin`, `/auth`, `/authenticate`, `/api/login`
- Administrative interfaces: `/admin`, `/administrator`, `/manage`, `/console`, `/cpanel`
- API credentials: `/api/v1/token`, `/oauth/token`, `/api/auth`, `/graphql` (login mutations)
- Service ports worth checking: SSH (22), FTP (21), Telnet (23), SMB (445), RDP (3389), MySQL (3306), PostgreSQL (5432), Redis (6379), MongoDB (27017)
- Mobile app sign-in endpoints and deep-link auth handlers

### Determine Authentication Mechanism

- Plain form POSTs carrying username and password in the body
- Basic Authentication, where Base64 sits in `Authorization: Basic ...`
- Bearer tokens and JWTs from a password grant flow
- API keys in a header, query parameter, or body
- Two-stage sign-in: username first, password on the next step
- CAPTCHA present? Note the type: reCAPTCHA, hCaptcha, image puzzle, arithmetic
- Evidence of throttling: 429 responses, lockout notices, artificial delay

### Enumerate Valid Usernames

- Wording that differs between "Invalid username" and "Invalid password"
- Registration availability checks for a chosen username
- Reset flow responses whose timing or message reveals account existence
- Profiles, API payloads, or metadata that publish usernames
- Frequent account names: `admin`, `administrator`, `root`, `user`, `test`, `guest`, `support`, `service`, `api`, `dev`, `ops`
- Email patterns inferred from the company's domain convention

## Key Vulnerabilities

### Weak Password Policies

- Nothing enforces minimum length or complexity
- Common choices accepted: `password`, `123456`, `qwerty`, `admin`, `letmein`
- No comparison against known-breached password sets (Have I Been Pwned)
- Case is ignored when storing or comparing passwords
- Password history is not enforced
- Maximum length capped unreasonably low, which suggests plaintext storage or a weak hash

### Default and Hardcoded Credentials

- Vendor-shipped pairs: `admin/admin`, `admin/password`, `root/root`, `guest/guest`
- Framework defaults: `django/admin`, `tomcat/tomcat`, `weblogic/weblogic`
- IoT, router, and camera firmware with manufacturer-specific logins
- Database defaults: `postgres/postgres`, `sa/sa`, `root/(empty)`
- Cloud defaults: AWS instance metadata, Azure default service principals
- Credentials embedded in source, configuration files, or documentation

### Credential Stuffing

- Password reuse across services is routine
- Breach corpora (COMB, Collection #1-5, and similar) make mass takeover practical
- Without MFA, a valid pair goes straight in
- No breach detection and no forced rotation after a leak

### Predictable System-Generated Passwords

- Patterns and sequences: `Password1`, `Welcome2025!`, `CompanyName123`
- Clock-derived generation, where the password follows the registration timestamp
- Weak randomness, with predictable PRNG seeds inside the generator
- Reset tokens used as temporary passwords with a short lifetime

### Brute-Force Vulnerabilities

- Login attempts are not rate limited
- Lockout absent or ineffective (client-side only, defeated in seconds)
- IP blocking without session or user correlation (rotate through proxies)
- CAPTCHA bypassable, or shown only after an excessive number of attempts
- Parallel attempts not tracked (race conditions on the counter)
- Verbose errors that confirm which usernames exist

## Advanced Techniques

### Targeted Password Lists

- Build wordlists from:
  - Company, product, and domain names
  - Geography and industry vocabulary
  - Season plus year: `Summer2025!`, `Winter2026@`
  - Keyboard walks and leet substitutions
  - Passwords previously leaked for the target domain
- Crawl the target for content-derived words (katana is preinstalled, or write a small Go crawler that collects unique words)

### Credential Stuffing Workflows

- Restrict breach data to the target domain and related domains
- Try email:password pairs whose email belongs to the target domain
- Try username:password pairs using common username derivations
- Verify a working login through a session endpoint so MFA does not trip

### Multi-Step Authentication Bypass

- Enumerate usernames, then brute-force the password step
- Fixation between steps: tamper with the step identifiers
- Request later stages directly to skip earlier ones
- Edit responses to get past verification checks

### API and Mobile-Specific

- GraphQL login mutations accept arrays, so batch several credentials per request
- Mobile APIs often lack the throttling their web counterparts enforce
- JWT password grants: brute-force the `/token` endpoint
- OAuth2 password grant: send `grant_type=password` with weak credentials

### Service-Level Brute-Force

- HTTP logins: `ffuf` or custom scripts (see Tooling)
- SSH, FTP, SMB, Telnet and similar: `nmap` NSE `*-brute` scripts, e.g. `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Databases (MySQL, PostgreSQL, MongoDB, Redis): try weak or default credentials with the matching NSE script (`mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`), or a custom client
- Any other protocol: write custom Go (see Tooling)

## Tooling

### ffuf (primary for web logins)

- Multi-user, multi-password login testing:
  `ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target.com/login -X POST -d "username=USER&password=PASS" -fr "Invalid"`
- JSON bodies and extra headers via `-H` with a JSON `-d` payload
- Spot successes by filtering on size, status, or a regex

### nmap NSE (service brute-force)

- `*-brute` scripts cover many non-HTTP services:
  `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Scripts include `ssh-brute`, `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute`.

### Custom Go Scripts (JA3-spoofed HTTP)

WAFs, bot managers, and login throttles fingerprint the TLS handshake. A default `net/http` or Python `requests` client presents a JA3 that gets flagged at once. For anything beyond simple forms, build the tool in **Go with [enetx/surf](https://github.com/enetx/surf)**, which replays real browser TLS/HTTP behavior (JA3/JA4, HTTP/2 SETTINGS frame, header order, cookies) and makes automated logins look like Chrome or Firefox.

- Go is preinstalled. Initialize with `go mod init brute && go get github.com/enetx/surf`, then `go run .`.
- Impersonation: `surf.NewClient().Builder().Impersonate().Chrome().Build().Unwrap()`. Variants `.Firefox()`, `.Android()`, `.IOS()`, `.RandomOS()` change the fingerprint per worker.
- Form POST: `cli.Post(url).Body("user=U&pass=P").Do()`. JSON: `g.String(payload).Encode().JSON().Ok()`.
- Cap concurrency with `pool.New[*surf.Response]().Limit(N)` (github.com/enetx/g), one impersonated client per goroutine.
- Rotate egress with `.Proxy("socks5://host:port")` (HTTP/HTTPS/SOCKS4/5) in the builder.
- Beyond presets: supply `HelloID`/`HelloSpec` for exact JA3 replay (repo example `examples/ja_hello`).
- Apply normal brute-force discipline: short targeted lists, jitter, lockout awareness, CSRF/hidden-field handling before the POST, and success detection from status, redirect, or body.

Minimal login POST:

```go
import (
    "github.com/enetx/g"
    "github.com/enetx/surf"
)

cli := surf.NewClient().Builder().Impersonate().Chrome().Build().Unwrap()
r := cli.Post(g.String(loginURL)).Body("username=" + user + "&password=" + pass).Do()
if r.IsOk() {
    body := r.Ok().Body.String().Unwrap() // judge success: status, redirect chain, absence of error text
    _ = body
}
```

### Wordlists

No password lists ship in the sandbox. Fetch what you need into `/home/pentester/tools/wordlists` as you work:
- A common-password list (e.g. `rockyou.txt`) from its upstream source
- SecLists `Passwords/` and `Passwords/Default-Credentials/` from https://github.com/danielmiessler/SecLists
- Lists generated from the target's own content
- Narrowed breach subsets that fit the target

## Validation

1. Prove the credentials work: obtain a session token, cookie, or JWT
2. Determine privilege: administrator or ordinary user
3. See whether MFA is required after login or can be avoided
4. Reuse the credentials against other endpoints and services
5. Note the policy weaknesses that allowed the login
6. Test the same credentials on staging, dev, or related domains

## False Positives

- Honey accounts, or honeypot responses designed to mislead
- Short-lived lockouts that clear soon (distinguish from permanent bans)
- Differing error text that never actually confirms a username
- CAPTCHA or WAF noise that looks like a failed login
- 429 from rate limiting rather than 401 (change your pace)

## Impact

- Full account takeover for all affected users
- Administrative access leading to system compromise
- Lateral movement through reused credentials
- Data theft, privilege escalation, and persistence
- Reputational and compliance damage (GDPR, PCI-DSS)

## Pro Tips

1. Try defaults and vendor lists before any broad brute-force
2. Enumerate usernames first; guessing passwords for nonexistent users is wasted work
3. Begin with small targeted lists rather than rockyou.txt
4. Watch for throttling and slow down; aggressive attempts earn bans and alerts
5. Spray one password across many users before targeting a single account
6. Check concurrent-session limits, since a successful login may evict the real user
7. GraphQL batching fits several credentials into one request and dodges per-request limits
8. Document the policy gaps and recommend minimums (length, complexity, breach checks)
9. Use `ffuf` for web logins; otherwise `nmap` NSE `*-brute` scripts or equivalent custom logic
10. Test MFA too: a weak password plus missing MFA is critical

## Summary

Weak passwords fall to methodical enumeration of auth surfaces, sensible wordlists, and careful pacing. Defaults, spraying, and stuffing usually outperform exhaustive guessing. Every finding ends with a confirmed login, then a map of how far that account reaches.
