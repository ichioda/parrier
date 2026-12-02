---
name: wordpress
description: Testing WordPress for security holes — theme and plugin discovery with versions pulled from readme.txt, matching plugin CVEs through nuclei, XML-RPC abuse (multicall brute force plus pingback SSRF), REST API user leakage and open endpoints, wp-config and debug-log exposure, and core or plugin chains that reach RCE
triggers: "wordpress, wp-content, wp-json, wpscan"
---

# WordPress

Core arrives patched. Compromise comes from the plugins, and about 80% of it
traces to a single unpatched plugin whose known CVE answers before authentication.
Get the install mapped exactly (plugins, versions), match that inventory against
published vulns, then work the two interfaces WordPress ships that carry the most
risk: XML-RPC and REST.

One caveat governs reporting. A readme.txt tag lags the deployed version, so
verify behaviour before you write anything up. When an upload chain appears, pull
in `rce`/`insecure_file_uploads`; when pingbacks are the lever, pull in `ssrf`.

## Spotting It

Reach for `/wp-login.php`, `/wp-admin/`, `/wp-content/`, `/wp-json/`,
`/wp-includes/`, and `/readme.html`. Core version also lands in page source as
`<meta name="generator" content="WordPress 6.x">`.

Plugin inventory is cheaper than that: any `/wp-content/plugins/<slug>/` asset URL
in the source names a plugin. One homepage fetch usually lists the whole set.

## Enumerating

```bash
# Users: REST first, then author archives
curl -s http://target/wp-json/wp/v2/users | jq -r '.[].slug'
for i in 1 2 3 4 5; do curl -s -o /dev/null -w "%{redirect_url}\n" "http://target/?author=$i"; done

# Core version + plugin inventory
curl -s http://target/ | grep -oE 'wp-content/plugins/[a-z0-9-]+/' | sort -u
curl -s http://target/readme.html | grep -oE 'Version [0-9.]+'

# Plugin versions: readme.txt stable tag per plugin
for p in $(curl -s http://target/ | grep -oE 'wp-content/plugins/[a-z0-9-]+' | sort -u); do
  v=$(curl -s "http://target/$p/readme.txt" | grep -m1 -oE 'Stable tag: .*'); echo "$p — $v"
done

# nuclei: the CVE machine — WordPress-tagged templates
nuclei -u http://target -tags wordpress,wp-plugin,cms -severity medium,high,critical
```

Two fallbacks matter when the obvious paths are closed. If `/wp-json/` is
disabled, `?rest_route=/users/1` still answers. Author archives (`?author=N`)
hand over slugs in their redirects.

## Where It Breaks

### XML-RPC (`/xmlrpc.php`)

The endpoint answering at all is itself finding-grade:

```xml
# system.multicall: hundreds of credential guesses in ONE request (rate-limit bypass)
<methodCall><methodName>system.multicall</methodName><params><param><value><array><data>
<value><struct>
  <member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
  <member><name>params</name><value><array><data>
    <value><string>admin</string></value><value><string>wrongpass</string></value>
  </data></array></value></member>
</struct></value>
<!-- repeat per candidate -->
</data></array></value></param></params></methodCall>
```

`system.multicall` packs hundreds of credential guesses into one HTTP request,
which walks straight past per-request rate limiting.

`pingback.ping` gives you an SSRF primitive: the server fetches whatever URL you
supply. That covers internal port scanning, origin discovery behind a CDN, and
amplification (pair `ssrf`). Read the response body or the fault code to tell a
live host from a dead one.

Before any of that, call `system.listMethods` and see what the endpoint exposes.

### REST API

`/wp-json/wp/v2/users` publishes usernames, and a username is half of a
credential.

Plugin REST endpoints deserve their own sweep. Walk the `/wp-json` route table
and look for POST/PUT/PATCH/DELETE handlers that answer without authentication:
publishing content, changing settings, export/import. This is the well-known
plugin-auth-bypass family.

Check application passwords too, to see whether low-privilege accounts can mint
them.

### Hunting Plugin CVEs

Version-to-CVE matching is mechanical once the inventory exists. Feed the plugin
and its readme.txt version into nuclei's `wp-plugin` template set; there are
hundreds of templates and each carries a PoC. For plugins no template covers,
compare the version against public advisories and confirm by hand.

The classes that recur: unauth file upload (which lands a webshell under
`/wp-content/uploads/`), unauth SQLi, unauth export/import RCE, and privilege
escalation by writing into `wp_options`.

### Core and File Exposure

Backups and editor leftovers around the config are the classic grab: `.bak`, `~`,
`.save`, `/wp-config.php.bak2`. What pays is DB login details, salts, and (on
multisite or older installs) further secrets.

`/wp-content/debug.log` holds SQL, paths, and occasionally credentials. A
directory listing on `/wp-content/uploads/` shows files nothing links to.
`/wp-content/backups/` and a `.git/` directory under the webroot are worth
checking as well (pair `asset_discovery`'s `source_leak` behaviour).

`readme.html` reachability is a hardening note about version disclosure, nothing
more on its own.

### Chains

An unauthenticated plugin upload gives a webshell, then RCE. From there
`wp-config.php` is readable, which yields DB creds, which allow a write into the
database, which creates an admin account, which persists.

XML-RPC pingback leads to SSRF, and internal origins and services come into view
(feeding `asset_discovery`/`ssrf`).

Privilege escalation inside a plugin reaches `theme-editor`/`plugin-editor` where
admins have them enabled, and from there PHP of your choosing.

## Working Method

1. **Fingerprint**: core version from readme.html or the meta tag, theme and plugin inventory from source, versions from readme.txt.
2. **XML-RPC check**: `system.listMethods`. If it answers, apply multicall discipline and probe pingback SSRF.
3. **REST sweep**: enumerate `/wp-json` routes, then try the write methods without auth.
4. **nuclei run**: wordpress/wp-plugin tags, pointed at the full URL.
5. **Manual CVE validation**: every plugin nuclei has no template for.
6. **File exposure sweep**: the wp-config variants, debug.log, and any uploads listing.
7. **Chain to impact**: the path is the finding; a plugin version on its own is not.

## Proving It

1. The plugin slug, the version quoted from readme.txt, and the matching advisory or template output.
2. XML-RPC: the multicall response separating a valid credential from an invalid one, or the fault-code differential from pingback that proves the internal fetch.
3. REST bypass: the unauthenticated POST, plus the URL of whatever object it created or changed.
4. wp-config or debug.log: the file, with credential lines masked in the report.

## Not Vulnerabilities

- A readme.txt version is the *published* version and lags reality, since developers patch without bumping. Confirm the vulnerable file or endpoint behaviour before assigning critical severity.
- `xmlrpc.php` returning `faultCode 405` means a filter disabled it, which is hardening working.
- User enumeration on a site that publicises its authors by design: low severity, worth a note.
- An old plugin with no CVE covering its range: missing patches, hardening debt, not a vulnerability.
- A missing uploads listing, or readme.html on its own.

## Impact

- Full site takeover (admin, or RCE) from one unpatched plugin
- Brute force reaching 100s of attempts per request through multicall
- Pingback SSRF opening a view of the internal network
- Database compromise wherever wp-config leaks

## Tooling

The sandbox provides `curl` and `jq`, the proxy, `nmap`, and `nuclei`, whose
wordpress/wp-plugin tags serve as the CVE engine. In the human world WPScan does
the same work (its vuln DB requires an API key); the nuclei templates cover the
headless route.

## Wrapping Up

Build the inventory from source and readme.txt, point nuclei at the install, abuse
XML-RPC wherever it answers, sweep REST write routes for missing auth, then chase
config, debug, and exposure files. Check every plugin-CVE claim against real
endpoint behaviour, because readme tags mislead in both directions.
