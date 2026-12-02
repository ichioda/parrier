---
name: path-traversal-lfi-rfi
description: Testing path traversal and file inclusion for local/remote file access and code execution
triggers: "path traversal, local file inclusion, lfi, directory traversal"
---

# Path Traversal / LFI / RFI

Path handling and dynamic inclusion are direct routes to sensitive files, configuration, source, and eventually code execution. They also make serviceable SSRF pivots. Nothing about a path, filename, or URL scheme becomes trustworthy because a user supplied it: canonicalize it, constrain it to an allowlist, or take the choice away from the user.

## Attack Surface

**Path Traversal.** Step above the intended root with `../`, encodings, and normalization gaps. The same primitive runs in the other direction for writes and creates: drop a file outside the root, then let the framework's own resolution order reach it without any web request.

**Local File Inclusion (LFI).** A server-side file becomes input to an interpreter or template engine.

**Remote File Inclusion (RFI).** Remote resources arrive over HTTP/FTP/wrappers and their code runs.

**Archive Extraction.** Zip Slip writes outside the target directory while unzip/untar is working.

**Normalization Mismatches.** An nginx alias/root setup or an upstream decoder leaves the proxy and the server reading the same URL differently. Add OS-specific forms: Windows separators, device names, UNC, NT paths, alternate data streams.

## High-Value Targets

Start with the OS. Unix gives you `/etc/passwd`, `/etc/hosts`, and usually the application's `.env` or `config.yaml`; SSH keys, cloud credentials, service configs, and logs sit nearby. On Windows, try `C:\Windows\win.ini`, IIS/web.config, programdata configs, and application logs. Inside the application itself, source templates and server-side includes matter, as do secrets left in environment dumps or framework caches.

## Reconnaissance

### Surface Map

Begin with parameters that imply a file decision: `file`, `path`, `template`, `include`, `page`, `view`, `download`, `export`, `report`, `log`, `dir`, `theme`, `lang`. Then widen to anything that moves or renders files:

- Upload and conversion pipelines: image/PDF renderers, thumbnailers, office converters
- Archive extract endpoints and background jobs; imports carrying ZIP/TAR/GZ/7z
- Server-side template rendering (PHP/Smarty/Twig/Blade), email templates, CMS themes and plugins
- Reverse proxies and static file servers (nginx, CDN) placed ahead of application handlers

### Capability Probes

- Baseline first: `../../etc/hosts`, `C:\Windows\win.ini`
- Encodings next: `%2e%2e%2f`, `%252e%252e%252f`, `..%2f`, `..%5c`. Use Unicode lookalikes only where a documented conversion layer turns them into path syntax
- Normalization: `..../`, `..\\`, `././`, trailing dot and double dot segments, repeated decoding
- Absolute paths: does the server accept `/etc/passwd`, `C:\Windows\System32\drivers\etc\hosts`
- Server mismatch: `/static/..;/../etc/passwd` ("..;"), encoded slashes (`%2F`), double decoding through an upstream

## Detection Channels

### Direct

The body carries file content, whether text, binary, or base64. Error pages sometimes echo real paths.

### Error-Based

Exception text can disclose a canonicalized path; an `include()` warning can leak the real filesystem location.

### OAST

A callback proves the server tried to resolve or fetch a URL. Neither inclusion nor execution follows from that alone. Establish those with a separate response difference or a side effect you can observe.

### Side Effects

Extraction sometimes lands files somewhere other than the intended target. Directory listings or a follow-up read confirm it.

## Key Vulnerabilities

### Path Traversal Bypasses

**Encodings.** Single and double URL encoding, mixed case, UTF-16 or Unicode conversion where the stack actually performs it, plus normalization oddities.

**Mixed Separators.** Windows accepts both `/` and `\\`. `//` and `\\\\` collapse differently depending on the framework.

**Dot Tricks.** `....//` folds into a parent segment. Trailing dots work on Windows; trailing slashes and an appended valid extension help elsewhere.

**Absolute Path Injection.** A rooted path bypasses the join entirely.

**Alias/Root Mismatch.** An nginx alias without a trailing slash, nested inside a location, lets `../` escape. Try `/static/../etc/passwd` and the ";" variants (`..;`).

**Upstream vs Backend Decoding.** Proxies and CDNs handle `%2f` differently. Test double decoding and encoded dots.

### LFI Wrappers and Techniques

**PHP Wrappers.** `php://filter/convert.base64-encode/resource=index.php` reads source. `zip://archive.zip#file.txt`, `data://text/plain;base64`, and `expect://` (if enabled) cover most of the rest.

**Log/Session Poisoning.** Plant PHP or templating payloads in access logs, error logs, or session files, then include them.

**Upload Temp Names.** Include temporary upload files before relocation, racing the scanners. The classic PHP phpinfo() chain pairs a multipart POST to an upload endpoint with a concurrent `include` of `/tmp/php[A-Z0-9]{6}`: phpinfo() discloses each request's tmp_name before GC removes it, so any LFI plus a reachable phpinfo becomes RCE even when no upload directory is served.

**Proc and Caches.** `/proc/self/environ` and framework-specific caches often hold readable secrets.

**Legacy Tricks.** Older stacks still suffer null-byte (`%00`) truncation and path length truncation.

### Template Engines

PHP include/require leads the list, then Smarty/Twig/Blade with dynamic template names. Java brings JSP/FreeMarker/Velocity; Node.js brings ejs/handlebars/pug. Follow any dynamic template resolution that user input feeds (theme/lang/template).

### RFI Conditions

**Requirements.** Remote includes (`allow_url_include`/`allow_url_fopen` in PHP), a custom fetcher that evals or executes whatever it retrieves, or an SSRF-to-exec bridge.

**Protocol Handlers.** http, https, ftp, plus language-specific stream handlers.

**Exploitation.** Host the smallest payload that proves code runs. OAST beacons and deterministic output beat heavyweight shells. When remote includes are off, chain with upload or log poisoning.

### Archive Extraction (Zip Slip)

Entries that carry `../` or absolute paths escape the extraction directory. Test zip/tar/tgz/7z, and check symlink handling and path canonicalization before anything is written. Impact ranges from overwritten configs and templates to webshells dropped in directories that get served.

### File Write to Execution

Characterize the write primitive before choosing a payload:

- Does it create, overwrite, or append, and is the replace atomic or streamed?
- Is the path absolute or relative, and do you control directory, filename, extension, and bytes?
- Does encoding, newline conversion, templating, compression, or report generation run before the write?
- What permissions does the target process hold, and are symlinks followed?
- Does loading happen immediately, and what else does it need: hot reload, cache invalidation, restart, scheduled task, or user action?

Then inventory the generic execution and influence surfaces:

- view/template search paths and implicit rendering
- module, controller, plugin, package, or class autoload directories
- application bootstrap files and language package initializers
- server or user configuration that changes handler or interpreter behavior
- job definitions, hooks, startup scripts, cron/task inputs, and CI workspace files
- logs, sessions, caches, generated sources, and compiled-template directories that later get included or evaluated

Web reachability is optional. An HTTP extension allowlist can block `/path/payload.ext` while an internal view engine, autoloader, or interpreter still opens and executes that same file through a clean route. Public request filtering and internal file resolution are two separate security boundaries.

Probe the search order with marker files or filesystem traces. Trigger the ordinary route or action that causes internal resolution. Note whether the framework creates, compiles, caches, or executes the artifact, and which reload condition that takes.

## Testing Methodology

1. **Inventory file operations** - Map every filesystem touchpoint in scope: downloads, previews, templates, logs, exports and imports, report engines, uploads, and archive extractors.
2. **Identify input joins** - At each touchpoint, locate where attacker data meets a trusted base: path joins (base + user), include/require/template loads, resource fetchers, and archive extract destinations.
3. **Probe normalization** - Walk the separators, encodings, double decodes, case folding, and trailing dots or slashes the stack applies.
4. **Compare behaviors** - Put the web server's reading next to the application's and note where they diverge.
5. **Characterize writes** - Establish create/overwrite/append, how much of the path and bytes you control, the permissions involved, and what triggers a reload.
6. **Map resolvers** - Treat template and view search paths, autoloaders, plugins, configs, and jobs as surfaces in their own right, separate from direct file serving.
7. **Escalate** - Move from disclosure (read) to influence (write/extract/include), then to execution through a resolver or interpreter you proved.

## Validation

1. Pair a minimal out-of-root read (`/etc/hosts` is enough) with an in-root control on the same endpoint.
2. For LFI, include a benign local file or show harmless wrapper output (`php://filter` base64 of index.php).
3. For RFI, prove the fetch with OAST or output you control, and keep the payload non-destructive.
4. For Zip Slip, craft an archive with `../` entries, then read back a marker written outside the target.
5. For file-write chains, show the canary at the intended path first, then show the normal resolver loading it; note any cache or reload requirement.
6. Record before and after paths, the exact requests, and content hashes or lengths so another operator can repeat it.

## False Positives

- In-app virtual paths that never touch a filesystem, with content served from a DB or object store
- Normalization followed by canonicalization and an allowlist/root constraint
- Wrappers disabled and includes restricted to constant templates
- Extractors that sanitize entry paths and enforce the destination directory

## Impact

- Disclosure of configuration or source that hands over credentials and keys
- Code execution via included attacker content or a rewritten template
- Persistence in served directories; lateral movement on leaked secrets
- Supply-chain exposure when report or template engines execute files an attacker influenced

## Pro Tips

1. When content is masked, content-length and ETag still tell you something. Reading a small canonical file such as hosts keeps the noise down.
2. Decoding and normalization order differs between proxy/CDN and app, particularly for `%2f` and `%2e`. Test each layer alone.
3. Try `php://filter` base64 probes before destructive LFI payloads, and enumerate logs and sessions you can read.
4. Synthetic archives make extraction testing safe: include symlinks and deep `../` chains.
5. Keep the PoC small and the evidence hard (hashes, paths). Filesystem DoS only adds noise.
6. If direct execution is blocked, enumerate internal search paths before rating the issue low.

## Summary

Remove user control over paths wherever possible. When that is not possible, canonicalize, allowlist, forbid remote schemes, and restrict interpreters and extractors. Apply the same normalization at the boundary closest to the IO.
