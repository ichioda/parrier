---
name: httpx
description: ProjectDiscovery httpx probing syntax, the probe flags that matter, and output shapes that pipelines can consume.
---

# httpx Command Reference

Upstream references:
- https://docs.projectdiscovery.io/opensource/httpx/usage
- https://docs.projectdiscovery.io/opensource/httpx/running
- https://github.com/projectdiscovery/httpx

Invocation form:
`httpx [flags]`

## Targets

`-u, -target <url>` takes one target; `-l, -list <file>` reads a list of them.

## Scheme handling

`-nf, -no-fallback` probes HTTP and HTTPS both. `-nfs, -no-fallback-scheme` stops the automatic scheme switch. Reach for the second when one scheme must be held fixed.

## What each result reports

`-sc` gives the status code. `-title` gives the page title and `-server, -web-server` gives the server header. `-td, -tech-detect` fingerprints the technologies in use, and `-fr, -follow-redirects` chases redirect chains to the end.

## Filters and paths

`-mc <codes>` whitelists response codes while `-fc <codes>` blacklists them. `-path <path_or_file>` requests specific paths, and `-p, -ports <ports>` hits ports other than the defaults. Both of those widen the surface, so keep scope tight.

## Artifacts

`-sr, -store-response` persists request/response pairs, and `-srd, -store-response-dir <dir>` decides where they land. Anything that later needs the raw response (pulling JS or routes, grepping, replaying) depends on `-sr -srd <dir>`.

## Transport

`-proxy, -http-proxy <url>` routes requests through a proxy. `-tlsi, -tls-impersonate` is experimental TLS impersonation. `-rl <n>` caps requests per second, `-t <n>` sets worker threads, `-timeout <seconds>` bounds each request, and `-retries <n>` says how many times a request is re-sent.

## Output

`-j, -json` emits JSONL, `-silent` trims banner noise, and `-o <file>` writes results to disk.

Automation baseline that stays agent-safe:
`httpx -l hosts.txt -sc -title -server -td -fr -timeout 10 -retries 1 -rl 50 -t 25 -silent -j -o httpx.jsonl`

Recurring recipes:
- Liveness plus fingerprint, fast:
  `httpx -l hosts.txt -sc -title -server -td -silent -o httpx.txt`
- Well-known admin paths:
  `httpx -l hosts.txt -path /,/login,/admin -sc -title -silent -j -o httpx_paths.jsonl`
- Both schemes at once:
  `httpx -l hosts.txt -nf -sc -title -silent`
- Virtual-host sweep:
  `httpx -l hosts.txt -vhost -sc -title -silent -j -o httpx_vhost.jsonl`
- Probing through a proxy:
  `httpx -l hosts.txt -sc -title -proxy http://127.0.0.1:48080 -silent -j -o httpx_proxy.jsonl`
- Stash responses for later content parsing:
  `httpx -l hosts.txt -fr -sr -srd recon/httpx_store -sc -title -server -cl -ct -location -probe -silent`

Rules that keep results trustworthy:
- Any output a machine will parse goes out as `-j -o <file>`.
- `-rl` and `-t` get explicit values, so throughput repeats run to run.
- Host-only input plus a need to cover both schemes means adding `-nf`.
- If only httpx traffic should traverse the proxy, use the `-proxy` flag rather than global proxy environment variables.

Operating conventions:
- `-silent` keeps output pipeline-friendly.
- Express interest in particular response classes with `-mc/-fc`.
- Leave `-h`/`--help` alone on routine runs unless there is truly no alternative.

When something breaks:
- Excessive timeouts call for lowering `-rl/-t`, raising `-timeout`, or both.
- Cluttered results are best filtered with `-fc`, or collapsed with `-fd`.
- If an HTTP service goes missing during HTTPS-only probing, rerun with `-nf` and drop `-nfs`.

Should a flag's behavior stay unclear, search:
`site:docs.projectdiscovery.io httpx <flag> usage`

Companion step: run `wafw00f <url>` to name the WAF/CDN layer guarding the
target (Akamai, Cloudflare, AWS WAF, and friends). Once httpx has confirmed
the host answers, run it a single time. Which WAF it is decides the next move:
throttle the fuzzing, shift the payload sets toward evasion, or assume blocking
and take a different route.
