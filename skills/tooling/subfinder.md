---
name: subfinder
description: Subfinder passive subdomain discovery — invocation form, source controls, and output shapes that drop straight into a pipeline.
---

# Subfinder Command Reference

Upstream references:
- https://docs.projectdiscovery.io/opensource/subfinder/usage
- https://docs.projectdiscovery.io/opensource/subfinder/running
- https://github.com/projectdiscovery/subfinder

Invocation form:
`subfinder [flags]`

## Input

One domain goes in through `-d <domain>`. A file of domains goes in through `-dL <file>`.

## Sources

`-all` opens up every source available, and `-recursive` admits the sources that recurse. To pick sources yourself, `-s <sources>` restricts to the named ones while `-es <sources>` removes them from the pool.

## Output

`-silent` keeps the result terse. `-o <file>` writes it out, and `-oJ, -json` switches to JSONL. `-cs, -collect-sources` attaches per-source metadata, but only in `-oJ` output. `-nW, -active` narrows the list to subdomains that actually resolve.

## Pacing and routing

`-rl <n>` caps requests per second across sources; `-rls <source=n/s,...>` does the same per source. `-proxy <http://host:port>` sends source queries through a proxy. `-timeout <seconds>` bounds a single request and `-max-time <minutes>` bounds the whole enumeration.

Automation default:
`subfinder -d example.com -all -recursive -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl`

Worked invocations:
- Passive enumeration, no extra source knobs:
  `subfinder -d example.com -silent -o subs.txt`
- Widest source coverage:
  `subfinder -d example.com -all -recursive -silent -o subs_all.txt`
- Several domains in one pass:
  `subfinder -dL domains.txt -all -recursive -rl 20 -silent -o subfinder_out.txt`
- JSONL with per-source attribution:
  `subfinder -d example.com -all -oJ -cs -o subfinder_sources.jsonl`
- Enumeration behind a proxy:
  `subfinder -d example.com -all -recursive -proxy http://127.0.0.1:48080 -silent -oJ -o subfinder_proxy.jsonl`

Correctness essentials:
- `-cs` carries no effect outside JSON output, so it needs `-oJ` beside it.
- Plenty of sources demand API keys in the provider config. A thin list can mean the configuration is thin, not that the target is quiet.
- `-nW` resolves and filters, so passive-only hits disappear when you use it.
- Walk passive first, then confirm with `httpx`.

Operating guidance:
- Spell out output files whenever results feed `httpx` or `nuclei`.
- Reach for `-rl/-rls` once providers start throttling hard.
- Skip `-h`/`--help` for ordinary tasks; use it only when truly required.

When a run goes wrong:
- Short on results? Rerun with `-all`, then check provider config and API keys.
- Provider errors showing up? Bring `-rl` down and set `-rls` per source.
- The run dragging on? Shrink the scope, or split the domain list into batches.

If a flag is unclear, run web_search with:
`site:docs.projectdiscovery.io subfinder <flag> usage`
