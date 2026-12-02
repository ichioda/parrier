---
name: nmap
description: Nmap CLI syntax as written in the manual, a two-pass scanning habit, and bounded scan patterns that behave inside a sandbox.
---

# Nmap Command Reference

Upstream references:
- https://nmap.org/book/man-briefoptions.html
- https://nmap.org/book/man.html
- https://nmap.org/book/man-performance.html

Invocation form:
`nmap [Scan Type(s)] [Options] {target specification}`

## Scan type

`-sS` sends SYNs and wants root or another privileged path to the socket. `-sT` falls back to a full TCP connect and works without that privilege. `-sV` fingerprints service versions, and `-sC` runs the default NSE script set.

## Port selection

`-p <ports>` names ports by hand (`-p-` means every TCP port). `--top-ports <n>` sweeps the n most common ones instead. `--open` then filters the report to hosts with something listening.

## Discovery and DNS

`-n` skips name resolution entirely. `-Pn` skips host discovery, which is what you want when ICMP/ping gets filtered.

## Speed and bounds

`-T<0-5>` picks a timing template (`-T4` is the usual pick). `--max-retries <n>` caps packet retransmission. `--host-timeout <time>` abandons hosts that crawl, and `--script-timeout <time>` bounds how long NSE scripts may run.

## Artifacts

`-oA <prefix>` writes normal, XML, and grepable output in one pass.

Automation default:
`nmap -n -Pn --open --top-ports 100 -T4 --max-retries 1 --host-timeout 90s -oA nmap_quick <host>`

Worked invocations:
- Fast first pass:
  `nmap -n -Pn --top-ports 100 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Tiny pass over the ports that matter:
  `nmap -n -Pn -p 22,80,443,8080,8443 --open -T4 --max-retries 1 --host-timeout 90s <host>`
- Service and script enrichment on ports already found:
  `nmap -n -Pn -sV -sC -p <comma_ports> --script-timeout 30s --host-timeout 3m -oA nmap_services <host>`
- When you have no root:
  `nmap -n -Pn -sT --top-ports 100 --open --host-timeout 90s <host>`

Correctness essentials:
- Say what the target scope is before anything else, every time.
- Two passes, in order: discover first, enrich second.
- Carry a timeout boundary through `--host-timeout`; once NSE scripts are involved, add `--script-timeout` too.
- Keep discovery narrow. Use explicit important ports or a small `--top-ports` profile unless wider coverage was explicitly asked for.
- Inside a sandbox, exhaustive sweeps (`-p-`, a very high `--top-ports`, wide host ranges) are off the table unless the task demands them.
- Do not flood the target. The smallest port set that can answer the question is where to start.
- Broad port discovery belongs to `naabu`; `nmap` stays for scoped verification and enrichment.

Operating guidance:
- Automation carries `-n` by default, so DNS lookups do not slow things down.
- `-oA` keeps artifacts reusable later.
- Try `-p 22,80,443,8080,8443` or `--top-ports 100` before reaching for anything larger.
- Skip `-h`/`--help` during routine work; use it only when truly needed.

When a run goes wrong:
- A host that looks down? Re-run with `-Pn`.
- Scan hanging? Shrink scope (`-p` or a smaller `--top-ports`) and drop retries.
- Scripts dragging on? Add `--script-timeout`.

If a flag is unclear, run web_search with:
`site:nmap.org/book nmap <flag>`
