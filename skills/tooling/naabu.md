---
name: naabu
description: Naabu port-scan playbook covering host inputs, scan modes, open-port verification, and throughput limits.
---

# Naabu Command Reference

Upstream references:
- https://docs.projectdiscovery.io/opensource/naabu/usage
- https://docs.projectdiscovery.io/opensource/naabu/running
- https://github.com/projectdiscovery/naabu

Invocation form:
`naabu [flags]`

## Hosts

`-host <host>` takes one target; `-list, -l <file>` reads a file of them.

## Port set

`-p <ports>` names ports and accepts ranges. `-top-ports <n|full>` picks a built-in popularity profile instead. `-exclude-ports <ports>` drops ports from whatever set the other two produce.

## Probe behaviour

`-scan-type <s|c|syn|connect>` chooses SYN or CONNECT probing. `-Pn` treats hosts as up without discovery. `-verify` re-confirms ports already reported open, which is the check to run before handing anything downstream. `-proxy <socks5://host:port>` relays through SOCKS5.

## Throughput

`-rate <n>` sets packets per second and `-c <n>` sets parallel workers. `-timeout <ms>` is the per-probe budget, expressed in milliseconds. `-retries <n>` says how many times a probe is re-sent.

## Output

`-j, -json` emits JSONL, `-silent` trims banner noise, and `-o <file>` writes results out.

Automation baseline that stays agent-safe:
`naabu -list hosts.txt -top-ports 100 -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

Recurring recipes:
- Popular ports at a bounded rate:
  `naabu -list hosts.txt -top-ports 100 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -o naabu.txt`
- Narrow web-port sweep:
  `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Single host, one-off:
  `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- SYN mode when running as root:
  `sudo naabu -list hosts.txt -top-ports 100 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`

Rules that keep results trustworthy:
- Whenever root or privileged raw-socket access is missing, `-scan-type connect` is the choice.
- `-timeout` gets an explicit value on every run. The unit is milliseconds, never seconds.
- `-rate` gets an explicit value too; otherwise scans turn unstable or noisy.
- Keep port scope narrow: named important ports, or a modest `-top-ports` figure, unless wider coverage was actually asked for.
- Do not flood the target. Start from the smallest useful port set with restrained rate and worker counts.
- `-verify` goes in before any port is handed to a downstream scanner.

Operating conventions:
- State host discovery intent openly: either `-Pn` or the default discovery behavior.
- `-j -o <file>` is the shape to use when output feeds a pipeline.
- `-p 22,80,443,8080,8443` or `-top-ports 100` first; widen only after that proves insufficient.
- Leave `-h`/`--help` alone during normal runs unless there is truly no alternative.

When something breaks:
- A privileged-socket failure means rerun with `-scan-type c`.
- Scans that crawl or drop results need `-rate` and `-c` dialed down, plus a narrower `-p`/`-top-ports` selection.
- If hosts keep showing as down, diff a run with `-Pn` against one without it.

Should a flag's behavior stay unclear, search:
`site:docs.projectdiscovery.io naabu <flag> usage`
