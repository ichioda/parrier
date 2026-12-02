---
name: ffuf
description: ffuf fuzzing syntax, matcher and filter strategy, plus defaults that work with no operator at the console.
---

# ffuf Command Reference

Upstream docs:
- https://github.com/ffuf/ffuf

Invocation form:
`ffuf -w <wordlist> -u <url_with_FUZZ> [flags]`

## Where payloads go

`-u <url>` is the request destination and carries `FUZZ` inside it. `-w <wordlist>` supplies the payloads; a named keyword binds through `-w file:KEYWORD`. `-H <header>` adds headers, and `-X <method>` with `-d <body>` fuzzes something other than GET.

## What counts as a hit

Four settings decide the answer. `-mc <codes>` keeps the status codes you name, `-fc <codes>` discards them, and `-fs <size>` drops responses by body size. `-ac` calibrates automatically, which cancels wildcards and soft-404s before you start reading hits.

## Pace and scope

`-t <n>` sets parallel threads and `-rate <n>` sets requests per second. `-timeout <seconds>` bounds a request, and `-ignore-body` stops ffuf fetching response bodies at all. `-recursion` with `-recursion-depth <n>` walks into discovered paths repeatedly.

## Execution and output

`-noninteractive` switches the interactive console off. `-x <proxy_url>` pushes traffic through an upstream proxy, HTTP or SOCKS. `-o <file> -of <json|ejson|md|html|csv|ecsv>` picks a structured result format and destination.

Automation baseline that stays agent-safe:
`ffuf -w wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403,405 -ac -t 20 -rate 50 -timeout 10 -noninteractive -of json -o ffuf.json`

Recurring recipes:
- Plain path fuzzing:
  `ffuf -w /path/wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403 -ac -t 40 -rate 200 -noninteractive`
- Virtual-host fuzzing:
  `ffuf -w vhosts.txt -u https://target.tld -H 'Host: FUZZ.target.tld' -fs 0 -ac -noninteractive`
- One parameter value:
  `ffuf -w values.txt -u 'https://target.tld/search?q=FUZZ' -mc all -fs 0 -ac -t 30 -noninteractive`
- POST body fuzzing:
  `ffuf -w payloads.txt -u https://target.tld/login -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=admin&password=FUZZ' -fc 401 -noninteractive`
- Recursive discovery:
  `ffuf -w dirs.txt -u https://target.tld/FUZZ -recursion -recursion-depth 2 -ac -t 30 -noninteractive`
- Through an intercepting proxy:
  `ffuf -w wordlist.txt -u https://target.tld/FUZZ -x http://127.0.0.1:48080 -mc 200,301,302,403 -ac -noninteractive`

Rules that keep results trustworthy:
- `FUZZ` lands exactly where mutation belongs: URL, header, or body.
- A `KEYWORD` bound through `-w file:KEYWORD` must likewise appear in the URL, header, or body.
- Anything a script or agent starts needs `-noninteractive`; without it, ffuf's console mode swallows the shell commands chained after it.
- Deterministic downstream parsing comes from `-of json -o <file>`.

Operating conventions:
- Pick the matcher and filter set on purpose (`-mc/-fc/-fs`) instead of treating default output as a result set.
- Open conservative on `-rate` and `-t`, then raise them once the target has shown it can absorb more.
- Leave `-h`/`--help` alone during normal execution unless there is truly no alternative.

Wordlist ladder, quiet to loud:
1. `raft-small-words.txt` / `common.txt` (SecLists): the opening pass on any host you have not met before.
2. `directory-list-2.3-small.txt`: worth reaching for once that opening pass turned up real content.
3. Stack-shaped lists (`nginx.txt`, `apache.txt`, `raft-large-*`): earned only after fingerprinting names the stack.
4. Words harvested from the target (JS bundles, docs, repo names) beat any shipped list at any size. Mine those first, fuzz from the harvest, and keep the generic lists as fallback.

Killing false positives, in order:
- First `-ac`, so the wildcard and soft-404 baseline calibrates away.
- Second `-fs <size>,<size>`, given the body sizes behind most of the junk. An initial `-of json` run shows them; two or three sizes usually account for the bulk, and those are the soft-404s.
- Third `-fc 404`, or restrict instead via `-mc 200,204,301,302,307,401,403`. For content discovery, `-mc all` is never the answer.
- Hits that still share a uniform title need two or three hand checks before the size class as a whole counts as real.

Backups and stray sensitive files are cheap and high-yield, so sweep each web root:
`ffuf -w backups.txt -u https://target.tld/FUZZ -mc 200,206,301,403 -ac -noninteractive`

Hand-pick a few extensions worth trying every time: `.bak`, `.old`, `.swp`, `.save`, `~`, `.env.bak`, `web.config.bak`, `index.php.bak`. Then add `.git/HEAD`, `.svn/entries`, `.DS_Store`, and plain `.env`. One short list, one pass. Findings of this kind cost little to hunt down and hurt plenty.

When something breaks:
- Interactive mode appearing means `C-c` first, then the same command again with `-noninteractive`.
- Response noise running high is a cue to tighten `-mc`/`-fc`/`-fs`, not to add load.
- A run dragging past its budget wants a lower `-rate/-t` and a tighter scope.

Should a flag's behavior stay unclear, search:
`site:github.com/ffuf/ffuf <flag> README`

For enumerating paths and files there is also `dirsearch -u <url> -e php,html,js,json`, which brings curated wordlists, sane defaults, and recursion out of the box. Choose ffuf when one input position (header, body, vhost) needs surgical fuzzing or the filters must be exact; choose dirsearch for a fast broad sweep with zero setup.
