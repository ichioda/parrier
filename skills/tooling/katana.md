---
name: katana
description: Katana crawler syntax, how depth, JS parsing, and known-file modes behave, plus concurrency settings that stay stable.
---

# Katana Command Reference

Upstream references:
- https://docs.projectdiscovery.io/opensource/katana/usage
- https://docs.projectdiscovery.io/opensource/katana/running
- https://github.com/projectdiscovery/katana

Invocation form:
`katana [flags]`

## Seeds

`-u, -list <url|file>` takes one URL or a file of them.

## Depth and JavaScript

`-d, -depth <n>` says how many link hops the crawl may take. `-jc, -js-crawl` pulls endpoints out of inline and external JS. `-jsl, -jsluice` adds the heavier jsluice pass; it costs memory.

## Known files

`-kf, -known-files <all|robotstxt|sitemapxml>` harvests well-known files, and only those three values fit the mode.

## Volume and scope

`-fs, -field-scope <dn|rdn|fqdn|regex>` decides which hosts stay in scope; the default `rdn` means the root domain and ALL of its subdomains. `-mdp, -max-domain-pages <n>` allots pages per domain and is unlimited unless set. `-fsu, -filter-similar` folds near-duplicate URLs together (e.g. /users/123 and /users/456). `-ct, -crawl-duration <s|m|h|d>` caps total crawl wall-clock time.

## Pacing

`-c, -concurrency <n>` sizes the fetch worker pool, `-p, -parallelism <n>` says how many seed targets are processed at once, and `-rl, -rate-limit <n>` sets a throttle ceiling on request volume. `-timeout <seconds>` bounds a single request, `-retry <n>` says how many repeats after a failure, and `-mrs, -max-response-size <bytes>` caps how many response bytes get read (default 4194304).

## Record shape

`-f, -field <url|path|...>` restricts output to one field (e.g. `-f url` gives plain URLs). `-or, -omit-raw` leaves raw requests/responses out of JSONL records and `-ob, -omit-body` keeps bodies out. `-ef, -extension-filter <list>` is an extension blacklist. `-silent`, `-j, -jsonl`, and `-o <file>` set quiet mode, JSONL mode, and the destination.

## Headless

`-hl, -headless` turns on the hybrid headless crawler. `-sc, -system-chrome` drives the machine's own Chrome build, `-ho, -headless-options <csv>` passes extra Chrome flags as CSV (proxy-server, for instance), and `-cdd, -chrome-data-dir <dir>` pins a persistent browser profile/session directory. `-nos, -no-sandbox` disables the sandbox, `-noi, -no-incognito` skips incognito, and `-xhr, -xhr-extraction` puts XHR endpoints into the JSONL stream. `-tlsi, -tls-impersonate` is JA3/TLS impersonation, still experimental. `-proxy <http|socks5 proxy>` sends traffic through a named proxy.

Automation baseline that stays agent-safe:
`mkdir -p crawl && katana -u https://target.tld -d 3 -ct 10m -mdp 2000 -fsu -jc -kf robotstxt -c 10 -p 10 -rl 50 -timeout 10 -retry 1 -ef png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,map -silent -j -o crawl/katana.jsonl`

Recurring recipes:
- Crawl baseline, fast:
  `katana -u https://target.tld -d 3 -jc -silent`
- Deeper pass that reads JS (aim it narrow, hold the time bound):
  `katana -u https://target.tld -d 5 -ct 15m -jc -jsl -kf all -c 10 -p 10 -rl 50 -o katana_urls.txt`
- Several targets, JSONL out:
  `katana -list urls.txt -d 3 -jc -silent -j -o katana.jsonl`
- Headless crawl on local Chrome:
  `katana -u https://target.tld -hl -sc -nos -xhr -j -o crawl/katana_headless.jsonl`
- Headless crawl behind a proxy:
  `katana -u https://target.tld -hl -sc -ho proxy-server=http://127.0.0.1:48080 -j -o crawl/katana_proxy.jsonl`

Rules that keep results trustworthy:
- `-kf` accepts three values and no others: `all`, `robotstxt`, `sitemapxml`.
- Headless crawling goes through the documented `-hl` switch.
- `-proxy` wants exactly one URL string (for example `http://127.0.0.1:8080`).
- Write `-ho` options as a comma-separated list (example: `-ho --disable-gpu,proxy-server=http://127.0.0.1:8080`).
- Whenever `-kf` is in play, depth has to reach `-d 3`, or known-file lower bounds get missed.
- The parent directory must already exist before `-o` writes into it.

Volume discipline. Katana applies NO default page cap, so budget for it:
- Constrain scope and volume together: `-fs fqdn` (or a `-cs`/`-cos` regex) keeps the crawl off sibling subdomains, `-mdp <n>` allots pages per domain, `-fsu` merges look-alike URLs, and `-ct`/`-d` bound time and depth.
- Make each record smaller. JSONL is verbose by default, and a plain URL list from `-f url` beats `-j` when endpoints are all you need. Inside JSONL, drop raw with `-or`, drop bodies with `-ob`, then lower `-mrs` so each response reads fewer bytes.
- Hold `-jsl`, `-kf all`, and larger `-d` for a target you have already narrowed. On big sites they multiply output fast.
- Distill, then delete. Once the crawl ends, keep only the useful part: `katana ... -f url -o urls.txt` for a URL dump, `sort -u` for a deduplicated list, or notes on the paths worth remembering. Then throw the raw crawl file or directory away. Large raw crawls have no business sticking around after distillation.
- `du -sh <out>` shows quickly whether the crawl ballooned. When the total dwarfs the scope, rerun with `-fs`/`-mdp`/`-fsu`/`-d`/`-ct` tightened rather than keeping it.

Operating conventions:
- Explicit values for `-d`, `-c`, `-p`, and `-rl` are what make a run reproducible.
- Add `-ef` up front, so static-file noise is reduced before fuzzing begins.
- Where only Katana's traffic should traverse a proxy, the `-proxy` flag beats environment proxy variables.
- Keep `-hc` for one-off diagnostics; routine crawl loops should not touch it.
- Leave `-h`/`--help` alone on routine runs unless there is truly no alternative.

When something breaks:
- A crawl overrunning its budget wants a lower `-d`, optionally plus `-ct`.
- Memory spiking is the cue to drop `-jsl` and lower `-c/-p`.
- Chrome errors during headless mode mean removing `-sc` or installing system Chrome.
- Noisy output responds to a tighter scope plus `-ef` filters.

Should a flag's behavior stay unclear, search:
`site:docs.projectdiscovery.io katana <flag> usage`

Also in the sandbox: more crawlers and JS endpoint tooling.
- `gospider -s https://target.tld -d 3 -c 10 -t 20` is a second crawler. It
  catches what Katana overlooks on odd sites, so run it as a follow-up pass
  whenever Katana's output looks thin.
- Two more: `~/tools/JS-Snooper/js_snooper.sh <domain>` and
  `~/tools/jsniper.sh/jsniper.sh <domain>`. Hand either one a bare domain and it
  runs its own JS discovery (jsniper chains httpx + katana + nuclei file
  templates). Useful when you want a fast sweep for endpoints, keys, and secrets
  across whatever JS the domain serves, with none of the wiring.
