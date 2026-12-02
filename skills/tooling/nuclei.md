---
name: nuclei
description: How to invoke Nuclei precisely, choose templates deliberately, and keep high-throughput runs inside bounded, predictable limits.
---

# Nuclei Command Reference

Upstream references:
- https://docs.projectdiscovery.io/opensource/nuclei/running
- https://docs.projectdiscovery.io/opensource/nuclei/mass-scanning-cli
- https://github.com/projectdiscovery/nuclei

Invocation form:
`nuclei [flags]`

## Input

`-u, -target <url>` takes exactly one URL; `-l, -list <file>` takes a file of targets. When the file is not plain text, `-im, -input-mode <mode>` names the format: list, burp, jsonl, yaml, openapi, or swagger.

## Template choice

Four levers decide which checks fire. `-as, -automatic-scan` picks templates from the technology it detects. `-t, -templates <path|tag>` takes template paths you name yourself. `-tags <tag1,tag2>` filters by tag, and `-s, -severity <critical,high,...>` keeps only the severities listed.

## Output

`-silent` prints findings and nothing else. `-j, -jsonl` switches to JSONL, `-o <file>` sends it to disk, and `-stats` emits scan statistics at intervals while the run continues.

## Rate and reach

`-rl, -rate-limit <n>` sets the request-per-second ceiling for the whole run. `-c, -concurrency <n>` says how many templates execute at once, and `-bs, -bulk-size <n>` says how many hosts each template works through in parallel. `-timeout <seconds>` bounds a request and `-retries <n>` bounds retries after a failure. `-ni, -no-interactsh` switches OAST/interactsh callbacks off.

Automation default:
`nuclei -l targets.txt -as -s critical,high -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -silent -j -o nuclei.jsonl`

Worked invocations:
- Severity-limited sweep:
  `nuclei -u https://target.tld -s critical,high -silent -o nuclei_high.txt`
- List-driven run with stated limits:
  `nuclei -l targets.txt -as -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -j -o nuclei.jsonl`
- Tag-selected templates:
  `nuclei -l targets.txt -tags cve,misconfig -s critical,high,medium -silent`
- Hand-picked template directories:
  `nuclei -l targets.txt -t http/cves/ -t dns/ -rl 30 -c 10 -bs 10 -j -o nuclei_templates.jsonl`
- Repeatable run without OAST:
  `nuclei -l targets.txt -as -s critical,high -ni -stats -rl 30 -c 10 -bs 10 -timeout 10 -retries 1 -j -o nuclei_no_oast.jsonl`

Correctness essentials:
- Template choice always gets narrowed somehow, through `-as`, `-t`, or `-tags`. A sweep with no filter is not acceptable.
- `-rl`, `-c`, and `-bs` are stated on every run, so resource use stays predictable.
- `-ni` goes in whenever outbound interactsh/OAST traffic is neither expected nor permitted.
- Automation writes structured output via `-j -o <file>`.

Operating guidance:
- Filter first by severity, tag, or template, so the run can be explained to whoever reads it.
- Leave `-retries 1` alone unless transport instability has actually been shown.
- Skip `-h`/`--help` during normal work; reach for it only when genuinely stuck.

When a run goes wrong:
- Throughput dropping? Bring `-c/-bs` down first, and consider `-rl` only after that.
- Findings empty when you expected some? Check how templates were selected: `-as` versus explicit `-t/-tags`.
- Run stretching on? Cut the target set and tighten the template/severity filters.

If a flag is unclear, run web_search with:
`site:docs.projectdiscovery.io nuclei <flag> running`
