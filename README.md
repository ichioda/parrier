<div align="center">

![parrier: a white-shark girl in a fencing jacket resting by the sea](assets/banner.jpg)

**An autonomous black-box pentester that only reports what it can prove.**

![status](https://img.shields.io/badge/status-alpha-FF4B3E?style=flat-square&labelColor=0d0d0d) ![license](https://img.shields.io/badge/license-PolyForm_NC-2b2b2b?style=flat-square&labelColor=0d0d0d) ![scope](https://img.shields.io/badge/scope-black--box-2b2b2b?style=flat-square&labelColor=0d0d0d) ![docker](https://img.shields.io/badge/docker-compose_v2-2b2b2b?style=flat-square&labelColor=0d0d0d&logo=docker&logoColor=white)

![Web](https://img.shields.io/badge/Web-2b2b2b?style=flat-square&logo=googlechrome&logoColor=white&labelColor=2b2b2b) ![API](https://img.shields.io/badge/API-2b2b2b?style=flat-square&logo=openapiinitiative&logoColor=white&labelColor=2b2b2b) ![Host](https://img.shields.io/badge/Host-2b2b2b?style=flat-square&logo=linux&logoColor=white&labelColor=2b2b2b) ![Android](https://img.shields.io/badge/Android-2b2b2b?style=flat-square&logo=android&logoColor=white&labelColor=2b2b2b)

**[parrier.udp.re](https://parrier.udp.re)** · [Install](#install) · [Dashboard](#dashboard) · [MCP servers](#bring-your-own-tools-mcp) · [Console](#console) · [Android](#android) · [Config](#configuration) · [Safety](#safety)

</div>

---

> [!NOTE]
> Alpha software. Expect bugs, and breaking changes to the CLI, configuration, run
> artifacts and report format between releases.

> [!IMPORTANT]
> Parrier attacks systems. Use it only on targets you own or have written permission to
> test.

---

Give Parrier a target and, if you like, a goal. A lead agent studies the target, plans the
assessment and hands the work to specialist workers: recon, exploitation, validation. They
test the target the way a human would, from the outside, with no source code. A suspicion
stays a lead until a worker reproduces it, so the report lists what was proven, with the
request that proves it.

Every command runs in a disposable, locked-down container. Nothing runs on your machine
except Docker.

![The Parrier dashboard with three scans: two running, one waiting for approval](assets/dashboard-runs.png)

<sub>Screenshots use made-up targets and data.</sub>

---

## Features

**Testing**
- **Proof before report.** Findings start as leads and are confirmed only once reproduced.
  Medium severity and above also need demonstrated impact.
- **Web, API and host.** Crawling, recon, injection and auth probes, and identity replay across
  roles and tenants to catch broken access control.
- **Android.** APK analysis, Frida hooks, SSL unpinning and traffic capture through Caido.
- **Coverage you can read.** Every surface the agents test is recorded as passed, vulnerable or
  needing follow-up, and a scan won't finish with follow-ups left open.

**Your tools, your models**
- **MCP servers.** Connect any MCP server, such as an asset inventory, an issue tracker or a
  private scanner, and describe what it is for. The agents are required to use it.
- **Any model.** 13 provider presets, live model lists per key, a different model per agent
  role, and spend caps per scan.
- **Proxy pool.** When a site blocks the agent, it rotates through your own proxies and never
  sees their addresses.

**Control**
- **Two ways in.** A web dashboard for several scans at once, and a terminal console. Both drive
  the same engine.
- **Approvals.** Run fully automatic, or have risky actions wait for you.
- **Steer a live scan.** Pause it, message the lead or any worker, redirect it, or stop one agent.
- **Privacy masking.** Hosts, emails and IPs can be replaced before anything reaches the model
  provider, and restored in the results.
- **Reports.** Markdown, JSON and CSV, one file per finding, plus a replayable event log.

---

## Install

You need Docker with Compose v2. The installer pulls the published images and puts a
`parrier` launcher in `~/.parrier`. Nothing else is installed.

```bash
# Linux / macOS
curl -fsSL https://parrier.udp.re/install | sh
```

```powershell
# Windows (PowerShell)
irm https://parrier.udp.re/install | iex
```

Start the dashboard and open <http://localhost:8787>:

```bash
parrier web
```

The first visit sets a password. Add a model provider under **Settings → Models**, paste a
target into **New run** and start.

Prefer the terminal? `parrier chat` opens the console, where `/model` sets up a provider.
`parrier update` installs the latest release. The full guide is at
[parrier.udp.re](https://parrier.udp.re/start/quick-start/). To run from source, clone the repo
and use `./parrier.sh build`, then `./parrier.sh chat` (`./parrier.ps1` on Windows).

---

## Dashboard

The dashboard runs several scans at once and queues the rest. You can follow every agent live,
answer approvals, read findings as they land and download the reports.

![A live scan: the agents, findings so far and the lead's conversation with its workers](assets/dashboard-run.png)

Each scan reads as a conversation. The lead hands out work, workers report back, and every tool
call can be opened to see what was sent and what came back. Beside it are the agents and their
spend, the to-do list the lead keeps, the findings, the coverage table and the report. A box at
the bottom lets you tell the lead, or any one worker, what to do next.

![The New run form: target, depth, approvals, model and budget](assets/dashboard-new.png)

A new run takes a target (a URL, an IP or `android://<package>`), optional instructions, a
depth, an approval mode, a model and a budget. Settings cover models and per-role assignments,
scan defaults, proxies, MCP servers, notifications to Discord, Slack or Telegram, and remote
access.

```bash
parrier web                  # start it, then open http://localhost:8787
parrier web stop             # stop it, and the scans it is running
parrier web logs             # what it is doing
parrier web reset-password   # forget the password
```

The password can only be set from `localhost`. After a reboot, run `parrier web` again. To
reach the dashboard from another machine:

- **SSH:** `ssh -L 8787:127.0.0.1:8787 user@host`, then open `http://localhost:8787`.
- **Cloudflare Tunnel:** Settings, Remote access. No account needed for a quick tunnel.
- **Tailscale:** `tailscale serve 8787` on the host, then add its name to the allowed host
  names in the same place.

Whoever gets in controls Parrier, so set the password before you open it to a network.

---

## Bring your own tools (MCP)

Your own tooling often decides whether a scan is useful: an inventory that knows which hosts
are in scope, a tracker with past reports, an internal scanner. Parrier connects to any
[Model Context Protocol](https://modelcontextprotocol.io) server and gives its tools to the
agents.

![MCP servers in Settings: an inventory, an issue tracker and a reversing helper](assets/dashboard-mcp.png)

- **Add it in the dashboard.** Give it a name, a description of what it is for, and either a
  command (`npx …`, `uvx …`) or an HTTP URL. Secrets are masked once saved. **Test** connects
  and lists its tools.
- **On for every run, or just this one.** Switch a server on in Settings to tick it for every
  new run, or tick it on the New run form. Headless runs use `--mcp name,name` or `--mcp none`.
- **The agents can't ignore it.** The lead and every worker see each server with your
  description. The lead's status shows how often each one has been called, and a scan cannot
  finish while a working server has never been used.
- **Isolated.** A command-based server runs in its own sandbox container, with the same limits
  as every other sandbox. Its secrets never reach the model.
- **Approvals apply.** Supervised runs ask before an MCP tool runs. Automatic runs don't.

Field reference and security notes: [docs/MCP.md](docs/MCP.md).

---

## Console

![The Parrier console on launch](assets/home.png)

| Command | |
| --- | --- |
| `/model` `/depth` `/posture` `/coverage` | Providers and per-role models, scan depth, traffic posture, coverage |
| `/runmode` | Full auto, or interactive with approvals |
| `/proxy` | Proxy pool |
| `/pause` `/resume` `/btw @agent <text>` `/steer <agent> <text>` `/stop-agent <agent>` | Control a live run, or one agent in it |
| `/findings` `/report` `/extend` | Results and follow-ups |
| <kbd>ctrl</kbd>+<kbd>r</kbd> · <kbd>?</kbd> | Past runs · all keys |

---

## Command line

```bash
parrier -t https://shop.lab.local --scan-mode standard --max-budget 5
parrier -t https://shop.lab.local --mcp inventory,tickets
parrier -t android://com.example.app
parrier apk /targets/app.apk
parrier devices                  # adb devices
parrier android setup            # install frida-server
parrier android proxy-clear      # remove a leftover device proxy
parrier --resume <run-name>
```

Flags: `--scan-mode quick|standard|deep`, `--instruction`, `--max-budget`, `--max-turns`,
`--model`, `--attach`, `--run-name`, `--output`, `--mcp`. Parrier runs in a container, so
paths are container paths. A file copied to `~/.parrier/targets/` (`targets/` in a source
checkout) is `/targets/<file>`, read-only. A run is resumed by its folder name. From source,
use `./parrier.sh` in place of `parrier`.

---

## How it works

```mermaid
flowchart LR
    You([You]) -->|target + task| Lead
    subgraph Engine
        Lead[Lead agent] --> W1[Recon]
        Lead --> W2[Exploit]
        Lead --> W3[Validation]
        Lead --> R[Reviewer]
    end
    W1 & W2 & W3 -->|commands| Proxy[docker-proxy<br/>allowlist]
    W1 & W2 & W3 -.->|your tools| MCP[(MCP servers)]
    Proxy --> Sandbox[(Sandbox containers)]
    Sandbox --> Target[(Authorized target)]
    W1 & W2 & W3 -->|leads · findings · coverage| State[(Run state)]
    State --> Report[[Report]]
```

The lead plans and decides. Workers do the testing. Before the scan ends, a read-only reviewer
checks every finding and coverage row. Every command goes through an allowlisting Docker proxy into a short-lived
sandbox. About 80 markdown playbooks in `skills/` guide the agents; add your own in
`skills/custom/`.

---

## Android

Target `android://<package>` or an APK. Device access uses your host's adb. The dynamic tools
need a rooted device or emulator.

| Tool | |
| --- | --- |
| `pull_apk` | Pull installed APKs, with sha256 |
| `hermes_decompile` | React Native bundles to readable code |
| `ensure_frida` | Install and start the pinned frida-server |
| `frida_enumerate` | Classes, methods, native modules |
| `frida_spawn_hook` `frida_attach` | Run your own script |
| `frida_script` | `unpin` · `native_unpin` · `flutter_unpin` · `bypass` · `trace` · `http_capture` · `crypto` · `storage` · `biometric` · `webview` · `ipc` (composable, e.g. `bypass,unpin`) |
| `setup_android_proxy` | Route the device through Caido and trust its CA |

The lab image adds `jadx`, `apktool`, `radare2` and `objection`. Hooks run for one window
(8 s by default, 120 s at most). To use your own Caido, set `PARRIER_CAIDO_URL`.

---

## Proxy pool

When a site answers 403 or 429, or times out, the agent asks for another proxy and retries.
It only ever sees an opaque ID, never a URL or a credential.

- Add and test proxies in the dashboard or with `/proxy`. A test is a real request, and only
  2xx and 3xx answers pass.
- `single` mode fails over. `pool` mode rotates.
- Three reported blocks retire a proxy. It is re-tested after 10 minutes.
- The pool is stored in a `0600` file. For scripts, set `PARRIER_PROXY_POOL`.

---

## Output

Runs land in `~/.parrier/runs/` (`parrier_runs/` in a source checkout).

```text
<run-name>/
├── penetration_test_report.md
├── vulnerabilities/          one file per confirmed finding
├── vulnerabilities.json · .csv
├── leads.json
├── coverage.json
└── events.ndjson             replayable timeline
```

---

## Configuration

The dashboard and the console set all of this and remember it. For headless runs, scripts
and CI, the launcher passes your `PARRIER_*` variables into the container. Every option is in
[`internal/config/config.go`](internal/config/config.go).

| Variable | |
| --- | --- |
| `PARRIER_MODEL` `PARRIER_API_KEY` `PARRIER_API_BASE` | Model and credentials |
| `PARRIER_MAX_BUDGET` | Spend cap, USD |
| `PARRIER_OPSEC_POSTURE` | `quiet` `balanced` `loud` |
| `PARRIER_PRIVACY` | `mask` hides hosts, emails and IPs from the model |
| `PARRIER_TARGET_ALLOW` `PARRIER_TARGET_BANS` | Scope |
| `PARRIER_APPROVAL_POLICY` | JSON, e.g. `{"mode":"supervised"}`; modes `auto` `supervised` `manual` |
| `PARRIER_MCP` | MCP servers for a headless run: names separated by commas, or `none` |
| `PARRIER_WEB_PORT` `PARRIER_WEB_BIND` | Dashboard port (`8787`) and the address it is published on (`127.0.0.1`) |
| `PARRIER_WEB_ALLOWED_HOSTS` | Extra host names the dashboard answers to, separated by commas |
| `PARRIER_WEB_MAX_RUNS` | Dashboard scans at the same time (`2`); the rest wait in a queue |

---

## Safety

- Commands run in short-lived containers behind an allowlisting `docker-proxy`. See
  [docs/CONTAINER.md](docs/CONTAINER.md).
- Nothing is banned by default, so set your scope.
- Destructive commands are always refused. Risky ones can wait for your approval.
- Privacy masking is described in [docs/PRIVACY.md](docs/PRIVACY.md).
- MCP servers you connect can reach anything the sandbox network can, not only the target.
  See [docs/MCP.md](docs/MCP.md).

---

## Development

```bash
./parrier.sh dev     # build the working tree and open the console
make check           # the full quality gate, same as CI
make web             # build the dashboard's pages into the binary (needs Node)
```

Before contributing, read [AGENTS.md](AGENTS.md), [docs/STATE.md](docs/STATE.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

More: [parrier.udp.re](https://parrier.udp.re) · [docs/RUNTIME.md](docs/RUNTIME.md) · [docs/MCP.md](docs/MCP.md) · [docs/TRANSCRIPT.md](docs/TRANSCRIPT.md)

---

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Free for personal use, research, education,
nonprofits and government institutions.
