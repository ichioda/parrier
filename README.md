<div align="center">

![parrier](assets/banner.png)

**Autonomous black-box AI pentester.**

![status](https://img.shields.io/badge/status-alpha-FF4B3E?style=flat-square&labelColor=0d0d0d) ![license](https://img.shields.io/badge/license-PolyForm_NC-2b2b2b?style=flat-square&labelColor=0d0d0d) ![scope](https://img.shields.io/badge/scope-black--box-2b2b2b?style=flat-square&labelColor=0d0d0d) ![docker](https://img.shields.io/badge/docker-compose_v2-2b2b2b?style=flat-square&labelColor=0d0d0d&logo=docker&logoColor=white)

![Web](https://img.shields.io/badge/Web-2b2b2b?style=flat-square&logo=googlechrome&logoColor=white&labelColor=2b2b2b) ![API](https://img.shields.io/badge/API-2b2b2b?style=flat-square&logo=openapiinitiative&logoColor=white&labelColor=2b2b2b) ![Host](https://img.shields.io/badge/Host-2b2b2b?style=flat-square&logo=linux&logoColor=white&labelColor=2b2b2b) ![Android](https://img.shields.io/badge/Android-2b2b2b?style=flat-square&logo=android&logoColor=white&labelColor=2b2b2b)

**[parrier.udp.re](https://parrier.udp.re)** · [Install](#install) · [Console](#console) · [Android](#android) · [Proxy pool](#proxy-pool) · [Config](#configuration) · [Safety](#safety)

</div>

---

> [!NOTE]
> Alpha software. Expect bugs, and breaking changes to the CLI, configuration, run
> artifacts and report format between releases.

> [!IMPORTANT]
> Parrier attacks systems. Use it only on targets you own or are authorized in writing to
> test.

---

## What it does

A lead agent plans, workers run the tests, and nothing is reported until it is reproduced.
Everything runs in disposable containers, never on your machine.

- **Proof first.** Suspicions stay leads. Medium and above need proven impact.
- **Web, API, host.** Crawling, recon, injection and auth probes, identity replay across roles.
- **Android.** APK analysis, Frida hooks, SSL unpinning, traffic capture.
- **Proxy pool.** Rotates your own proxies when a site blocks the agent.
- **Any model, set up in the console.** 13 provider presets, live model lists per key, a model per agent role, budget caps.
- **Reports.** Markdown, JSON and CSV, one file per finding.

---

## Install

Needs Docker with Compose v2. The installer pulls the published images and adds a
`parrier` launcher to `~/.parrier`; nothing else lands on your machine.

```bash
# Linux / macOS
curl -fsSL https://parrier.udp.re/install | sh
```

```powershell
# Windows (PowerShell)
irm https://parrier.udp.re/install | iex
```

Then open the console and connect a model:

```bash
parrier chat
```

Type `/model`, pick a provider (DeepSeek, OpenRouter, Anthropic, Kimi, GLM and 8 more),
paste your key and choose from the models it can reach. Keys, prices and per-role
models are saved for next time. Then paste a target, add a task if you want, press
<kbd>Enter</kbd>.

`parrier update` installs the latest release. Full guide:
[parrier.udp.re](https://parrier.udp.re/start/quick-start/). For scripts and CI, set
`PARRIER_MODEL` and `PARRIER_API_KEY` instead.

To run from source instead, clone the repo and use `./parrier.sh build` then
`./parrier.sh chat` (`./parrier.ps1` on Windows).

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
parrier -t android://com.example.app
parrier apk /targets/app.apk
parrier devices                  # adb devices
parrier android setup            # install frida-server
parrier android proxy-clear      # remove a leftover device proxy
parrier --resume <run-name>
```

Flags: `--scan-mode quick|standard|deep`, `--instruction`, `--max-budget`, `--max-turns`,
`--model`, `--attach`, `--run-name`, `--output`. Parrier runs in a container, so paths are
container paths: a file copied to `~/.parrier/targets/` (`targets/` in a source checkout)
is `/targets/<file>`, read-only, and a run is resumed by its folder name. From source, use
`./parrier.sh` in place of `parrier`.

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
    Proxy --> Sandbox[(Sandbox containers)]
    Sandbox --> Target[(Authorized target)]
    W1 & W2 & W3 -->|leads · findings · coverage| State[(Run state)]
    State --> Report[[Report]]
```

About 80 markdown playbooks in `skills/` guide the agents. Add yours in `skills/custom/`.

---

## Android

Target `android://<package>` or an APK. Device access uses your host's adb. A rooted
device or emulator is needed for the dynamic tools.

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
(8 s default, 120 s max). Use your own Caido with `PARRIER_CAIDO_URL`.

---

## Proxy pool

When a site answers 403, 429 or times out, the agent asks for another proxy and retries.
It only ever sees an opaque ID, never a URL or credential.

- Add and test proxies in `/proxy`. A test is a real request; only 2xx and 3xx pass.
- `single` mode fails over. `pool` mode rotates.
- Three reported blocks retire a proxy. It is re-tested after 10 minutes.
- Stored in a `0600` file. For scripts, set `PARRIER_PROXY_POOL`.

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

The console's `/model` and `/settings` panels set all of this and remember it. For
headless runs, scripts and CI, the launcher passes your `PARRIER_*` variables into the
container. All options are in [`internal/config/config.go`](internal/config/config.go).

| Variable | |
| --- | --- |
| `PARRIER_MODEL` `PARRIER_API_KEY` `PARRIER_API_BASE` | Model and credentials |
| `PARRIER_MAX_BUDGET` | Spend cap, USD |
| `PARRIER_OPSEC_POSTURE` | `quiet` `balanced` `loud` |
| `PARRIER_PRIVACY` | `mask` hides hosts, emails and IPs from the model |
| `PARRIER_TARGET_ALLOW` `PARRIER_TARGET_BANS` | Scope |
| `PARRIER_APPROVAL_POLICY` | JSON, e.g. `{"mode":"supervised"}`; modes `auto` `supervised` `manual` |

---

## Safety

- Commands run in short-lived containers behind an allowlisting `docker-proxy`. See
  [docs/CONTAINER.md](docs/CONTAINER.md).
- Nothing is banned by default. Set your scope.
- Destructive commands are always refused. Risky ones can wait for your approval.
- Privacy masking is described in [docs/PRIVACY.md](docs/PRIVACY.md).

---

## Development

```bash
./parrier.sh dev     # build the working tree and open the console
make check           # the full quality gate, same as CI
```

Before contributing, read [AGENTS.md](AGENTS.md), [docs/STATE.md](docs/STATE.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

More: [parrier.udp.re](https://parrier.udp.re) · [docs/RUNTIME.md](docs/RUNTIME.md) · [docs/TRANSCRIPT.md](docs/TRANSCRIPT.md)

---

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Free for personal use, research, education,
nonprofits and government institutions.
