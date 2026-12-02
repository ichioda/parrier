<div align="center">

![parrier](assets/banner.png)

**Autonomous black-box AI pentester.**

![status](https://img.shields.io/badge/status-alpha-FF4B3E?style=flat-square&labelColor=0d0d0d) ![license](https://img.shields.io/badge/license-PolyForm_NC-2b2b2b?style=flat-square&labelColor=0d0d0d) ![scope](https://img.shields.io/badge/scope-black--box-2b2b2b?style=flat-square&labelColor=0d0d0d) ![docker](https://img.shields.io/badge/docker-compose_v2-2b2b2b?style=flat-square&labelColor=0d0d0d&logo=docker&logoColor=white)

![Web](https://img.shields.io/badge/Web-2b2b2b?style=flat-square&logo=googlechrome&logoColor=white&labelColor=2b2b2b) ![API](https://img.shields.io/badge/API-2b2b2b?style=flat-square&logo=openapiinitiative&logoColor=white&labelColor=2b2b2b) ![Host](https://img.shields.io/badge/Host-2b2b2b?style=flat-square&logo=linux&logoColor=white&labelColor=2b2b2b) ![Android](https://img.shields.io/badge/Android-2b2b2b?style=flat-square&logo=android&logoColor=white&labelColor=2b2b2b)

[Quick start](#quick-start) · [Console](#the-console) · [Android](#android) · [Proxy pool](#proxy-pool) · [Config](#configuration) · [Safety](#safety)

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
- **Any model.** OpenAI-compatible or Anthropic, with budget caps.
- **Reports.** Markdown, JSON and CSV, one file per finding.

---

## Quick start

Needs Docker with Compose v2.

```bash
git clone <this repository> parrier && cd parrier
./parrier.sh build                              # ./parrier.ps1 on Windows

export PARRIER_MODEL="deepseek/deepseek-chat"
export PARRIER_API_KEY="<your key>"
./parrier.sh chat
```

Paste a target, add a task if you want, press <kbd>Enter</kbd>.

---

## Console

![The Parrier console on launch](assets/home.png)

| Command | |
| --- | --- |
| `/model` `/depth` `/posture` `/coverage` | Model, scan depth, traffic posture, coverage |
| `/runmode` | Full auto, or interactive with approvals |
| `/proxy` | Proxy pool |
| `/pause` `/resume` `/steer <agent> <text>` | Control a live run |
| `/findings` `/report` `/extend` | Results and follow-ups |
| <kbd>ctrl</kbd>+<kbd>r</kbd> · <kbd>?</kbd> | Past runs · all keys |

---

## Command line

```bash
./parrier.sh -t https://shop.lab.local --scan-mode standard --max-budget 5
./parrier.sh -t android://com.example.app
./parrier.sh apk ./targets/app.apk
./parrier.sh devices                  # adb devices
./parrier.sh android setup            # install frida-server
./parrier.sh android proxy-clear      # remove a leftover device proxy
./parrier.sh --resume parrier_runs/<run-name>
```

Flags: `--scan-mode quick|standard|deep`, `--instruction`, `--max-budget`, `--max-turns`,
`--model`, `--attach`, `--run-name`, `--output`. Files in `targets/` are mounted read-only.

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
| `frida_script` | `unpin` · `native_unpin` · `flutter_unpin` · `bypass` · `trace` · `http_capture` |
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

```text
parrier_runs/<run-name>/
├── penetration_test_report.md
├── vulnerabilities/          one file per confirmed finding
├── vulnerabilities.json · .csv
├── leads.json
├── coverage.json
└── events.ndjson             replayable timeline
```

---

## Configuration

Use the console, `PARRIER_*` variables, or `~/.parrier/config.json`. All options are in
[`internal/config/config.go`](internal/config/config.go).

| Variable | |
| --- | --- |
| `PARRIER_MODEL` `PARRIER_API_KEY` `PARRIER_API_BASE` | Model and credentials |
| `PARRIER_MAX_BUDGET` | Spend cap, USD |
| `PARRIER_OPSEC_POSTURE` | `quiet` `balanced` `loud` |
| `PARRIER_PRIVACY` | `mask` hides hosts, emails and IPs from the model |
| `PARRIER_TARGET_ALLOW` `PARRIER_TARGET_BANS` | Scope |
| `PARRIER_APPROVAL_POLICY` | `auto` `supervised` `manual` |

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
make check           # fmt, vet, test, build, benchmark
```

More: [docs/RUNTIME.md](docs/RUNTIME.md) · [docs/TRANSCRIPT.md](docs/TRANSCRIPT.md)

---

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Free for personal use, research, education,
nonprofits and government institutions.
