# Project state

The single page that says where Parrier is right now. Keep it true in the same
change that makes it false ([rules](../CONTRIBUTING.md#5-keep-the-state-true)).
`go test ./internal/repostate` checks the parts a machine can check.

**Release:** 0.1.5 (2026-12-05) · alpha · images under `ichioda/` on Docker Hub
**Gate:** `make check` green on `main` as of 2026-12-05

## In flight

Specs that are draft, approved or in progress. Each line: spec link · status · owner.

None. The chat control spec is done (see Decisions).

## Known issues

- Under Go 1.27, `bytedance/sonic` (via eino) prints a warning and falls back
  to `encoding/json`. Harmless; it goes away when sonic supports 1.27.
- No linter beyond `go vet`. golangci-lint is deferred until it supports the
  `go.mod` Go version.

## Next

- Report export to SysReptor: [REPORT_EXPORT_FUTURE.md](REPORT_EXPORT_FUTURE.md). Not started.

## Decisions

Newest first. One line each: date, decision, why. Link a spec when there is one.

- 2026-12-05: Custom Frida JS is gated on the offline frodo lookups
  (`frida_search`/`frida_get_script`/`frida_api_doc`): refused before a worker's
  first lookup and again after a custom script throws or never fires. Prompt
  nudges alone were ignored in practice (the UnCrackable3 run never called them).
  `exec_command` refuses `adb backup`/`restore`: the device-side confirm dialog
  outlives adb and blocked every later UI step of that run.
- 2026-12-04: release images are multi-arch (linux/amd64 + linux/arm64), each
  built on a native runner by `.github/workflows/release.yml` on a `vX.Y.Z` tag.
  Emulation fails both ways on Apple Silicon: Rosetta cannot run Frida, and QEMU
  crashes Go binaries (taggedPointerPack), so amd64-only images broke Macs.
- 2026-12-03: `go.mod` pins `toolchain go1.27.4`: CI runs `GOTOOLCHAIN=local`
  with the version setup-go reads from `go.mod`, and Go 1.27.0's standard library
  carried 13 of the 16 govulncheck findings (the other 3 were module bumps).
- 2026-12-03: One install URL for every OS. The site publishes `/install.sh` and
  `/install.ps1`; `vercel.json` rewrites `/install` to the PowerShell script when
  the User-Agent says PowerShell, else to the shell script. `/install` must never
  be a static file (it would win over the rewrite).
- 2026-12-03: `parrier update` re-runs the published installer, and the console
  checks that installer's pinned version on start to offer the update. One source
  of truth: the popup offers exactly what `update` installs.
- 2026-12-03: One installer for Linux and macOS (`/install`). On macOS it starts
  Docker Desktop or OrbStack, adds the launcher to `~/.zprofile` and notes Apple
  Silicon emulation. A separate `/install-mac` script was tried and dropped: a
  second copy of the compose file and launcher to keep in step, and one more URL
  to deploy ([spec](superpowers/specs/2026-12-03-macos-installer-design.md)).
- 2026-12-03: Operator messages to the lead are queued in the controller and drained by
  the lead's model gate, like worker steers; the gate emits `instruction_delivered`, so
  the echo dot reports what the engine read. Single-key shortcuts arm and Enter confirms,
  and decision ids must match a pending request. ([chat-control spec](superpowers/specs/2026-12-03-chat-control-design.md))
- 2026-12-03: Quality gates are `make check` locally, in CI and (as
  `make quick`) in a Claude Code Stop hook. Repo state is enforced by Go tests in
  `internal/repostate`, not a separate tool, so the gate runs anywhere Go runs.
- 2026-12-03: Host paths from `PARRIER_HOST_*_DIR` have backslashes converted
  explicitly, because the engine runs on Linux, where `filepath.ToSlash` does nothing.
- 2026-12-03: Images publish under the `ichioda` Docker Hub namespace; docs deploy to Vercel.
- Before 0.1.0: execution is Docker-only. The host backend was removed
  ([CONTAINER.md](CONTAINER.md)).
- Before 0.1.0: the engine/orchestrator event contract is v2, changed only additively ([EVENTS.md](EVENTS.md)).
