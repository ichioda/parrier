# macOS remote installer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** `curl -fsSL https://parrier.udp.re/install-mac | sh` installs Parrier on macOS.

**Architecture:** A second POSIX installer whose compose and launcher heredocs equal `install.sh`'s, guarded by a repostate test; the docs site copies it to `public/install-mac`.

**Tech Stack:** POSIX sh, Go tests, Astro site.

**Spec:** docs/superpowers/specs/2026-12-03-macos-installer-design.md

## Global Constraints

- Served path `/install-mac`; source `install/install-macos.sh`.
- Opt-out `PARRIER_NO_MODIFY_PATH=1`; profile marker line `# parrier`.
- Docker wait: 120 s.

## Review Focus

- Re-running the installer must not append the PATH line twice.
- Running under bash (`curl | bash`) as well as sh.
- Docker Desktop installed but its socket at `~/.docker/run/docker.sock` only.

---

### Task 1: Drift guard

**Files:** Test: `internal/repostate/repostate_test.go`

- [ ] `TestInstallersShareComposeAndLauncher`: extract the bodies between `<<YAML`…`YAML` and `<<'LAUNCH'`…`LAUNCH` from both scripts; drop lines containing `parrier.udp.re/install`; assert equal. Fails first (no Mac script).

### Task 2: The script

**Files:** Create `install/install-macos.sh`

- [ ] Copy `install.sh`; replace the OS guard, Docker checks (start + wait), add the arm64 note and `DOCKER_DEFAULT_PLATFORM=linux/amd64`, the PATH step and the `/install-mac` update URL.
- [ ] `go test ./internal/repostate/ -count=1` passes.

### Task 3: Site and docs

**Files:** `docs/site/scripts/sync-docs.mjs`, `docs/site/src/content/docs/index.mdx`, `start/quick-start.mdx`, `README.md`, `docs/STATE.md`

- [ ] Copy `install-macos.sh` → `public/install-mac`; tabs Linux · macOS · Windows; STATE decision line; spec `done`.
- [ ] `make check`; real run on this Mac into a scratch `PARRIER_HOME`.
