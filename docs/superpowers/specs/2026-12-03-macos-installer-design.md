# macOS remote installer

**Status:** done
**Date:** 2026-12-03
**Owner:** george
**Plan:** docs/superpowers/plans/2026-12-03-macos-installer.md

## Why

The site offers a Linux and a Windows one-liner; macOS users share the Linux
script, which treats a Mac like Linux. Its PATH hint writes `~/.profile`, which
zsh (the macOS default shell) never reads; a stopped Docker Desktop is a hard
failure; Apple Silicon users get amd64 images with no word about emulation.
Mac users should get `curl -fsSL https://parrier.udp.re/install-mac | sh` and
a working `parrier` afterwards.

## Goals

1. `install/install-macos.sh`, served at `/install-mac`, refuses anything but
   macOS and points elsewhere.
2. Docker missing → names Docker Desktop, OrbStack and Colima. Installed but
   not running → starts Docker Desktop or OrbStack and waits up to 120 s.
3. Apple Silicon → says the images run emulated and that Rosetta in Docker
   Desktop makes them faster; pulls are pinned to `linux/amd64`.
4. Adds `~/.parrier/bin` to `~/.zprofile` (zsh) or `~/.bash_profile` (bash)
   once; `PARRIER_NO_MODIFY_PATH=1` skips it.
5. Compose file, launcher, pinned version, overrides and output style match
   `install.sh`; the launcher's `update` re-runs `/install-mac`.
6. Site and README show Linux · macOS · Windows install tabs.

## Non-goals

- arm64 images (a release-pipeline change).
- A `.pkg`, signing or notarization.

## Anti-goals

- The two scripts' compose files or launchers drifting apart silently.
- Editing a user's shell profile twice, or when they opted out.

## Constraints

Tests stay hermetic (no shell, no network). Version pins agree
(`TestReleaseVersionPinsAgree`). Generated site pages are not edited by hand.

## Approaches

| Approach | Trade-off |
| --- | --- |
| A. Separate `install-macos.sh` at `/install-mac` | Explicit Mac command, each script simple; shares ~150 lines with `install.sh` |
| B. First-class Darwin branch inside `install.sh` | No duplication, but no Mac-specific command |

**Superseded (same day):** B. The separate script shipped, then the owner
folded it into `install.sh`: two copies to keep equal and a second URL to
deploy cost more than a dedicated Mac command was worth. `/install-mac` was
never deployed. The goals above hold for `/install` on macOS.

**First chosen:** A (owner's choice). Drift is caught by a repostate test that
compares the compose and launcher heredocs of both scripts, ignoring the
installer URL line.

## Verification

`make check`; a real run on macOS into a scratch `PARRIER_HOME` with
`PARRIER_NO_MODIFY_PATH=1`.
