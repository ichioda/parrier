# Contributing

Start with [AGENTS.md](AGENTS.md) (what the project is and where things live)
and [docs/STATE.md](docs/STATE.md) (where it is now). These rules apply to
people and agents alike.

## 1. Pick the size of the change

| Size | Examples | What it needs |
| --- | --- | --- |
| Small | Typo, one-file bug fix, a test, a playbook tweak | A test if behavior changes, then a PR |
| Feature | New tool, flag, console panel, report field, anything touching several packages | A spec, then a plan, then the PR |
| Contract | `docs/EVENTS.md`, report format, CLI flags, config variables, sandbox isolation | A spec that says what breaks for users, plus a STATE.md decision entry |

Unsure? Treat it as a feature.

## 2. Spec, plan, build

1. **Spec:** copy [the template](docs/superpowers/specs/TEMPLATE.md) to
   `docs/superpowers/specs/YYYY-MM-DD-<topic>-design.md`, set
   `**Status:** draft`, and add it to *In flight* in `docs/STATE.md`. With
   Claude Code and the superpowers plugin, the `brainstorming` skill writes it for you.
2. **Approval:** the spec is merged, or approved in its PR, before code
   lands. Set `**Status:** approved`.
3. **Plan:** `docs/superpowers/plans/YYYY-MM-DD-<topic>.md`, written by the
   superpowers `writing-plans` skill or by hand: small steps, each with the test that proves it.
4. **Build test-first.** Set the spec to `in-progress`.
5. **Finish:** set the spec to `done` (or `abandoned`, with one line why) and
   move it out of *In flight* in `docs/STATE.md`.

`go test ./...` fails if an open spec is missing from `docs/STATE.md` or has no valid status.

## 3. Code rules

- Follow the code around you. Smallest change that solves the problem; no
  speculative abstractions or config.
- Every behavior change comes with a test that fails without it.
- Tests are hermetic: inject clocks, runners, host tools and paths. Never
  read `$HOME`, real devices, or the network.
- Nothing contacts an outside target. Destructive commands stay refused.
- New `PARRIER_*` settings go in `internal/config` and the README configuration table.
- New dependencies need a reason in the PR description.

## 4. Commits and pull requests

- Branch from `main`; never push to `main` directly.
- Commit messages follow the existing history: `feat:`, `fix:`, `docs:`,
  `test:`, `refactor:`, `chore:`, `release:`, optional scope
  (`docs(readme):`), imperative, lower case.
- One topic per PR. Fill in the PR template. `make check` passes locally
  and CI is green before review.

## 5. Keep the state true

Update [docs/STATE.md](docs/STATE.md) **in the same PR** when you:

- open, finish or abandon a spec
- find or fix a known issue
- make a decision someone would otherwise have to rediscover (add a dated line under *Decisions*)
- cut a release

## 6. Releases

1. Change the tag in `sandbox.DefaultImage` (`internal/sandbox/sandbox.go`).
2. Run `go test ./internal/repostate`. It lists every file that still pins
   the old version (installers, compose files, the Windows build, tests,
   `docs/STATE.md`). Update each one.
3. `make check`, then a `release: X.Y.Z` commit and a `vX.Y.Z` tag.
4. Build and publish the images (`packaging/windows/README-BUILD.md` for
   the Windows bundle).

## Quality gates

| Where | When | What runs |
| --- | --- | --- |
| Claude Code `Stop` hook | An agent finishes with Go changes | `make quick` |
| Your machine | Before every PR | `make check` |
| CI (`.github/workflows/gate.yml`) | Every push and PR | `make check`, `make vuln`, docs site build |

`make check` = format check · `go mod tidy` check · vet · tests with the race
detector (these include the repo-state checks) · release build ·
scripted benchmark against `benchmarks/scoreboard.json`.
