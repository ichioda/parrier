---
name: npx-confusion
description: Test for package and executable identity confusion across npx, npm exec, and the bunx fallback, plus explicit auto-fetch runners such as pnpm/yarn dlx and deno run npm: — covering per-runner resolution analysis, registry-state controls, reporting gates, and false-positive elimination
---

# npx Confusion

A package runner can end up executing code from a package nobody intended. That is
the case this skill covers. With `npx`, `npm exec`, and `bunx` the shape repeats:
an executable that is not present locally gets read as a package spec and pulled
from a registry. The explicit auto-fetch runners (`pnpm dlx`, `yarn dlx`,
`deno run npm:`) work by other rules, so treat them as a neighbouring
package-identity problem and do not carry npm's fallback order across.

Companion skills: `infrastructure_lifecycle` for abandoned domains and registry resources,
`agentic_system_security` for the authority an MCP or agent process holds,
`semantic_confusion` for the general lookup-order model.

## The Condition to Prove

Pick the branch that fits the runner.

Local-first fallback (`npx`, `npm exec`, `bunx`) needs all five of these:

1. Some workflow the target controls calls a bare executable, or a package token that could mean more than one thing.
2. The package you meant carries a different name than its executable, or other evidence pins down the publisher or package you expected.
3. In the context that workflow really runs in (local, workspace, global, or cache, depending on the runner), that executable does not resolve.
4. So the runner takes a remote package spec from its configured registry, and not the one intended.
5. The workflow then runs that package's executable holding authority that matters for security.

For the explicit auto-fetch runners (`pnpm dlx`/`pnx`/`pnpx`, `yarn dlx`,
`deno run npm:`), do not look for, or claim, a fallback caused by a missing local
binary. What you need instead is evidence that the command names, or infers, a
package other than the intended one: a scoped-package/bin mismatch, a typo, a
generated configuration error, a wrong publisher. Then prove which package was
fetched, which binary or module got chosen, how execution proceeded, and what
authority came with it.

Ownership is not the test. A public package the target does not own is ordinary;
third-party packages exist. The finding is a mismatch between the provenance the
executable was supposed to have and the registry resolution that actually
occurred.

## Resolution Model

Note which npm version is in play. Since npm 7, `npx` runs through `npm exec`, and
resolver behaviour shifts from release to release. For npm, model these decisions:

```text
bare command
  -> executable in ancestor node_modules/.bin?
  -> executable in global bin?
  -> matching local/global package and usable bin?
  -> matching environment in the npx cache?
  -> treat the command token as a package spec
  -> fetch its manifest from the configured registry
  -> infer one executable from package.json#bin
  -> install into the npx cache and execute
```

Also capture:

- the working directory, and where the workspace root sits
- the local dependency tree, plus the `node_modules/.bin` links generated from it
- the global prefix and bin directory, and the npx cache
- `registry`, any scope-specific registry rules, proxy settings, and authentication configuration
- the command form, its flags, the package spec and version, TTY or CI state, and the `yes` policy
- what npm's executable inference produced when a package declares zero, one, or several `bin` entries

Keep two steps apart: looking up the package name, and choosing the bin. A
manifest can be fetched successfully and the run still fail, because npm could not
settle on exactly one executable.

### Runner Differences

Write down the runner and its version. Ordering that holds for npm does not
transfer to another implementation, so do not reuse it.

| Runner | Resolution behavior to model | Package binding / fetch control |
|---|---|---|
| `npx` / `npm exec` | Looks in local, workspace, global, then cache, and only then falls back to a package spec; the executable comes from `package.json#bin` | `--package <pkg>` binds the provider; `--no` rejects an install prompt |
| `bunx` | Looks for a locally installed package first, then may install from npm into Bun's cache | `--package <pkg>` binds the provider; `--no-install` forbids installation |
| `yarn dlx` | By default downloads the package the command names into a temporary environment; this is not a local-bin fallback | `--package <pkg>` selects a different provider package |
| `pnpm dlx` / `pnx` / `pnpx` | Fetches a registry package, hotloads it, runs its default binary; project trust policies vary by version | `--package=<pkg>` selects the provider; when remote fetch is unintended, prefer declared dependencies plus `pnpm exec` |
| `deno run npm:<pkg>` | Takes an explicit npm spec plus a cache; the binary may live at a subpath | Pin the package and the subpath, then model the lock, cache, lifecycle-script, and Deno permission settings |

A mutable tag or range (`latest`, `next`, `@2`, caret, tilde) is a selector, not a
pin. Where a workflow runs repeatedly with privilege, pin an exact reviewed
version and enforce the lockfile and integrity checks the runner offers.

## Patterns Worth Flagging

### Bare executable with a remote fallback

```text
npx internal-tool
npx -y internal-tool
npm exec -- internal-tool
```

Look hardest at CI, release scripts, bootstrap commands, developer setup, and tool
or agent configuration. Those are the places a single command gets repeated
indefinitely.

### Scoped package, unscoped bin

Nothing stops a scoped package from exposing an executable with no scope:

```json
{
  "name": "@org/tooling",
  "bin": { "org-tool": "./bin/run.js" }
}
```

In a workspace that is installed correctly, `npx org-tool` probably resolves
`node_modules/.bin/org-tool`. Leave that tree and the identical command may
resolve the public package called `org-tool` instead. Documentation, MCP
configuration, and bootstrap scripts are each their own execution context, so a
result obtained inside the repository does not carry over to them.

### Agent and MCP launchers

Read `.mcp.json`, editor and desktop agent config, devcontainers, and any generated
tool launcher. What you are looking for is `command: npx` sitting next to `-y` and
a bare package or binary name. Once found, bring in `agentic_system_security` to
establish what that process inherits: credentials, tools, files, network reach.

## Collecting Candidates

Search executable surfaces and keep file, line, command, and execution context:

```bash
rg -n --no-heading -g '!node_modules' -g '!**/dist/**' \
  -e '\b(npx|npm\s+exec|bunx|pnx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+[^[:space:]]+' \
  -e '\bdeno\s+run\b[^\n]*\bnpm:' \
  -e '"command"\s*:\s*"(npx|bunx|pnx|pnpx|pnpm|yarn|deno)"' \
  -e '"args"\s*:\s*\[[^]]*"(dlx|npm:[^"]+|-y)"' \
  .
```

Work across the source and configuration tree rather than a hand-written file
list. The same commands turn up in `scripts/`, in husky and lint-staged hooks, in
`turbo.json`/`nx.json` task definitions, in `.circleci/`, in a composite action's
`action.yml`, in a devcontainer `postCreateCommand`, in nested workspace
`package.json` files, and in editor or agent config under `.cursor/`, `.vscode/`,
and `.mcp.json`. If generated output is shipped or executed, give that directory
its own search; do not pull every `dist/` artifact into one global sweep.

Also inspect:

- lifecycle hooks and package scripts
- the `name` and `bin` maps of each workspace package
- README prose and autogenerated setup instructions
- reusable workflows and CI composite actions
- source maps, or bundled package metadata, that expose internal commands

Throw out paths, shell variables, flags, Node built-ins, and anything that is
neither run nor shown as a command to run.

## Establish What Actually Resolves

Read what is already there first: the dependency tree, the lockfile, the workspace
packages, the `.bin` links. Do not run `npm ci` to settle whether a command is
local. It rewrites the tree, and it can fire lifecycle scripts.

For a version-controlled reproduction environment, capture npm's registry lookup
without letting a missing package install:

```bash
npx --no --loglevel=http <candidate>
```

Read the result with care:

- a local executable may run straight away; `--no` only refuses to install a package that is missing
- an HTTP request to the registry shows a fallback happened, and says nothing about ownership or about execution succeeding
- a cancellation that names the missing package tells you which spec npm picked
- the cache, global installs, parent directories, workspaces, and registry configuration can each change the outcome

Repeat the analysis in each context that matters: repository root, the launch
directory the docs name, the CI checkout, generated agent configuration, and the
bootstrap that runs before install. A clean empty directory is not a substitute
for the target context; use one only to learn npm's generic name mapping.

`npx --no` is not a general dry-run switch. Use `bunx --no-install` only when the
question is Bun's local resolution. With `dlx` and `deno run npm:` the package is
already named and remotely resolvable, so check the spec, the registry, the cache
or lock, the binary or subpath selected, and the permissions, all against how that
runner actually behaves.

## Ownership and Registry State

Query the exact registry the target configuration selects, then separate:

- the package you meant, owned by the publisher you expected
- a public package with the same name and no relation to it
- a name nobody registered (`404` from a registry that works)
- a name that is private or access-controlled (`401`/`403`)
- a lookup that was transient, rate-limited, or blocked (`429`, `5xx`, timeout)
- a name that is a placeholder, reserved, disputed, or was unpublished earlier

Before trusting any of those states, check whether the target's lookup path can
tell a known existing package from a newly generated negative control. Resolve the
registry from the same working directory and configuration the target uses:

```bash
# Public npm example; use a known package from the actual registry when different.
task_registry="$(npm config get registry)"
npm view --registry="$task_registry" lodash name --json
npm view --registry="$task_registry" "$(openssl rand -hex 12)" name --json
```

Send both lookups the way the candidate would go: its `.npmrc`, its scope routing,
its authentication, its proxy, its egress path. A direct `curl` at the public
registry is a different observation unless the target runner uses that route too.
A pair that behaves as expected gives you coarse discrimination between present
and absent. It does not authenticate any individual response, so check that the
documents returned name the package you asked for and carry metadata a registry
would plausibly produce.

If the pair fails, or both responses look the same, record the target-path
registry state as `UNKNOWN`. A response you verified against the public registry
describes public state; it does not establish what the target runner resolves.
Confirm the candidate is absent again before you rely on that.

A `404` establishes that the name was absent from that registry at that moment. It
says nothing on its own about whether a registration would be accepted. Similarity
rules, trademark, reservation, security holds, and unpublish policy are separate
questions. Two cases worth checking instead of assuming:

- A security placeholder owned by the registry can hold a name whose only version is `0.0.1-security`. Do not identify one from the version string. Read the packument, the description, the dist-tags, the maintainers at top level and at version level, and the version publisher such as `_npmUser`.
- npm refuses new unscoped names that collide with an existing package once `.`, `-`, and `_` are stripped. Normalize both sides, the candidate and the existing names. Looking up only the candidate's stripped form catches `some-tool` against `sometool` and misses the reverse case, where the existing package is the one carrying punctuation. Treat the result as evidence about registry-policy eligibility, not as a promise that the registration would otherwise succeed.

If the name is already registered, work out whether the owner is the target's own
organization or somebody unrelated before you call it a clash. Put
`npm owner ls <name>` beside the version-level publisher metadata, the npm
organizations the target is known to control, and repository provenance you
checked yourself. Repository and homepage fields are self-asserted; they support a
conclusion but cannot carry ownership on their own. Where publisher identity
remains unclear, mark it `UNKNOWN`.

## Validation and Impact

Demonstrate the complete resolver statement:

```text
target-controlled invocation and context
  -> intended executable absent
  -> exact public package spec selected
  -> package ownership/availability state
  -> execution trigger and inherited authority
```

A name nobody registered, with no path to execution, is not reportable. Nor is a
path whose command resolves locally in every context that matters. Impact follows
the environment that runs the package: a developer workstation, a CI job, a
release pipeline, an agent runtime, a container build, or a workflow that only
writes documentation.

## Reporting

No CVE and no vulnerable installed version exist here. File it with
`create_vulnerability_report`, and only after the core condition that applies has
been verified in full.

A registry lookup, or a bare `404`, is evidence about a candidate, not a working
PoC. The report should carry the target invocation and the context it runs in,
name the package and the binary or module that was actually selected, show the
runner making the transition inside a controlled setup you can reproduce (with the
contested name left unpublished), and state the authority the process inherits. Add
the invocation or configuration responsible, plus a concrete fix.

Do not file: references that exist only in documentation or comments, commands
that resolve locally, names that cannot be registered, ownership that stays
ambiguous, and chains that stop before the package runs. Where they help, keep
them as investigation notes.

Rate from the path you demonstrated, not from a label. Weigh the developer or user
action required, the registry and configuration prerequisites, the runner's
permissions, whether credentials are available, and the confidentiality,
integrity, and availability actually exposed. A CI, release, container-build, or
agent context can justify high severity, but naming the context is not by itself
an argument for High or Critical.

Deduplicate by root cause, by affected asset or workflow, and by remediation.
Where one configuration mistake and one fix cover several call sites, combine
them. Where the same candidate name lands on different products, tenants, runner
semantics, authority, or fixes, keep the findings apart.

## Not Findings

- A declared dependency provides the executable in every context that really runs.
- `npx --package @scope/pkg <bin>` holds the executable to the package you meant.
- The package spec is versioned, or the scope-specific registry points at the intended publisher.
- The public package is a third-party tool somebody deliberately chose.
- npm fetches the manifest and still cannot infer or run a bin.
- The only trace is generated or minified text, with no executable call site behind it.
- A registry or proxy error is read as an unregistered name, or the control pair on the target path proves inconclusive.
- The name is absent, yet registry policy blocks the contested registration anyway.
- Resolution lands on the ecosystem tool that was chosen on purpose, from the publisher you expected.
- The registered name belongs to the target's own organization.
- An explicit `dlx` or `npm:` package spec is treated as a missing-local fallback, with no evidence of a package/publisher mismatch.

## Summary

Package-runner confusion is a bug in identity and in execution context, not a
missing check. Prove the transition the specific runner makes, keep binary names
apart from package names, verify registry and publisher state without reading
absence as eligibility, and report only a complete execution path under the
authority the affected workflow really holds.
