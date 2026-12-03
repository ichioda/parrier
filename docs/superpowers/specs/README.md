# Specs

One design doc per feature or contract change, written before the code.
Plans that implement them live in `docs/superpowers/plans/`.

- Name: `YYYY-MM-DD-<topic>-design.md`, lower-case topic with dashes.
- Start from [TEMPLATE.md](TEMPLATE.md).
- Status, on its own line: `**Status:** draft | approved | in-progress | done | abandoned`.
- While a spec is draft, approved or in progress, it is listed under *In flight* in
  [docs/STATE.md](../../STATE.md). `go test ./internal/repostate` enforces both rules.
- Specs are history: a finished spec is not rewritten. A later change gets a new spec that links the old one.

When to write one: [CONTRIBUTING.md](../../../CONTRIBUTING.md#1-pick-the-size-of-the-change).
