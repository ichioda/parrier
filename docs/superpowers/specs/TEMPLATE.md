# <Title>

**Status:** draft
**Date:** YYYY-MM-DD
**Owner:** <name>
**Plan:** docs/superpowers/plans/YYYY-MM-DD-<topic>.md (once written)

## Why

The problem, who has it, and what changes for them when this ships.

## Goals

- What it must do, each one checkable.

## Non-goals

- What it deliberately leaves out.

## Anti-goals

- What would make it a failure even if it technically works (for example, it
  sends target data to the model unmasked, or it slows the default scan).

## Constraints

Safety, isolation, privacy, contracts (`docs/EVENTS.md`, report format, CLI),
platforms, budget.

## Approaches

| Approach | Trade-off |
| --- | --- |
| A | … |
| B | … |

**Chosen:** A, because …

## Design

The parts that were decided: data, interfaces, flags, files touched. Point
at code as `path/file.go:line`.

## Left to the builder

The decisions the spec leaves open on purpose.

## Verification

How we will know it works: the tests that prove it, benchmark fixtures,
and any manual check against a local lab.

## Compatibility

What breaks for existing users or run artifacts, and the migration. "None" is a valid answer.
