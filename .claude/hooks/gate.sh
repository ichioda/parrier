#!/usr/bin/env bash
# Claude Code Stop hook: an agent cannot report "done" while `make quick` fails.
# Runs only when Go files changed, and lets the agent stop on the retry so a
# failure it cannot fix does not loop forever.
input=$(cat)
case "$input" in *'"stop_hook_active":true'*|*'"stop_hook_active": true'*) exit 0 ;; esac

cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
git status --porcelain | grep -qE '\.go$|go\.(mod|sum)$' || exit 0

if ! out=$(make quick 2>&1); then
  printf 'make quick failed. Fix it before finishing (full gate: make check):\n%s\n' "$(printf '%s' "$out" | tail -40)" >&2
  exit 2
fi
