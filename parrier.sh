#!/usr/bin/env bash
# Parrier launcher for Linux and macOS.
#
# The host only prepares directories and calls docker compose. Parrier and its
# tools run in containers, never on the host.
#
#   ./parrier.sh build          build the parrier, docker-proxy and sandbox images
#   ./parrier.sh build-lab      build the optional Android lab image (needs build)
#   ./parrier.sh dev [args...]  compile the working tree in a Go container
#                              (no image build; defaults to chat)
#   ./parrier.sh [args...]      run Parrier, e.g. chat, or -t <target> --scan-mode quick
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
compose="$root/docker-compose.yml"

# host_dir <value>: create the directory and print its absolute path. Relative
# values are resolved against the repo root.
host_dir() {
    local dir
    case "$1" in
        /*) dir="$1" ;;
        *)  dir="$root/$1" ;;
    esac
    mkdir -p "$dir"
    (cd "$dir" && pwd -P)
}

export PARRIER_HOST_RUNS_DIR="$(host_dir "${PARRIER_HOST_RUNS_DIR:-parrier_runs}")"
export PARRIER_HOST_TARGETS_DIR="$(host_dir "${PARRIER_HOST_TARGETS_DIR:-targets}")"

# Compose only creates networks used by a started service. Sandboxes attach to
# parrier-sandbox-egress through docker-proxy, so it must exist up front.
networks="$(docker network ls --format '{{.Name}}')"
if ! printf '%s\n' "$networks" | grep -qx parrier-sandbox-egress; then
    docker network create parrier-sandbox-egress >/dev/null
fi

case "${1:-}" in
    build)
        docker compose -f "$compose" --profile dev build
        exec docker compose -f "$compose" --profile sandbox build sandbox
        ;;
    build-lab) exec docker compose -f "$compose" --profile lab build lab ;;
    dev)
        shift
        # Keep a TTY when there is one; scripted stdin gets -T.
        tty=()
        [ -t 0 ] || tty=(-T)
        exec docker compose -f "$compose" --profile dev run --rm ${tty[@]+"${tty[@]}"} parrier-dev "$@"
        ;;
    *)
        # Piped or scripted stdin has no terminal; run without one rather than fail.
        if [ -t 0 ]; then
            exec docker compose -f "$compose" run --rm parrier "$@"
        fi
        exec docker compose -f "$compose" run --rm -T parrier "$@"
        ;;
esac
