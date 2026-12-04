#!/bin/sh
# Parrier installer for Linux and macOS.  Usage:
#
#   curl -fsSL https://parrier.udp.re/install | sh
#
# On macOS it also finds and starts Docker Desktop or OrbStack, adds the
# launcher to ~/.zprofile (zsh) or ~/.bash_profile, and notes that the amd64
# images run emulated on Apple Silicon.
#
# It installs no source and compiles nothing: it writes a docker-compose file
# and a launcher under ~/.parrier and pulls the published images. Parrier and
# all of its tools run in containers; nothing else lands on the host.
#
# Environment overrides:
#   PARRIER_HOME        install dir (default: $HOME/.parrier)
#   PARRIER_VERSION     image tag to install (default: the pinned version below)
#   PARRIER_NAMESPACE   registry namespace (default: the pinned one below)
#   PARRIER_REGISTRY    full registry prefix, overriding docker.io/<namespace>
#                       (e.g. localhost:5000 to test against a local registry)
#   PARRIER_WITH_SANDBOX=1   also pull the ~3 GB sandbox image now instead of
#                            on first run
#   PARRIER_NO_MODIFY_PATH=1 macOS: do not edit ~/.zprofile or ~/.bash_profile
set -eu

# --- pinned release ----------------------------------------------------------
# Bump these to ship a new version. NAMESPACE is the Docker Hub account the
# images live under; it matches sandbox.RegistryNamespace in the Go source.
VERSION="${PARRIER_VERSION:-0.1.2}"
NAMESPACE="${PARRIER_NAMESPACE:-ichioda}"
REGISTRY="${PARRIER_REGISTRY:-docker.io/${NAMESPACE}}"
HOME_DIR="${PARRIER_HOME:-${HOME}/.parrier}"

ENGINE_IMAGE="${REGISTRY}/parrier:${VERSION}"
PROXY_IMAGE="${REGISTRY}/parrier-docker-proxy:${VERSION}"
SANDBOX_IMAGE="${REGISTRY}/parrier-sandbox:${VERSION}"

# --- presentation ------------------------------------------------------------
# Colour and animation only when stdout is a terminal, so `| tee` and logs stay
# clean. 203 is the brand coral; 114 a soft green for success.
if [ -t 1 ]; then
    BOLD=$(printf '\033[1m'); DIM=$(printf '\033[2m')
    RED=$(printf '\033[38;5;203m'); GRN=$(printf '\033[38;5;114m')
    RST=$(printf '\033[0m'); TTY=1
else
    BOLD=''; DIM=''; RED=''; GRN=''; RST=''; TTY=''
fi

banner() {
    printf '\n  %s▌▌%s %sparrier%s\n' "$RED" "$RST" "$BOLD" "$RST"
    printf '     %sblack-box AI pentester · installer%s\n\n' "$DIM" "$RST"
}
step() { printf '  %s✓%s %s\n' "$GRN" "$RST" "$1"; }                  # done, instant
note() { printf '  %s·%s %s%s%s\n' "$DIM" "$RST" "$DIM" "$1" "$RST"; } # secondary line
err()  { printf '  %s✗%s %s\n' "$RED" "$RST" "$*" >&2; }
die()  { err "$*"; [ -n "$TTY" ] && printf '\033[?25h'; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# spin "message" command...: run the command while a braille spinner turns, then
# collapse to a ✓/✗ line. Falls back to a plain line (and the command's own
# output) when not on a terminal.
spin() {
    msg=$1; shift
    if [ -z "$TTY" ]; then
        printf '  %s▸%s %s\n' "$RED" "$RST" "$msg"
        "$@"; return $?
    fi
    tmpe=$(mktemp 2>/dev/null || printf '%s' "${TMPDIR:-/tmp}/parrier.$$.err")
    "$@" >/dev/null 2>"$tmpe" &
    pid=$!; i=0
    frames='⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏'
    printf '\033[?25l'
    while kill -0 "$pid" 2>/dev/null; do
        n=$(( i % 10 + 1 )); f=$(printf '%s' "$frames" | cut -d' ' -f"$n")
        printf '\r  %s%s%s %s' "$RED" "$f" "$RST" "$msg"
        i=$(( i + 1 )); sleep 0.1
    done
    wait "$pid"; rc=$?
    printf '\033[?25h'
    if [ "$rc" -eq 0 ]; then
        printf '\r\033[K  %s✓%s %s\n' "$GRN" "$RST" "$msg"
    else
        printf '\r\033[K  %s✗%s %s\n' "$RED" "$RST" "$msg"
        [ -s "$tmpe" ] && cat "$tmpe" >&2
    fi
    rm -f "$tmpe"
    return $rc
}

banner

# --- preconditions -----------------------------------------------------------
OS=$(uname -s 2>/dev/null)
case "$OS" in
    Linux|Darwin) : ;;
    *) die "this installer is for Linux and macOS. On Windows, in PowerShell: irm https://parrier.udp.re/install | iex" ;;
esac

if [ "$OS" = Darwin ]; then
    # Docker Desktop and OrbStack put the CLI and its credential helpers here,
    # and only login shells have them on PATH. The launcher repeats this.
    for d in /usr/local/bin /opt/homebrew/bin "$HOME/.docker/bin" "$HOME/.orbstack/bin"; do
        if [ -d "$d" ]; then case ":$PATH:" in *":$d:"*) ;; *) PATH="$PATH:$d" ;; esac; fi
    done
    have docker || die "Docker is not installed. Install Docker Desktop (docker.com), OrbStack (orbstack.dev) or Colima (brew install colima docker docker-compose), then re-run."
    # A stopped Docker app is started and waited for (up to 120 s).
    wait_docker() {
        n=0
        while ! docker info >/dev/null 2>&1; do
            n=$(( n + 2 )); [ "$n" -ge 120 ] && return 1
            sleep 2
        done
    }
    if ! docker info >/dev/null 2>&1; then
        if [ -d /Applications/OrbStack.app ]; then app=OrbStack
        elif [ -d /Applications/Docker.app ]; then app=Docker
        else die "the Docker daemon is not reachable. Start it (for Colima: colima start), then re-run."
        fi
        open -a "$app" || die "could not start $app. Start it by hand, then re-run."
        spin "starting $app (up to 2 minutes)" wait_docker \
            || die "$app did not come up in 2 minutes. Wait until it says it is running, then re-run."
    fi
fi

have docker || die "Docker is not installed. Install Docker Desktop or Docker Engine, then re-run."
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable. Start Docker, then re-run."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (the 'docker compose' subcommand). Update Docker."
step "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) ready"

# The published images are linux/amd64 only. Pin pulls to that platform so
# Docker does not warn about the mismatch on arm64 hosts.
export DOCKER_DEFAULT_PLATFORM=linux/amd64
if [ "$OS" = Darwin ] && [ "$(uname -m)" = arm64 ]; then
    note "Apple Silicon: the images run emulated (amd64)."
    note "Docker Desktop → Settings → General → \"Use Rosetta\" makes them much faster."
fi

# --- write config + launcher -------------------------------------------------
mkdir -p "${HOME_DIR}/bin" "${HOME_DIR}/runs" "${HOME_DIR}/targets" "${HOME_DIR}/config"
note "${HOME_DIR}"

# --- docker-compose.yml ------------------------------------------------------
# Image-only: no build context, no source. The engine reaches Docker only
# through the allowlisting docker-proxy; sandbox containers run on an
# egress-only network. Mirrors the service shape in the repo's compose file.
cat > "${HOME_DIR}/docker-compose.yml" <<YAML
name: parrier

networks:
  control: { name: parrier-control, internal: true }
  egress: { name: parrier-egress }
  sandbox-egress: { name: parrier-sandbox-egress }

volumes:
  parrier-home:

services:
  docker-proxy:
    image: ${PROXY_IMAGE}
    networks: [control]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - type: bind
        source: \${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
        target: /runs
        read_only: true
      - type: bind
        source: \${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
        target: /targets
        read_only: true
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      PARRIER_PROXY_UPSTREAM: unix:///var/run/docker.sock
      PARRIER_PROXY_LISTEN: ":2375"
      PARRIER_PROXY_SANDBOX_IMAGES: \${PARRIER_SANDBOX_IMAGE:-${SANDBOX_IMAGE}},parrier-sandbox:local,parrier-lab:local
      PARRIER_PROXY_SANDBOX_NETWORK: parrier-sandbox-egress
      PARRIER_PROXY_CAP_ADD: \${PARRIER_SANDBOX_CAP_ADD:-NET_RAW,DAC_OVERRIDE}
      PARRIER_PROXY_RUNS_ROOT: \${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
      PARRIER_PROXY_TARGETS_ROOT: \${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
      PARRIER_PROXY_RUNS_MOUNT: /runs
      PARRIER_PROXY_TARGETS_MOUNT: /targets

  parrier-home-init:
    image: ${ENGINE_IMAGE}
    user: "0:0"
    network_mode: none
    entrypoint: ["/bin/sh", "-c", "chown -R 1000:1000 /home/parrier/.parrier"]
    volumes:
      - parrier-home:/home/parrier/.parrier
    read_only: true
    cap_drop: [ALL]
    cap_add: [CHOWN]
    security_opt: ["no-new-privileges:true"]
    restart: "no"

  parrier:
    image: ${ENGINE_IMAGE}
    depends_on:
      docker-proxy: { condition: service_started }
      parrier-home-init: { condition: service_completed_successfully }
    networks: [control, egress]
    environment:
      PARRIER_RUNS_DIR: /runs
      PARRIER_HOST_RUNS_DIR: \${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
      PARRIER_HOST_TARGETS_DIR: \${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
      # Same name the proxy allowlists above: the proxy compares image names as
      # exact strings, so the engine must ask for exactly this one.
      PARRIER_SANDBOX_IMAGE: \${PARRIER_SANDBOX_IMAGE:-${SANDBOX_IMAGE}}
      PARRIER_SANDBOX_NETWORK: parrier-sandbox-egress
      PARRIER_SANDBOX_CAP_ADD: \${PARRIER_SANDBOX_CAP_ADD:-NET_RAW,DAC_OVERRIDE}
      PARRIER_ANDROID_DEVICE: \${PARRIER_ANDROID_DEVICE:-}
      ADB_SERVER_SOCKET: \${PARRIER_ADB_SERVER_SOCKET:-tcp:host.docker.internal:5037}
      PARRIER_CAIDO_SIDECAR_HOST: host.docker.internal
      PARRIER_CAIDO_SIDECAR_PORT: \${PARRIER_CAIDO_SIDECAR_PORT:-}
      PARRIER_CAIDO_URL: \${PARRIER_CAIDO_URL:-}
      PARRIER_CAIDO_TOKEN: \${PARRIER_CAIDO_TOKEN:-}
    extra_hosts: ["host.docker.internal:host-gateway"]
    volumes:
      - type: bind
        source: \${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
        target: /runs
      - type: bind
        source: \${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
        target: /targets
        read_only: true
      - parrier-home:/home/parrier/.parrier
    tmpfs: [/tmp, /home/parrier/.cache]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    init: true
    stdin_open: true
    tty: true
YAML

# --- launcher ----------------------------------------------------------------
cat > "${HOME_DIR}/bin/parrier" <<'LAUNCH'
#!/bin/sh
# Parrier launcher: prepares host dirs and the sandbox network, then runs the
# engine in its container. Installed by parrier.udp.re/install.
set -eu
root="${PARRIER_HOME:-$HOME/.parrier}"

# Docker Desktop and OrbStack install the CLI and its credential helpers here,
# but only login shells get them on PATH. Without the helper that
# ~/.docker/config.json names ("credsStore"), even public pulls fail with
# "docker-credential-desktop: executable file not found".
for d in /usr/local/bin /opt/homebrew/bin "$HOME/.docker/bin" "$HOME/.orbstack/bin"; do
    if [ -d "$d" ]; then case ":$PATH:" in *":$d:"*) ;; *) PATH="$PATH:$d" ;; esac; fi
done
export PATH
compose="$root/docker-compose.yml"

export PARRIER_HOST_RUNS_DIR="${PARRIER_HOST_RUNS_DIR:-$root/runs}"
# The images are linux/amd64 only; saying so keeps arm64 hosts from warning.
export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"
export PARRIER_HOST_TARGETS_DIR="${PARRIER_HOST_TARGETS_DIR:-$root/targets}"
mkdir -p "$PARRIER_HOST_RUNS_DIR" "$PARRIER_HOST_TARGETS_DIR"

# Sandbox containers attach to this network through the proxy. Compose only
# creates networks a started service uses, and no compose service does, so
# create it up front.
docker network inspect parrier-sandbox-egress >/dev/null 2>&1 \
    || docker network create parrier-sandbox-egress >/dev/null

case "${1:-}" in
    # Re-run the published installer: it rewrites the compose file with the
    # new release's pinned tags, rewrites this launcher and pulls the images.
    # Pulling alone would only refresh the tag already installed.
    update) exec sh -c 'curl -fsSL https://parrier.udp.re/install | sh' ;;
    down)   exec docker compose -f "$compose" down ;;
esac

# Forward the caller's model and engine settings (PARRIER_MODEL, PARRIER_API_KEY,
# ...). Host-path variables stay out: inside the container they mean /runs etc.
fwd=""
for v in $(env | sed -n 's/^\([A-Za-z0-9_]*\)=.*/\1/p'); do
    case "$v" in
        PARRIER_HOME|PARRIER_HOST_*|PARRIER_RUNS_DIR|PARRIER_PROVIDERS_PATH|PARRIER_SANDBOX_NETWORK) ;;
        PARRIER_*|LLM_API_KEY|LLM_API_BASE|OPENAI_API_KEY) fwd="$fwd -e $v" ;;
    esac
done

# A TTY when there is one; piped/scripted stdin runs without.
if [ -t 0 ]; then
    exec docker compose -f "$compose" run --rm $fwd parrier "$@"
fi
exec docker compose -f "$compose" run --rm -T $fwd parrier "$@"
LAUNCH
chmod +x "${HOME_DIR}/bin/parrier"
step "configuration and launcher written"

# --- pull images -------------------------------------------------------------
export PARRIER_HOST_RUNS_DIR="${HOME_DIR}/runs"
export PARRIER_HOST_TARGETS_DIR="${HOME_DIR}/targets"
spin "pulling engine + proxy images" \
    docker compose -f "${HOME_DIR}/docker-compose.yml" pull -q docker-proxy parrier \
    || die "could not pull the images. Check the connection and retry."

if [ "${PARRIER_WITH_SANDBOX:-0}" = "1" ]; then
    spin "pulling sandbox image (~3 GB)" docker pull -q "${SANDBOX_IMAGE}" \
        || die "could not pull the sandbox image."
else
    note "the ~3 GB sandbox image downloads on your first scan"
fi

# --- done --------------------------------------------------------------------
printf '\n  %s✓ installed%s  %sv%s%s\n\n' "$GRN" "$RST" "$DIM" "$VERSION" "$RST"
printf '  %sstart%s          parrier chat\n' "$BOLD" "$RST"
printf '  %smodel%s          /model in the console: pick a provider, paste a key\n' "$BOLD" "$RST"
printf '  %supdate%s         parrier update\n' "$BOLD" "$RST"
# --- PATH --------------------------------------------------------------------
# Linux: print the line to add. macOS: its default shell (zsh) reads
# ~/.zprofile, not ~/.profile, so add the launcher there once, marked so a
# re-run finds it.
line="export PATH=\"${HOME_DIR}/bin:\$PATH\" # parrier"
if printf '%s' ":${PATH}:" | grep -q ":${HOME_DIR}/bin:"; then
    :
elif [ "$OS" != Darwin ]; then
    printf '\n  %sadd to PATH%s     echo '\''%s'\'' >> ~/.profile && . ~/.profile\n' "$BOLD" "$RST" "$line"
else
    case "${SHELL:-/bin/zsh}" in
        */bash) profile="$HOME/.bash_profile" ;;
        *)      profile="$HOME/.zprofile" ;;
    esac
    if [ "${PARRIER_NO_MODIFY_PATH:-0}" = "1" ]; then
        printf '\n  %sadd to PATH%s     echo '\''%s'\'' >> %s\n' "$BOLD" "$RST" "$line" "$profile"
    elif grep -qsF "$line" "$profile"; then
        printf '\n  %sopen a new terminal%s to use parrier\n' "$BOLD" "$RST"
    else
        printf '\n%s\n' "$line" >> "$profile"
        printf '\n  %sPATH%s           added to %s · open a new terminal to use parrier\n' "$BOLD" "$RST" "$profile"
    fi
fi
printf '\n'
