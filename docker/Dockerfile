# syntax=docker/dockerfile:1

# Parrier runs as two containers:
#   parrier        the TUI, CLI, engine, and Android tooling. It never sees the
#                  Docker socket.
#   docker-proxy   the only process with a socket mount. It exposes a narrow,
#                  allowlisted Docker API to Parrier.
#
# The Android lab image lives in containers/Dockerfile.lab.

ARG GO_IMAGE=golang:1.27-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim
ARG DOCKER_CLI_IMAGE=docker:28-cli
ARG NODE_IMAGE=node:24-alpine

# Frida is split across three places: the host Python module, the JS agent
# packages, and the frida-server binary pushed to the device. They must match.
# internal/frida/frida.go owns the same value; a mismatch makes every spawn fail.
ARG FRIDA_VERSION=17.10.1

# Shared Go dependency layer. Copy the module files first so a source-only
# change does not redownload the module graph.
FROM ${GO_IMAGE} AS godeps
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .

FROM godeps AS build-parrier
ARG VERSION=0.1.0-dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X parrier/internal/agent.Version=${VERSION}" -o /out/parrier ./cmd/parrier

FROM godeps AS build-proxy
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o /out/parrier-dockerproxy ./cmd/parrier-dockerproxy

# Bundle frodo (local offline Frida CodeShare/API MCP server + SQLite DB).
FROM ${GO_IMAGE} AS build-frodo
ARG FRODO_REPO=https://github.com/ichioda/frodo.git
ARG FRODO_REF=master
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    git clone --depth 1 --branch "${FRODO_REF}" "${FRODO_REPO}" /frodo \
 && mkdir -p /out \
 && cd /frodo \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/frodo ./cmd/frodo \
 && cp /frodo/api/frodo.db /out/frodo.db \
 && test -s /out/frodo.db

# The CLI binary used by Parrier to drive the host daemon through the proxy.
FROM ${DOCKER_CLI_IMAGE} AS dockercli

# frida-java-bridge and frida-objc-bridge are loaded by driver.py through
# frida.Compiler. Bundle them so the runtime needs neither Node nor registry
# access.
FROM ${NODE_IMAGE} AS frida-agent
WORKDIR /agent
COPY internal/frida/agent/package.json internal/frida/agent/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# Development loop (docker-compose parrier-dev). The image carries the Go
# toolchain and the same runtime tools as the release image. Source is mounted
# at /src, not copied, so this layer stays cached until the Dockerfile changes.
FROM ${GO_IMAGE} AS dev
ARG FRIDA_VERSION
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends adb python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir hermes-dec==0.1.8 frida==${FRIDA_VERSION}
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=frida-agent /agent/node_modules /opt/parrier/frida-agent/node_modules
COPY --from=build-frodo /out/frodo /usr/local/bin/frodo
COPY --from=build-frodo /out/frodo.db /opt/parrier/frodo.db
ENV PATH=/opt/venv/bin:/usr/local/go/bin:/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PARRIER_FRIDA_AGENT_SEED=/opt/parrier/frida-agent \
    PARRIER_FRODO_BIN=/usr/local/bin/frodo \
    PARRIER_FRODO_DB=/opt/parrier/frodo.db

# The proxy image is the binary alone. It mounts the Docker socket at run time.
FROM scratch AS docker-proxy
COPY --from=build-proxy /out/parrier-dockerproxy /parrier-dockerproxy
ENTRYPOINT ["/parrier-dockerproxy"]

# Release image: Parrier, adb, Python with frida and hermes-dec, the Docker CLI,
# the frida agent packages, and the skill catalog. The final build step proves
# each dependency is usable instead of failing on a later run.
FROM ${RUNTIME_IMAGE} AS parrier
ARG FRIDA_VERSION
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        adb ca-certificates git python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir hermes-dec==0.1.8 frida==${FRIDA_VERSION} \
 && groupadd --gid 1000 parrier \
 && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/parrier --shell /usr/sbin/nologin parrier \
 && mkdir -p /home/parrier/.parrier /home/parrier/.cache /runs /targets \
 && chown -R parrier:parrier /home/parrier /runs
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=build-parrier /out/parrier /usr/local/bin/parrier
COPY --from=frida-agent /agent/node_modules /opt/parrier/frida-agent/node_modules
COPY --from=build-frodo /out/frodo /usr/local/bin/frodo
COPY --from=build-frodo /out/frodo.db /opt/parrier/frodo.db
COPY skills /opt/parrier/skills
RUN docker --version && parrier --version && adb version >/dev/null \
 && frodo help >/dev/null && test -s /opt/parrier/frodo.db \
 && test "$(/opt/venv/bin/python -c 'import frida; print(frida.__version__)')" = "${FRIDA_VERSION}"
ENV PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/home/parrier \
    PARRIER_RUNS_DIR=/runs \
    PARRIER_SKILLS_DIR=/opt/parrier/skills \
    PARRIER_PROVIDERS_PATH=/home/parrier/.parrier/providers.json \
    PARRIER_PROXY_POOL=/home/parrier/.parrier/proxies.json \
    PARRIER_FRIDA_AGENT_SEED=/opt/parrier/frida-agent \
    PARRIER_FRODO_BIN=/usr/local/bin/frodo \
    PARRIER_FRODO_DB=/opt/parrier/frodo.db \
    COLORTERM=truecolor \
    DOCKER_HOST=tcp://docker-proxy:2375 \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=safe.directory \
    GIT_CONFIG_VALUE_0=*
USER parrier
WORKDIR /runs
ENTRYPOINT ["parrier"]
