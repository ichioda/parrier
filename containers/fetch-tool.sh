#!/bin/sh
# Download one prebuilt security tool, verify its sha256 against the release's
# own checksums file, and install the binary into /out/bin. Called from
# containers/Dockerfile.sandbox. Fails hard on any mismatch or missing asset.
set -eu

OUT=/out/bin
mkdir -p "$OUT" /dl
cd /dl

# arch <passed>: the target arch, falling back to this builder's arch when the
# caller passed none (classic `docker build` leaves TARGETARCH empty; only
# buildx sets it). dpkg prints amd64/arm64 on Debian, matching the release names.
arch() { if [ -n "$1" ]; then printf '%s' "$1"; else dpkg --print-architecture; fi; }

# dl_sums <base> <outfile> <candidate...>: download the first checksums file
# that exists. ProjectDiscovery is inconsistent across tools (naabu uses
# <tool>-checksums.txt, subfinder uses <tool>_<ver>_checksums.txt, katana uses
# <tool>-<ver>-checksums.txt), so try the known forms rather than assume one.
dl_sums() {
    base=$1; out=$2; shift 2
    for name in "$@"; do
        if curl -fsSL --retry 5 -o "$out" "${base}/${name}" 2>/dev/null; then
            echo "checksums: $name"; return 0
        fi
    done
    echo "no checksums file found at $base (tried: $*)" >&2; return 1
}

# verify <file> <checksums-file> <asset-name>: find the asset's line in the
# checksums file and check sha256. The checksums files list "<hash>  <name>".
verify() {
    file=$1; sums=$2; name=$3
    line=$(grep -E "  (\./)?${name}\$" "$sums" || true)
    [ -n "$line" ] || { echo "no checksum for $name in $sums" >&2; exit 1; }
    want=$(printf '%s' "$line" | awk '{print $1}')
    got=$(sha256sum "$file" | awk '{print $1}')
    [ "$want" = "$got" ] || { echo "checksum mismatch for $name: want $want got $got" >&2; exit 1; }
}

kind=$1

case "$kind" in
pd)
    # ProjectDiscovery: fetch-tool pd <repo> <ver> <binname> <targetarch>
    repo=$2; ver=$3; bin=$4; arch=$(arch "$5")
    base="https://github.com/projectdiscovery/${repo}/releases/download/v${ver}"
    asset="${bin}_${ver}_linux_${arch}.zip"
    sums=checksums.txt
    curl -fsSL --retry 5 -o "$asset" "${base}/${asset}"
    dl_sums "$base" "$sums" \
        "${repo}_${ver}_checksums.txt" "${repo}-${ver}-checksums.txt" \
        "${repo}-checksums.txt" "${repo}_checksums.txt"
    verify "$asset" "$sums" "$asset"
    unzip -o -q "$asset" "$bin"
    install -m 0755 "$bin" "$OUT/$bin"
    ;;
ffuf)
    ver=$2; arch=$(arch "$3")
    base="https://github.com/ffuf/ffuf/releases/download/v${ver}"
    asset="ffuf_${ver}_linux_${arch}.tar.gz"
    sums="ffuf_${ver}_checksums.txt"
    curl -fsSL --retry 5 -o "$asset" "${base}/${asset}"
    curl -fsSL --retry 5 -o "$sums"  "${base}/${sums}"
    verify "$asset" "$sums" "$asset"
    tar -xzf "$asset" ffuf
    install -m 0755 ffuf "$OUT/ffuf"
    ;;
gitleaks)
    # gitleaks uses x64 (not amd64) in its asset names.
    ver=$2; arch=$(arch "$3")
    case "$arch" in amd64) ga=x64 ;; *) ga=$arch ;; esac
    base="https://github.com/gitleaks/gitleaks/releases/download/v${ver}"
    asset="gitleaks_${ver}_linux_${ga}.tar.gz"
    sums="gitleaks_${ver}_checksums.txt"
    curl -fsSL --retry 5 -o "$asset" "${base}/${asset}"
    curl -fsSL --retry 5 -o "$sums"  "${base}/${sums}"
    verify "$asset" "$sums" "$asset"
    tar -xzf "$asset" gitleaks
    install -m 0755 gitleaks "$OUT/gitleaks"
    ;;
trufflehog)
    ver=$2; arch=$(arch "$3")
    base="https://github.com/trufflesecurity/trufflehog/releases/download/v${ver}"
    asset="trufflehog_${ver}_linux_${arch}.tar.gz"
    sums="trufflehog_${ver}_checksums.txt"
    curl -fsSL --retry 5 -o "$asset" "${base}/${asset}"
    curl -fsSL --retry 5 -o "$sums"  "${base}/${sums}"
    verify "$asset" "$sums" "$asset"
    tar -xzf "$asset" trufflehog
    install -m 0755 trufflehog "$OUT/trufflehog"
    ;;
gospider)
    # gospider releases carry no checksums file; pin the version and verify the
    # binary runs in the Dockerfile's final --version sweep.
    ver=$2; arch=$(arch "$3")
    case "$arch" in amd64) ga=x86_64 ;; *) ga=$arch ;; esac
    base="https://github.com/jaeles-project/gospider/releases/download/v${ver}"
    asset="gospider_v${ver}_linux_${ga}.zip"
    curl -fsSL --retry 5 -o "$asset" "${base}/${asset}"
    unzip -o -q "$asset"
    found=$(find . -type f -name 'gospider*' ! -name '*.zip' | head -1)
    [ -n "$found" ] || { echo "gospider binary not found in $asset" >&2; exit 1; }
    install -m 0755 "$found" "$OUT/gospider"
    ;;
*)
    echo "unknown tool kind: $kind" >&2; exit 1 ;;
esac
echo "installed $kind"
