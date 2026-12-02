#requires -Version 5.1
# Parrier launcher for Windows.
#
# The host only prepares directories and calls docker compose. Parrier and its
# tools run in containers, never on the host.
#
#   .\parrier.ps1 build          build the parrier, docker-proxy and sandbox images
#   .\parrier.ps1 build-lab      build the optional Android lab image (needs build)
#   .\parrier.ps1 dev [args...]  compile the working tree in a Go container
#                                (no image build; defaults to chat)
#   .\parrier.ps1 [args...]      run Parrier, e.g. chat, or -t <target> --scan-mode quick
$ErrorActionPreference = 'Stop'

$compose = Join-Path $PSScriptRoot 'docker-compose.yml'

# Get-HostDir creates the directory and returns an absolute path with forward
# slashes, the form Docker expects for a bind-mount source.
function Get-HostDir([string]$Value, [string]$Default) {
    if ([string]::IsNullOrWhiteSpace($Value)) { $Value = $Default }
    $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, $Value))
    New-Item -ItemType Directory -Force -Path $full | Out-Null
    return $full.Replace('\', '/')
}

$env:PARRIER_HOST_RUNS_DIR = Get-HostDir $env:PARRIER_HOST_RUNS_DIR 'parrier_runs'
$env:PARRIER_HOST_TARGETS_DIR = Get-HostDir $env:PARRIER_HOST_TARGETS_DIR 'targets'

# Compose only creates networks used by a started service. Sandboxes attach to
# parrier-sandbox-egress through docker-proxy, so it must exist up front.
$networks = & docker network ls --format '{{.Name}}'
if ($networks -notcontains 'parrier-sandbox-egress') {
    & docker network create parrier-sandbox-egress | Out-Null
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$first = if ($args.Count -gt 0) { [string]$args[0] } else { '' }
if ($first -eq 'build') {
    & docker compose -f $compose --profile dev build
    if ($LASTEXITCODE -eq 0) { & docker compose -f $compose --profile sandbox build sandbox }
} elseif ($first -eq 'build-lab') {
    & docker compose -f $compose --profile lab build lab
} elseif ($first -eq 'dev') {
    # Dev loop: compile the mounted tree in a Go container, no image build.
    $runArgs = @('compose', '-f', $compose, '--profile', 'dev', 'run', '--rm')
    if ([Console]::IsInputRedirected) { $runArgs += '-T' }
    $runArgs += 'parrier-dev'
    if ($args.Count -gt 1) { $runArgs += $args[1..($args.Count - 1)] }
    & docker @runArgs
} else {
    $runArgs = @('compose', '-f', $compose, 'run', '--rm')
    # Piped or scripted stdin has no terminal; run without one rather than fail.
    if ([Console]::IsInputRedirected) { $runArgs += '-T' }
    $runArgs += 'parrier'
    $runArgs += $args
    & docker @runArgs
}
exit $LASTEXITCODE
