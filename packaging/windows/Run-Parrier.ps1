#requires -Version 5.1
# Parrier launcher for Windows.
#
# Requires Docker Desktop with the Linux containers engine (WSL 2 backend).
# Run with no arguments to open the TUI. Every other argument is passed to the
# parrier CLI inside the container:
#
#   .\Run-Parrier.ps1 chat
#   .\Run-Parrier.ps1 -t https://example.lab --scan-mode quick
#
# Run data stays inside the portable folder:
#   <extracted folder>\data\runs
#   <extracted folder>\data\targets
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("ERROR: $Message")
    exit 1
}

$appDir = $PSScriptRoot
$compose = Join-Path $appDir 'docker-compose.yml'
$dataDir = Join-Path $appDir 'data'
$runsDir = Join-Path $dataDir 'runs'
$targetsDir = Join-Path $dataDir 'targets'

foreach ($dir in @($dataDir, $runsDir, $targetsDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
}

# Docker bind mounts use forward slashes on Windows.
$env:PARRIER_HOST_RUNS_DIR = $runsDir.Replace('\', '/')
$env:PARRIER_HOST_TARGETS_DIR = $targetsDir.Replace('\', '/')

& docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) {
    Fail 'Docker is not responding. Start Docker Desktop and try again.'
}

$images = & docker image inspect parrier:local parrier-docker-proxy:local 2>$null
if ($LASTEXITCODE -ne 0) {
    Fail 'Parrier images are not loaded. Run Install-Parrier.ps1 first.'
}

# Compose creates only networks used by a started service. Sandboxes attach to
# this network through docker-proxy, so create it before the run.
$networks = @(& docker network ls --format '{{.Name}}')
if ($LASTEXITCODE -ne 0) {
    Fail 'Docker is not responding. Start Docker Desktop and try again.'
}
if ($networks -notcontains 'parrier-sandbox-egress') {
    & docker network create parrier-sandbox-egress | Out-Null
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$runArgs = @('compose', '-f', $compose, 'run', '--rm')
if ([Console]::IsInputRedirected) { $runArgs += '-T' }
$runArgs += 'parrier'
if ($args.Count -eq 0) {
    $runArgs += 'chat'
} else {
    $runArgs += $args
}
& docker @runArgs
exit $LASTEXITCODE
