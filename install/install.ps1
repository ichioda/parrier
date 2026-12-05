#requires -Version 5.1
# Parrier installer for Windows.  Usage:
#
#   irm https://parrier.udp.re/install | iex
#
# The site serves this file at /install to PowerShell (by User-Agent) and at
# /install.ps1 to anyone.
#
# It installs no source and compiles nothing: it writes a docker-compose file
# and a launcher under %USERPROFILE%\.parrier and pulls the published images.
# Parrier and all of its tools run in containers; nothing else lands on the
# host. This is the Windows twin of install.sh; keep the two in step.
#
# Environment overrides (set before piping to iex):
#   PARRIER_HOME         install dir (default: $HOME\.parrier)
#   PARRIER_VERSION      image tag to install (default: the pinned version below)
#   PARRIER_NAMESPACE    registry namespace (default: the pinned one below)
#   PARRIER_REGISTRY     full registry prefix, overriding docker.io/<namespace>
#                        (e.g. localhost:5000 to test against a local registry)
#   PARRIER_WITH_SANDBOX=1   also pull the ~3 GB sandbox image now instead of
#                            on first run
$ErrorActionPreference = 'Stop'

# --- pinned release ----------------------------------------------------------
# Bump these to ship a new version. NAMESPACE is the Docker Hub account the
# images live under; it matches sandbox.RegistryNamespace in the Go source and
# the pins in install.sh.
$Version   = if ($env:PARRIER_VERSION)   { $env:PARRIER_VERSION }   else { '0.1.5' }
$Namespace = if ($env:PARRIER_NAMESPACE) { $env:PARRIER_NAMESPACE } else { 'ichioda' }
$Registry  = if ($env:PARRIER_REGISTRY) { $env:PARRIER_REGISTRY } else { "docker.io/$Namespace" }
$HomeDir   = if ($env:PARRIER_HOME) { $env:PARRIER_HOME } else { Join-Path $HOME '.parrier' }

$EngineImage  = "$Registry/parrier:$Version"
$ProxyImage   = "$Registry/parrier-docker-proxy:$Version"
$SandboxImage = "$Registry/parrier-sandbox:$Version"

# --- presentation ------------------------------------------------------------
# Colour and animation only on a real console, so redirected output stays clean.
# 203 is the brand coral; 114 a soft green for success.
$Fancy = -not [Console]::IsOutputRedirected
if ($Fancy) {
    try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
    $e = [char]27
    $Bold = "${e}[1m"; $Dim = "${e}[2m"
    $Red = "${e}[38;5;203m"; $Grn = "${e}[38;5;114m"; $Rst = "${e}[0m"
} else {
    $Bold = ''; $Dim = ''; $Red = ''; $Grn = ''; $Rst = ''
}

# Glyphs are built from code points so this file stays pure ASCII. A UTF-8 BOM
# or literal non-ASCII text breaks `irm | iex` on Windows PowerShell 5.1 when the
# server sends no charset: irm then decodes the script as Latin-1.
$GOk = [string][char]0x2713; $GNo = [string][char]0x2717; $GDot = [string][char]0x00B7
$GArrow = [string][char]0x25B8; $GBar = [string][char]0x258C * 2; $GDash = [string][char]0x2014

function Banner {
    Write-Host ''
    Write-Host "  $Red$GBar$Rst ${Bold}parrier$Rst"
    Write-Host "     ${Dim}black-box AI pentester $GDot installer$Rst"
    Write-Host ''
}
function Step([string]$m) { Write-Host "  $Grn$GOk$Rst $m" }
function Note([string]$m) { Write-Host "  $Dim$GDot$Rst $Dim$m$Rst" }
function Die([string]$m)  {
    Write-Host "  $Red$GNo$Rst $m"
    if ($Fancy) { try { [Console]::CursorVisible = $true } catch {} }
    exit 1
}

# Spin <message> <scriptblock> <args[]>: run the block in a background job while a
# braille spinner turns, then collapse to an ok/fail line. The block must throw (or
# exit nonzero) on failure. Falls back to a plain line when not on a console.
function Spin([string]$msg, [scriptblock]$block, [object[]]$argl) {
    if (-not $Fancy) {
        Write-Host "  $Red$GArrow$Rst $msg"
        & $block @argl
        return
    }
    $job = Start-Job -ScriptBlock $block -ArgumentList $argl
    $frames = 0x280B, 0x2819, 0x2839, 0x2838, 0x283C, 0x2834, 0x2826, 0x2827, 0x2807, 0x280F | ForEach-Object { [string][char]$_ }
    $i = 0
    try { [Console]::CursorVisible = $false } catch {}
    while ($job.State -eq 'Running') {
        Write-Host ("`r  $Red$($frames[$i % 10])$Rst $msg") -NoNewline
        Start-Sleep -Milliseconds 100
        $i++
    }
    try { [Console]::CursorVisible = $true } catch {}
    $failed = $job.State -eq 'Failed'
    $errText = ($job | Receive-Job -ErrorAction SilentlyContinue 2>&1 | Out-String)
    Remove-Job $job -Force
    $pad = (' ' * ($msg.Length + 6))
    if ($failed) {
        Write-Host ("`r$pad`r  $Red$GNo$Rst $msg")
        if ($errText.Trim()) { [Console]::Error.WriteLine($errText.Trim()) }
        throw "step failed: $msg"
    }
    Write-Host ("`r$pad`r  $Grn$GOk$Rst $msg")
}

Banner

# --- preconditions -----------------------------------------------------------
& docker version --format '{{.Server.Os}}' *> $null
if ($LASTEXITCODE -ne 0) {
    Die 'Docker is not installed or not running. Install Docker Desktop (Linux containers) and start it, then re-run.'
}
$serverOs = (& docker version --format '{{.Server.Os}}').Trim()
if ($serverOs -ne 'linux') {
    Die "Docker Desktop is using '$serverOs' containers. Switch it to Linux containers, then re-run."
}
& docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Die "Docker Compose v2 is required (the 'docker compose' subcommand). Update Docker Desktop."
}
Step "docker $((& docker version --format '{{.Server.Version}}').Trim()) ready"

# --- write config + launcher -------------------------------------------------
foreach ($d in @('bin', 'runs', 'targets', 'config')) {
    $p = Join-Path $HomeDir $d
    if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }
}
Note $HomeDir

# --- docker-compose.yml ------------------------------------------------------
# Image-only: no build context, no source. Identical service shape to the
# install.sh and release compose files; runtime ${...} vars are filled by the
# launcher. Tokens below are substituted once, here, with the pinned images.
$compose = @'
name: parrier

networks:
  control: { name: parrier-control, internal: true }
  egress: { name: parrier-egress }
  sandbox-egress: { name: parrier-sandbox-egress }

volumes:
  parrier-home:

services:
  docker-proxy:
    image: __PROXY_IMAGE__
    networks: [control]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - type: bind
        source: ${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
        target: /runs
        read_only: true
      - type: bind
        source: ${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
        target: /targets
        read_only: true
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      PARRIER_PROXY_UPSTREAM: unix:///var/run/docker.sock
      PARRIER_PROXY_LISTEN: ":2375"
      PARRIER_PROXY_SANDBOX_IMAGES: ${PARRIER_SANDBOX_IMAGE:-__SANDBOX_IMAGE__},parrier-sandbox:local,parrier-lab:local
      PARRIER_PROXY_SANDBOX_NETWORK: parrier-sandbox-egress
      PARRIER_PROXY_CAP_ADD: ${PARRIER_SANDBOX_CAP_ADD:-NET_RAW,DAC_OVERRIDE}
      PARRIER_PROXY_RUNS_ROOT: ${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
      PARRIER_PROXY_TARGETS_ROOT: ${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
      PARRIER_PROXY_RUNS_MOUNT: /runs
      PARRIER_PROXY_TARGETS_MOUNT: /targets

  parrier-home-init:
    image: __ENGINE_IMAGE__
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
    image: __ENGINE_IMAGE__
    depends_on:
      docker-proxy: { condition: service_started }
      parrier-home-init: { condition: service_completed_successfully }
    networks: [control, egress]
    environment:
      PARRIER_RUNS_DIR: /runs
      PARRIER_HOST_RUNS_DIR: ${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
      PARRIER_HOST_TARGETS_DIR: ${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
      # Same name the proxy allowlists above: the proxy compares image names as
      # exact strings, so the engine must ask for exactly this one.
      PARRIER_SANDBOX_IMAGE: ${PARRIER_SANDBOX_IMAGE:-__SANDBOX_IMAGE__}
      PARRIER_SANDBOX_NETWORK: parrier-sandbox-egress
      PARRIER_SANDBOX_CAP_ADD: ${PARRIER_SANDBOX_CAP_ADD:-NET_RAW,DAC_OVERRIDE}
      PARRIER_ANDROID_DEVICE: ${PARRIER_ANDROID_DEVICE:-}
      ADB_SERVER_SOCKET: ${PARRIER_ADB_SERVER_SOCKET:-tcp:host.docker.internal:5037}
      PARRIER_CAIDO_SIDECAR_HOST: host.docker.internal
      PARRIER_CAIDO_SIDECAR_PORT: ${PARRIER_CAIDO_SIDECAR_PORT:-}
      PARRIER_CAIDO_URL: ${PARRIER_CAIDO_URL:-}
      PARRIER_CAIDO_TOKEN: ${PARRIER_CAIDO_TOKEN:-}
    extra_hosts: ["host.docker.internal:host-gateway"]
    volumes:
      - type: bind
        source: ${PARRIER_HOST_RUNS_DIR:?run via the parrier launcher}
        target: /runs
      - type: bind
        source: ${PARRIER_HOST_TARGETS_DIR:?run via the parrier launcher}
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
'@
$compose = $compose.Replace('__ENGINE_IMAGE__', $EngineImage).
                    Replace('__PROXY_IMAGE__',  $ProxyImage).
                    Replace('__SANDBOX_IMAGE__', $SandboxImage)
# LF line endings and UTF-8 without BOM: compose and docker read it cleanly.
$composePath = Join-Path $HomeDir 'docker-compose.yml'
[System.IO.File]::WriteAllText($composePath, ($compose -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))

# --- launcher ----------------------------------------------------------------
# parrier.cmd (on PATH) shims to Parrier.ps1, the Windows counterpart of the
# POSIX bin/parrier launcher: prepares host dirs and the sandbox network, then
# runs the engine container.
$launchPs1 = @'
#requires -Version 5.1
# Parrier launcher (Windows). Installed by parrier.udp.re/install.
$ErrorActionPreference = 'Stop'
$root = if ($env:PARRIER_HOME) { $env:PARRIER_HOME } else { Join-Path $HOME '.parrier' }
$compose = Join-Path $root 'docker-compose.yml'

$runs = if ($env:PARRIER_HOST_RUNS_DIR) { $env:PARRIER_HOST_RUNS_DIR } else { Join-Path $root 'runs' }
$targets = if ($env:PARRIER_HOST_TARGETS_DIR) { $env:PARRIER_HOST_TARGETS_DIR } else { Join-Path $root 'targets' }
foreach ($d in @($runs, $targets)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}
# Docker bind mounts use forward slashes on Windows.
$env:PARRIER_HOST_RUNS_DIR = $runs.Replace('\', '/')
$env:PARRIER_HOST_TARGETS_DIR = $targets.Replace('\', '/')

& docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine('ERROR: Docker is not responding. Start Docker Desktop and try again.'); exit 1 }

# Compose creates only networks a started service uses, and no service uses
# this one, so create it up front. Sandboxes attach to it through the proxy.
$networks = @(& docker network ls --format '{{.Name}}')
if ($networks -notcontains 'parrier-sandbox-egress') {
    & docker network create parrier-sandbox-egress | Out-Null
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

switch ($args[0]) {
    # Re-run the published installer: it rewrites the compose file with the
    # new release's pinned tags, rewrites this launcher and pulls the images.
    # Pulling alone would only refresh the tag already installed.
    'update' { Invoke-RestMethod https://parrier.udp.re/install.ps1 | Invoke-Expression; exit $LASTEXITCODE }
    'down'   { & docker compose -f $compose down; exit $LASTEXITCODE }
}

$runArgs = @('compose', '-f', $compose, 'run', '--rm')
if ([Console]::IsInputRedirected) { $runArgs += '-T' }
# Forward the caller's model and engine settings (PARRIER_MODEL, PARRIER_API_KEY,
# ...). Host-path variables stay out: inside the container they mean /runs etc.
Get-ChildItem env: | Where-Object {
    ($_.Name -like 'PARRIER_*' -or $_.Name -in 'LLM_API_KEY', 'LLM_API_BASE', 'OPENAI_API_KEY') -and
    $_.Name -notlike 'PARRIER_HOST_*' -and
    $_.Name -notin 'PARRIER_HOME', 'PARRIER_RUNS_DIR', 'PARRIER_PROVIDERS_PATH', 'PARRIER_SANDBOX_NETWORK'
} | ForEach-Object { $runArgs += @('-e', $_.Name) }
$runArgs += 'parrier'
if ($args.Count -gt 0) { $runArgs += $args }
& docker @runArgs
exit $LASTEXITCODE
'@
$launchPath = Join-Path $HomeDir 'bin\Parrier.ps1'
[System.IO.File]::WriteAllText($launchPath, $launchPs1, (New-Object System.Text.UTF8Encoding $false))

$cmdShim = @'
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Parrier.ps1" %*
'@
Set-Content -LiteralPath (Join-Path $HomeDir 'bin\parrier.cmd') -Value $cmdShim -Encoding ASCII
Step 'configuration and launcher written'

# --- pull images -------------------------------------------------------------
$env:PARRIER_HOST_RUNS_DIR    = (Join-Path $HomeDir 'runs').Replace('\', '/')
$env:PARRIER_HOST_TARGETS_DIR = (Join-Path $HomeDir 'targets').Replace('\', '/')

Spin 'pulling engine + proxy images' {
    param($c, $r, $t)
    $env:PARRIER_HOST_RUNS_DIR = $r; $env:PARRIER_HOST_TARGETS_DIR = $t
    & docker compose -f $c pull -q docker-proxy parrier
    if ($LASTEXITCODE -ne 0) { throw 'docker compose pull failed' }
} @($composePath, $env:PARRIER_HOST_RUNS_DIR, $env:PARRIER_HOST_TARGETS_DIR)

if ($env:PARRIER_WITH_SANDBOX -eq '1') {
    Spin 'pulling sandbox image (~3 GB)' {
        param($img)
        & docker pull -q $img
        if ($LASTEXITCODE -ne 0) { throw 'docker pull failed' }
    } @($SandboxImage)
} else {
    Note 'the ~3 GB sandbox image downloads on your first scan'
}

# --- PATH --------------------------------------------------------------------
$binDir = (Join-Path $HomeDir 'bin')
$userPath = [string][Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Environment', 'Path', '')
$onPath = $false
foreach ($entry in ($userPath -split ';')) {
    if ($entry.Trim().TrimEnd('\') -ieq $binDir.TrimEnd('\')) { $onPath = $true; break }
}
if (-not $onPath) {
    $new = if ([string]::IsNullOrWhiteSpace($userPath)) { $binDir } else { $userPath.TrimEnd(';') + ';' + $binDir }
    [Environment]::SetEnvironmentVariable('Path', $new, 'User')
    $env:PATH = $env:PATH.TrimEnd(';') + ';' + $binDir
    $pathAdded = $true
}

# --- done --------------------------------------------------------------------
Write-Host ''
Write-Host "  $Grn$GOk installed$Rst  ${Dim}v$Version$Rst"
Write-Host ''
Write-Host "  ${Bold}start$Rst          parrier chat"
Write-Host "  ${Bold}model$Rst          /model in the console: pick a provider, paste a key"
Write-Host "  ${Bold}update$Rst         parrier update"
if ($pathAdded) {
    Write-Host ''
    Write-Host "  ${Dim}added $binDir to your PATH $GDash open a new terminal to use 'parrier'$Rst"
}
Write-Host ''
