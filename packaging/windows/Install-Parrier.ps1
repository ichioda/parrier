#requires -Version 5.1
# Portable installer for the prebuilt Parrier images.
#
# The extracted folder IS the installation. Nothing is copied to
# %LOCALAPPDATA%\Programs. This script loads the images, creates parrier.cmd in
# this folder, and adds the folder to the current user's PATH.
#
# This script never builds anything and never needs the source tree. It expects
# the release bundle layout:
#
#   Install-Parrier.ps1
#   Run-Parrier.ps1
#   docker-compose.yml
#   images\parrier-images.tar
#   SHA256SUMS
#   README.txt
#   LICENSE
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\Install-Parrier.ps1
#
# Automation:
#   -NoPath    load images and create parrier.cmd, but do not change PATH
[CmdletBinding()]
param(
    [switch]$NoPath
)

$ErrorActionPreference = 'Stop'
$bundle = $PSScriptRoot
$imagesTar = Join-Path $bundle 'images\parrier-images.tar'
$sumsPath = Join-Path $bundle 'SHA256SUMS'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("ERROR: $Message")
    exit 1
}

function Test-PathEntry([string]$Entry, [string]$Target) {
    if ([string]::IsNullOrWhiteSpace($Entry)) { return $false }
    return [string]::Equals(
        $Entry.Trim().TrimEnd('\'),
        $Target.TrimEnd('\'),
        [System.StringComparison]::OrdinalIgnoreCase
    )
}

function Add-ToCurrentPath([string]$Dir) {
    $parts = @($env:PATH -split ';' | Where-Object { $_.Trim() -ne '' })
    foreach ($part in $parts) {
        if (Test-PathEntry $part $Dir) { return }
    }
    $env:PATH = (($parts + $Dir) -join ';')
}

# Explorer caches its environment. Broadcast WM_SETTINGCHANGE so new terminal
# windows see the updated user PATH without a sign-out.
function Send-EnvironmentChange {
    try {
        if (-not ('ParrierEnvBroadcast' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class ParrierEnvBroadcast {
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
        uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

    public static void Broadcast() {
        UIntPtr result;
        SendMessageTimeout(new IntPtr(0xffff), 0x001A, UIntPtr.Zero,
            "Environment", 0x0002, 5000, out result);
    }
}
'@ -ErrorAction Stop | Out-Null
        }
        [ParrierEnvBroadcast]::Broadcast()
    } catch {
        Write-Warning 'PATH updated; open a new terminal to pick it up.'
    }
}

function Add-ToUserPath([string]$Dir) {
    $target = [System.IO.Path]::GetFullPath($Dir).TrimEnd('\')
    $key = Get-Item -LiteralPath 'HKCU:\Environment'
    $current = [string]$key.GetValue(
        'Path', '',
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    )
    $exists = $false
    foreach ($entry in ($current -split ';')) {
        if (Test-PathEntry $entry $target) {
            $exists = $true
            break
        }
    }
    if ($exists) {
        Write-Host "User PATH already contains: $target"
    } else {
        $new = if ([string]::IsNullOrWhiteSpace($current)) {
            $target
        } else {
            $current.TrimEnd(';') + ';' + $target
        }
        # ExpandString preserves entries such as %USERPROFILE% in the user PATH.
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' -Value $new -Type ExpandString
        Write-Host "Added to user PATH: $target"
    }
    Add-ToCurrentPath $target
    Send-EnvironmentChange
}

if (-not (Test-Path -LiteralPath $imagesTar)) {
    Fail "Missing $imagesTar. Extract the full release bundle first."
}
if (-not (Test-Path -LiteralPath $sumsPath)) {
    Fail "Missing SHA256SUMS. Do not install from an incomplete bundle."
}
foreach ($required in @('docker-compose.yml', 'Run-Parrier.ps1')) {
    if (-not (Test-Path -LiteralPath (Join-Path $bundle $required))) {
        Fail "Missing $required. Extract the full release bundle first."
    }
}

& docker version --format '{{.Server.Version}}' *> $null
if ($LASTEXITCODE -ne 0) {
    Fail 'Docker Desktop is not running, or the Linux containers engine is unavailable.'
}
$serverOs = (& docker version --format '{{.Server.Os}}').Trim()
if ($serverOs -ne 'linux') {
    Fail "Docker Desktop is using '$serverOs' containers. Switch it to Linux containers."
}
& docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Fail 'Docker Compose v2 is required. Update Docker Desktop.'
}

# Verify every file listed in SHA256SUMS before loading anything.
$rootFull = [System.IO.Path]::GetFullPath($bundle)
$verified = 0
foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
    $m = [regex]::Match($line, '^([0-9a-fA-F]{64})\s+(.+)$')
    if (-not $m.Success) { continue }
    $expected = $m.Groups[1].Value.ToLowerInvariant()
    $rel = $m.Groups[2].Value.Trim()
    $path = Join-Path $bundle ($rel -replace '/', '\')
    $full = [System.IO.Path]::GetFullPath($path)
    if (-not $full.StartsWith($rootFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "SHA256SUMS entry escapes the bundle: $rel"
    }
    if (-not (Test-Path -LiteralPath $full)) {
        Fail "SHA256SUMS lists a missing file: $rel"
    }
    $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        Fail "Checksum mismatch for $rel. Expected $expected, got $actual."
    }
    $verified++
}
if ($verified -eq 0) {
    Fail 'SHA256SUMS has no verifiable entries.'
}

Write-Host 'Loading Parrier images...'
& docker load -i $imagesTar
if ($LASTEXITCODE -ne 0) {
    Fail 'docker load failed.'
}

& docker image inspect parrier:local parrier-docker-proxy:local *> $null
if ($LASTEXITCODE -ne 0) {
    Fail 'The loaded archive did not contain parrier:local and parrier-docker-proxy:local.'
}

$sandboxImage = 'ichioda/parrier-sandbox:0.1.6'
& docker image inspect $sandboxImage *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Downloading sandbox image $sandboxImage (~6 GB, first install only)..."
    & docker pull $sandboxImage
    if ($LASTEXITCODE -ne 0) {
        Fail 'Could not download the sandbox image. Check the internet connection and retry.'
    }
} else {
    Write-Host "Sandbox image already present: $sandboxImage"
}

# Runs stay inside the portable folder. Provider settings live in the
# parrier-home Docker volume.
foreach ($dir in @((Join-Path $bundle 'data\runs'), (Join-Path $bundle 'data\targets'))) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
}

$cmd = @'
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Run-Parrier.ps1" %*
'@
Set-Content -LiteralPath (Join-Path $bundle 'parrier.cmd') -Value $cmd -Encoding ASCII

if (-not $NoPath) {
    Add-ToUserPath $bundle
} else {
    Write-Host 'PATH not modified (-NoPath).'
}

Write-Host ''
Write-Host "Parrier is installed in: $bundle"
Write-Host 'Run from this or any new terminal: parrier chat'
Write-Host "Data: $bundle\data"
Write-Host ''
Write-Host 'Portable: keep this folder where it is. If you move it, run Install-Parrier.ps1 again.'
Write-Host 'Update: extract the new bundle over this folder and run Install-Parrier.ps1 again.'
Write-Host 'Remove: delete this folder and remove it from the user PATH. The parrier-home Docker volume keeps provider settings.'
