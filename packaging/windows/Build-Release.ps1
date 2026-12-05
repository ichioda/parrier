#requires -Version 5.1
# Builds the source-free Windows release bundle.
#
# Run this on a trusted machine with Docker Desktop (Linux containers) and the
# source checkout. The collaborators never run this script and never receive
# the repository.
#
# Output:
#   dist\Parrier-<version>-windows-amd64\        (folder)
#   dist\Parrier-<version>-windows-amd64.zip       (portable archive)
#
# The bundle contains the Parrier/proxy images, an image-only compose file, the
# Windows installer/launcher, checksums, README, and LICENSE. It contains no Go
# source. The public sandbox image is downloaded by the installer unless
# -IncludeSandbox:$true is used for a fully offline bundle.
[CmdletBinding()]
param(
    [string]$Version = '0.1.5',
    [string]$OutDir = 'dist',
    [bool]$IncludeSandbox = $false,
    [bool]$IncludeLab = $false
)

$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$') {
    throw "Invalid version '$Version'."
}

$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
if (-not [System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir = Join-Path $repo $OutDir
}
$stageName = "Parrier-$Version-windows-amd64"
$stage = Join-Path $OutDir $stageName

function Assert-LastExit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)." }
}

function Test-ImagePrivacy([string]$Image, [bool]$HasShell) {
    Write-Host "Auditing $Image ..."

    $history = (& docker history --no-trunc $Image | Out-String)
    Assert-LastExit "docker history $Image"
    foreach ($marker in @('C:\Users\', 'C:/Users/', '/Users/', 'OneDrive', 'Desktop')) {
        if ($history.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "Image $Image build history contains a host path marker '$marker'."
        }
    }

    $envJson = (& docker inspect --format '{{json .Config.Env}}' $Image | Out-String)
    Assert-LastExit "docker inspect env $Image"
    if ($envJson -match '(?i)(API_KEY|TOKEN|SECRET|PASSWORD|ACCESS_KEY)\s*=') {
        throw "Image $Image config carries what looks like a secret environment variable."
    }

    $labels = (& docker inspect --format '{{json .Config.Labels}}' $Image | Out-String)
    Assert-LastExit "docker inspect labels $Image"
    # Upstream base images (the Kali-derived sandbox family) carry their own
    # public OCI source/revision labels. Only labels pointing at THIS checkout
    # leak the operator's repository, so the check matches its remote, HEAD sha,
    # and local path instead of any "source"/"revision" key.
    $origin = ''
    $head = ''
    if (Test-Path (Join-Path $repo '.git')) {
        $remotes = (@(& git -C $repo remote) | ForEach-Object { $_.Trim() })
        if ($remotes -contains 'origin') {
            $origin = (& git -C $repo remote get-url origin | Out-String).Trim()
        }
        $head = (& git -C $repo rev-parse HEAD | Out-String).Trim()
    }
    if ($origin -and $labels.IndexOf($origin, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "Image $Image labels carry this repository's remote URL ($origin). Build without provenance/VCS labels."
    }
    if ($head -and $labels.IndexOf($head, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "Image $Image labels carry this repository's HEAD sha. Build without provenance/VCS labels."
    }
    if ($labels -match [regex]::Escape($repo)) {
        throw "Image $Image labels carry a local path from this checkout."
    }

    if (-not $HasShell) { return }

    $audit = @'
set -eu
# Source scan is scoped to the directories Parrier's own build stages
# populate. The lab image's context is containers/ (one file), and the
# Kali-derived base legitimately ships toolchain and vendored sources
# (/usr/share/go*, semgrep tree-sitter checkouts) that are upstream content,
# not this repository's source.
hits=$(find /home/parrier /opt /app /srv /root /workspace /runs /targets -xdev \
    \( -type f \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' -o -name 'providers.json' -o -name 'proxies.json' \) -o -type d -name '.git' \) \
    2>/dev/null || true)
if [ -n "$hits" ]; then
  printf '%s\n' "$hits"
  exit 1
fi
for dir in /home/parrier /runs /targets /workspace; do
  [ -d "$dir" ] || continue
  secrets=$(find "$dir" -type f \( -name '.env' -o -name '*.pem' -o -name '*.key' \) 2>/dev/null || true)
  if [ -n "$secrets" ]; then
    printf '%s\n' "$secrets"
    exit 1
  fi
done
if [ -d /home/parrier/.parrier ]; then
  secrets=$(find /home/parrier/.parrier -type f 2>/dev/null || true)
  if [ -n "$secrets" ]; then
    printf '%s\n' "$secrets"
    exit 1
  fi
fi
'@
    # PowerShell here-strings use CRLF on Windows; sh in the container needs LF.
    # Pass the script base64-encoded: Windows PowerShell mangles multiline
    # native arguments, and piping CRLF into `sh -s` breaks the `if/fi` blocks.
    $audit = $audit -replace "`r`n", "`n"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($audit))
    $result = (& docker run --rm --entrypoint sh $Image -c "echo $encoded | base64 -d | sh" 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "Image $Image contains source or operator secrets: $result"
    }
    if ($result.Trim().Length -gt 0) {
        throw "Image audit for $Image returned unexpected output: $result"
    }
}

Push-Location $repo
try {
    & docker version --format '{{.Server.Os}}' *> $null
    Assert-LastExit 'Docker daemon probe'
    $serverOs = (& docker version --format '{{.Server.Os}}').Trim()
    if ($serverOs -ne 'linux') {
        throw "Docker Desktop is using '$serverOs' containers. Switch to Linux containers and retry."
    }

    Write-Host "Building Parrier $Version ..."
    & docker build --platform linux/amd64 `
        --provenance=false `
        --build-arg "VERSION=$Version" `
        -f docker/Dockerfile --target parrier `
        -t "parrier:$Version" -t parrier:local .
    Assert-LastExit 'parrier image build'

    # The proxy build has no version flag of its own.
    & docker build --platform linux/amd64 `
        --provenance=false `
        -f docker/Dockerfile --target docker-proxy `
        -t "parrier-docker-proxy:$Version" -t parrier-docker-proxy:local .
    Assert-LastExit 'docker-proxy image build'

    $images = @('parrier:local', 'parrier-docker-proxy:local')
    Test-ImagePrivacy 'parrier:local' $true
    Test-ImagePrivacy 'parrier-docker-proxy:local' $false

    if ($IncludeSandbox) {
        Write-Host 'Pulling the stock sandbox image for offline use ...'
        & docker pull ichioda/parrier-sandbox:0.1.5
        Assert-LastExit 'sandbox image pull'
        $images += 'ichioda/parrier-sandbox:0.1.5'
    }

    if ($IncludeSandbox -or $IncludeLab) {
        Write-Host 'Building the SecLists sandbox image ...'
        & docker build --platform linux/amd64 `
            --provenance=false `
            -f containers/Dockerfile.sandbox `
            -t parrier-sandbox:local containers
        Assert-LastExit 'sandbox image build'
        Test-ImagePrivacy 'parrier-sandbox:local' $true
        $images += 'parrier-sandbox:local'
    }

    if ($IncludeLab) {
        Write-Host 'Building the Android lab image ...'
        & docker build --platform linux/amd64 `
            --provenance=false `
            -f containers/Dockerfile.lab `
            --build-arg BASE_IMAGE=parrier-sandbox:local `
            -t parrier-lab:local containers
        Assert-LastExit 'lab image build'
        Test-ImagePrivacy 'parrier-lab:local' $true
        $images += 'parrier-lab:local'
    }

    Write-Host "Staging $stage ..."
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
    $imagesDir = Join-Path $stage 'images'
    New-Item -ItemType Directory -Force -Path $imagesDir | Out-Null

    & docker save -o (Join-Path $imagesDir 'parrier-images.tar') $images
    Assert-LastExit 'docker save'

    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'docker-compose.release.yml') -Destination (Join-Path $stage 'docker-compose.yml')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-Parrier.ps1') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Run-Parrier.ps1') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.txt') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination $stage

    $files = @(
        'images/parrier-images.tar',
        'docker-compose.yml',
        'Install-Parrier.ps1',
        'Run-Parrier.ps1',
        'README.txt',
        'LICENSE'
    )
    $sums = foreach ($rel in $files) {
        $path = Join-Path $stage $rel
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $rel"
    }
    # Write LF, not PowerShell's Windows CRLF: sha256sum -c consumes this file
    # outside PowerShell, and a trailing CR makes every path fail to open.
    [System.IO.File]::WriteAllText(
        (Join-Path $stage 'SHA256SUMS'),
        (($sums -join "`n") + "`n"),
        [System.Text.Encoding]::ASCII
    )

    $archiveName = "$stageName.zip"
    $archive = Join-Path $OutDir $archiveName
    $legacyTar = Join-Path $OutDir "$stageName.tar.gz"
    if (Test-Path -LiteralPath $legacyTar) {
        Remove-Item -LiteralPath $legacyTar -Force
    }
    if (Test-Path -LiteralPath $archive) {
        Remove-Item -LiteralPath $archive -Force
    }
    Write-Host "Creating $archive ..."
    # Compress-Archive (PS 5.1) caps out around 4 GB; the bundle with the lab
    # image exceeds it. Windows' bundled bsdtar writes zip64 directly.
    & "$env:SystemRoot\System32\tar.exe" -a -cf $archive -C $OutDir $stageName
    Assert-LastExit 'zip archive (tar.exe)'
    if (-not (Test-Path -LiteralPath $archive)) {
        throw 'ZIP archive was not created.'
    }
    # Windows PowerShell's archive module can leave an intermediate tar staging
    # directory behind. It is not part of the release.
    $staleTar = Join-Path $OutDir "$stageName.tar"
    if (Test-Path -LiteralPath $staleTar) {
        Remove-Item -LiteralPath $staleTar -Recurse -Force
    }
    Write-Host "Archive: $archive"
    Write-Host ("SHA256:  " + (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant())

    $size = (Get-ChildItem -LiteralPath $stage -Recurse -File | Measure-Object -Property Length -Sum).Sum
    Write-Host ("Bundle folder: {0} ({1:N1} MB)" -f $stage, ($size / 1MB))
    Write-Host 'Done.'
} finally {
    Pop-Location
}
