[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot

function Invoke-Cargo {
    param([string[]]$CargoArgs)
    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo $($CargoArgs -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Get-CrateVersion {
    param([string]$Manifest)
    $text = Get-Content -Raw $Manifest
    $match = [regex]::Match($text, '(?m)^\s*version\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
        throw "Could not read the version from $Manifest"
    }
    return $match.Groups[1].Value
}

function Get-EnvValue {
    param([string]$Name)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) {
        return $null
    }
    return $value.Trim()
}

function Find-SignTool {
    $explicit = Get-EnvValue "DWARPAL_SIGNTOOL"
    if ($explicit) {
        if (-not (Test-Path -LiteralPath $explicit -PathType Leaf)) {
            throw "DWARPAL_SIGNTOOL points to $explicit, which does not exist"
        }
        return (Resolve-Path -LiteralPath $explicit).Path
    }
    $onPath = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($onPath) {
        return $onPath.Source
    }
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
    $kitRoots = @()
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($base) {
            $kitRoots += (Join-Path $base "Windows Kits\10\bin")
        }
    }
    foreach ($kit in $kitRoots) {
        if (-not (Test-Path -LiteralPath $kit)) {
            continue
        }
        $versions = Get-ChildItem -LiteralPath $kit -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+(\.\d+){3}$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($v in $versions) {
            $candidate = Join-Path $v.FullName "$arch\signtool.exe"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return $candidate
            }
        }
        $flat = Join-Path $kit "$arch\signtool.exe"
        if (Test-Path -LiteralPath $flat -PathType Leaf) {
            return $flat
        }
    }
    return $null
}

function Get-SigningPlan {
    $pfx = Get-EnvValue "DWARPAL_SIGN_PFX"
    $thumb = Get-EnvValue "DWARPAL_SIGN_THUMBPRINT"
    $dlib = Get-EnvValue "DWARPAL_TRUSTED_SIGNING_DLIB"
    $metadata = Get-EnvValue "DWARPAL_TRUSTED_SIGNING_METADATA"
    $chosen = @()
    if ($pfx) { $chosen += "pfx" }
    if ($thumb) { $chosen += "store" }
    if ($dlib -or $metadata) { $chosen += "trusted" }
    if ($chosen.Count -gt 1) {
        throw "More than one signing method is configured ($($chosen -join ', ')). Set only one of DWARPAL_SIGN_PFX, DWARPAL_SIGN_THUMBPRINT or DWARPAL_TRUSTED_SIGNING_DLIB."
    }
    if ($chosen.Count -eq 0) {
        return [pscustomobject]@{ Mode = "none"; Args = @(); Display = @(); Timestamp = $null }
    }
    $mode = $chosen[0]
    $timestamp = Get-EnvValue "DWARPAL_TIMESTAMP_URL"
    if (-not $timestamp) {
        $timestamp = if ($mode -eq "trusted") { "http://timestamp.acs.microsoft.com" } else { "http://timestamp.digicert.com" }
    }
    $common = @("sign", "/fd", "SHA256", "/tr", $timestamp, "/td", "SHA256", "/d", "Dwarpal")
    $url = Get-EnvValue "DWARPAL_SIGN_URL"
    if ($url) {
        $common += @("/du", $url)
    }
    switch ($mode) {
        "pfx" {
            if (-not (Test-Path -LiteralPath $pfx -PathType Leaf)) {
                throw "DWARPAL_SIGN_PFX points to $pfx, which does not exist"
            }
            $password = [Environment]::GetEnvironmentVariable("DWARPAL_SIGN_PASSWORD")
            $extra = @("/f", (Resolve-Path -LiteralPath $pfx).Path)
            $shown = $extra
            if ($null -ne $password -and $password -ne "") {
                $extra += @("/p", $password)
                $shown += @("/p", "********")
            }
            else {
                Write-Warning "DWARPAL_SIGN_PASSWORD is not set; signing with the PFX file without a password."
            }
        }
        "store" {
            $clean = ($thumb -replace '[^0-9A-Fa-f]', '')
            if ($clean.Length -ne 40) {
                throw "DWARPAL_SIGN_THUMBPRINT must be the 40-character SHA-1 thumbprint of the certificate"
            }
            $extra = @("/sha1", $clean)
            if ((Get-EnvValue "DWARPAL_SIGN_MACHINE_STORE") -eq "1") {
                $extra += "/sm"
            }
            $shown = $extra
        }
        "trusted" {
            if (-not $dlib -or -not $metadata) {
                throw "Trusted Signing needs both DWARPAL_TRUSTED_SIGNING_DLIB and DWARPAL_TRUSTED_SIGNING_METADATA"
            }
            foreach ($file in @($dlib, $metadata)) {
                if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
                    throw "$file does not exist"
                }
            }
            $extra = @("/dlib", (Resolve-Path -LiteralPath $dlib).Path, "/dmdf", (Resolve-Path -LiteralPath $metadata).Path)
            $shown = $extra
        }
    }
    return [pscustomobject]@{
        Mode      = $mode
        Args      = $common + $extra
        Display   = $common + $shown
        Timestamp = $timestamp
    }
}

function Invoke-Sign {
    param([string]$SignTool, $Plan, [string]$File)
    Write-Host "Signing $(Split-Path -Leaf $File)..."
    $attempt = 0
    while ($true) {
        $attempt++
        $signArgs = @($Plan.Args) + @($File)
        & $SignTool @signArgs | Out-Host
        if ($LASTEXITCODE -eq 0) {
            break
        }
        if ($attempt -ge 3) {
            throw "signtool could not sign $File (exit code $LASTEXITCODE)"
        }
        Write-Warning "Signing failed (often a busy timestamp server); retrying in 5 seconds..."
        Start-Sleep -Seconds 5
    }
    & $SignTool verify /pa /q $File | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "The signature on $File does not verify. Is the certificate trusted on this PC and valid for code signing?"
    }
}

function Write-Sums {
    param([string]$Dist, [string[]]$Files)
    $lines = foreach ($f in $Files) {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $f)"
    }
    $path = Join-Path $Dist "SHA256SUMS.txt"
    $text = ($lines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

Push-Location $root
try {
    $version = Get-CrateVersion (Join-Path $root "installer\Cargo.toml")
    foreach ($manifest in @("Cargo.toml", "ui\Cargo.toml")) {
        $other = Get-CrateVersion (Join-Path $root $manifest)
        if ($other -ne $version) {
            throw "$manifest has version $other but installer\Cargo.toml has $version. Give all three crates the same version before packaging."
        }
    }

    $plan = Get-SigningPlan
    $signTool = $null
    if ($plan.Mode -ne "none") {
        $signTool = Find-SignTool
        if (-not $signTool) {
            throw "Signing is configured ($($plan.Mode)) but signtool.exe was not found. Install the Windows SDK signing tools, or set DWARPAL_SIGNTOOL to its full path."
        }
    }
    $repo = Get-EnvValue "DWARPAL_UPDATE_REPO"

    if ($WhatIfPreference) {
        $found = Find-SignTool
        Write-Host "Dwarpal $version packaging plan (nothing is built or signed with -WhatIf)"
        Write-Host ("  signtool:      {0}" -f $(if ($found) { $found } else { "not found" }))
        Write-Host ("  signing mode:  {0}" -f $plan.Mode)
        if ($plan.Mode -ne "none") {
            Write-Host ("  timestamp:     {0}" -f $plan.Timestamp)
            Write-Host ("  command:       signtool {0} <file>" -f ($plan.Display -join " "))
        }
        Write-Host ("  update source: {0}" -f $(if ($repo) { "https://github.com/$repo/releases" } else { "none (DWARPAL_UPDATE_REPO is not set)" }))
        Write-Host ("  output:        {0}" -f (Join-Path $root "dist\DwarpalSetup-$version.exe"))
        return
    }

    if ($plan.Mode -eq "none") {
        Write-Warning "No code-signing certificate is configured, so this build is UNSIGNED. Windows SmartScreen will warn people who run it and antivirus products are more likely to flag it. Set DWARPAL_SIGN_PFX, DWARPAL_SIGN_THUMBPRINT or DWARPAL_TRUSTED_SIGNING_DLIB to sign (see docs\RELEASING.md)."
    }
    else {
        Write-Host "Code signing: $($plan.Mode) with $signTool"
    }
    if ($repo) {
        Write-Host "In-app updates will check https://github.com/$repo/releases"
    }
    else {
        Write-Warning "DWARPAL_UPDATE_REPO is not set, so this build's app will not check for updates."
    }

    Write-Host "Building Dwarpal $version (engine and desktop app)..."
    Invoke-Cargo @("build", "--release", "-p", "dwarpal", "-p", "dwarpal-ui")

    $release = Join-Path $root "target\release"
    $payload = @("dwarpal.exe", "dwarpal-ui.exe") | ForEach-Object { Join-Path $release $_ }
    foreach ($file in $payload) {
        if (-not (Test-Path -LiteralPath $file)) {
            throw "Expected $file after the build"
        }
    }
    if ($signTool) {
        foreach ($file in $payload) {
            Invoke-Sign -SignTool $signTool -Plan $plan -File $file
        }
    }

    Write-Host "Building the installer with the payload embedded..."
    $env:DWARPAL_PAYLOAD_DIR = (Resolve-Path $release).Path
    try {
        Invoke-Cargo @("build", "--release", "-p", "dwarpal-setup")
    }
    finally {
        Remove-Item Env:\DWARPAL_PAYLOAD_DIR -ErrorAction SilentlyContinue
    }

    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $target = Join-Path $dist "DwarpalSetup-$version.exe"
    Copy-Item -Force (Join-Path $release "dwarpal-setup.exe") $target
    if ($signTool) {
        Invoke-Sign -SignTool $signTool -Plan $plan -File $target
    }

    $sums = Write-Sums -Dist $dist -Files @($target)

    $size = (Get-Item $target).Length
    Write-Host ""
    Write-Host ("Installer ready: {0}" -f $target)
    Write-Host ("Size: {0:N1} MB ({1:N0} bytes)" -f ($size / 1MB), $size)
    Write-Host ("Checksums: {0}" -f $sums)
    Write-Host ("Signed: {0}" -f $(if ($signTool) { "yes ($($plan.Mode))" } else { "NO" }))
    Write-Host "Upload both files to the GitHub release for v$version."
}
finally {
    Pop-Location
}
