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

function Get-BuildFlags {
    $flags = @()
    if ($env:CARGO_ENCODED_RUSTFLAGS) {
        $flags += $env:CARGO_ENCODED_RUSTFLAGS.Split([char]0x1f)
    }
    elseif ($env:RUSTFLAGS) {
        $flags += @($env:RUSTFLAGS -split '\s+' | Where-Object { $_ })
    }
    $cargo = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
    $toolchain = (& rustc --print sysroot).Trim()
    foreach ($pair in @(@($env:USERPROFILE, "/home"), @($toolchain, "/rust"), @($cargo, "/cargo"), @($root, "/dwarpal"))) {
        $flags += "--remap-path-prefix=$($pair[0].TrimEnd('\'))=$($pair[1])"
    }
    return $flags
}

function Set-BuildFlags {
    param([string[]]$Flags)
    $env:CARGO_ENCODED_RUSTFLAGS = $Flags -join [string][char]0x1f
}

function Build-ScriptScanner {
    param([string]$Release, [string[]]$Flags)
    $output = Join-Path $root "target\amsi"
    try {
        Set-BuildFlags ($Flags + @("-C", "target-feature=+crt-static"))
        foreach ($build in @(@("x86_64-pc-windows-msvc", "dwarpal-amsi.dll"), @("i686-pc-windows-msvc", "dwarpal-amsi32.dll"))) {
            Invoke-Cargo @("build", "--release", "-p", "dwarpal-amsi", "--target", $build[0], "--target-dir", $output)
            $built = Join-Path $output "$($build[0])\release\dwarpal_amsi.dll"
            Copy-Item -Force -LiteralPath $built (Join-Path $Release $build[1])
        }
    }
    finally {
        Set-BuildFlags $Flags
    }
}

function Assert-RustTarget {
    param([string]$Name)
    $sysroot = (& rustc --print sysroot).Trim()
    if (-not (Test-Path -LiteralPath (Join-Path $sysroot "lib\rustlib\$Name\lib") -PathType Container)) {
        throw "The Rust target $Name is not installed. Run: rustup target add $Name"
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

function Get-UpdateKeys {
    param([string]$Root)
    $file = Join-Path $Root "update-keys.txt"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "$file is missing. It may be empty, but the app can't be built without it."
    }
    $keys = @(Get-Content -LiteralPath $file | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($key in $keys) {
        if ($key -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "update-keys.txt has a line that is not a public key of 64 hex characters: $key"
        }
    }
    if ($keys.Count -gt 2) {
        throw "update-keys.txt lists $($keys.Count) keys. At most 2 are allowed: the current one and the next one."
    }
    return $keys
}

function Get-UpdateKeyFile {
    param([string[]]$PublicKeys)
    $path = Get-EnvValue "DWARPAL_UPDATE_KEY"
    if (-not $path) {
        return $null
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "DWARPAL_UPDATE_KEY points to $path, which does not exist. Is the USB drive with the key plugged in?"
    }
    $match = [regex]::Match((Get-Content -Raw -LiteralPath $path), '(?m)^public ([0-9a-f]{64})\r?$')
    if (-not $match.Success) {
        throw "$path is not a Dwarpal update key file"
    }
    $public = $match.Groups[1].Value
    if ($PublicKeys -notcontains $public) {
        throw "The public key of $path is not in update-keys.txt, so the app would refuse this update. Add this line to update-keys.txt: $public"
    }
    return (Resolve-Path -LiteralPath $path).ProviderPath
}

function Invoke-UpdateSign {
    param([string]$Tool, [string]$KeyFile, [string]$KeyList, [string]$File)
    $signature = "$File.sig"
    & $Tool sign $File --key $KeyFile
    if ($LASTEXITCODE -ne 0) {
        throw "The update signature could not be made (exit code $LASTEXITCODE)"
    }
    & $Tool verify $File --keys $KeyList
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force -LiteralPath $signature -ErrorAction SilentlyContinue
        throw "The update signature does not match update-keys.txt, so it was deleted"
    }
    return
}

function Assert-NoTestText {
    param([string]$File)
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($File))
    foreach ($mark in @((@("DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE") -join "-"), (@("DWARPAL", "PROBE:") -join "-"))) {
        if ($text.Contains($mark)) {
            throw "$File contains the test text $mark. Dwarpal would block its own program, or a test part was left in the release."
        }
    }
}

function Assert-NoUserFolder {
    param([string]$File)
    $latin = [System.Text.Encoding]::GetEncoding(28591)
    $text = $latin.GetString([System.IO.File]::ReadAllBytes($File))
    $folder = $env:USERPROFILE.TrimEnd('\')
    foreach ($form in @($folder, $folder.Replace('\', '/'), $folder.Replace('\', '\\'))) {
        foreach ($encoding in @([System.Text.Encoding]::UTF8, [System.Text.Encoding]::Unicode)) {
            $at = $text.IndexOf($latin.GetString($encoding.GetBytes($form)), [System.StringComparison]::OrdinalIgnoreCase)
            if ($at -ge 0) {
                throw "$File contains the user folder $form (at byte $at). The release would show who built it."
            }
        }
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

$savedFlags = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location $root
try {
    $version = Get-CrateVersion (Join-Path $root "installer\Cargo.toml")
    foreach ($manifest in @("Cargo.toml", "ui\Cargo.toml", "amsi\Cargo.toml")) {
        $other = Get-CrateVersion (Join-Path $root $manifest)
        if ($other -ne $version) {
            throw "$manifest has version $other but installer\Cargo.toml has $version. Give all four crates the same version before packaging."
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
    foreach ($name in @("x86_64-pc-windows-msvc", "i686-pc-windows-msvc")) {
        Assert-RustTarget $name
    }
    $keyList = Join-Path $root "update-keys.txt"
    $updateKeys = @(Get-UpdateKeys -Root $root)
    if ($repo -and $updateKeys.Count -eq 0) {
        throw "DWARPAL_UPDATE_REPO is set but update-keys.txt has no public key, so the app could not tell a real update from a fake one. Create an update key first (see 'Create the update key' in docs\RELEASING.md), or clear DWARPAL_UPDATE_REPO to build without updates."
    }
    $updateKeyFile = Get-UpdateKeyFile -PublicKeys $updateKeys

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
        Write-Host ("  update keys:   {0}" -f $(if ($updateKeys.Count) { "$($updateKeys.Count) in update-keys.txt" } else { "none in update-keys.txt" }))
        Write-Host ("  update sign:   {0}" -f $(if ($updateKeyFile) { "yes, with $updateKeyFile (asks for its passphrase)" } else { "no (DWARPAL_UPDATE_KEY is not set)" }))
        Write-Host ("  output:        {0}" -f (Join-Path $root "dist\DwarpalSetup-$version.exe"))
        if ($updateKeyFile) {
            Write-Host ("                 {0}" -f (Join-Path $root "dist\DwarpalSetup-$version.exe.sig"))
        }
        Write-Host ("                 {0}" -f (Join-Path $root "dist\SHA256SUMS.txt"))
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

    $flags = @(Get-BuildFlags)
    Set-BuildFlags $flags

    if ($updateKeyFile) {
        Write-Host "The installer will be signed with the update key $updateKeyFile"
        Invoke-Cargo @("build", "--release", "-p", "dwarpal-updatesign")
    }
    elseif ($updateKeys.Count) {
        Write-Warning "DWARPAL_UPDATE_KEY is not set, so the installer will not get an update signature. Installed copies refuse an update without one."
    }

    Write-Host "Building Dwarpal $version (engine and desktop app)..."
    Invoke-Cargo @("build", "--release", "-p", "dwarpal", "-p", "dwarpal-ui")

    $release = Join-Path $root "target\release"
    Write-Host "Building the script scanner (64-bit and 32-bit)..."
    Build-ScriptScanner -Release $release -Flags $flags
    $payload = @("dwarpal.exe", "dwarpal-ui.exe", "dwarpal-amsi.dll", "dwarpal-amsi32.dll") | ForEach-Object { Join-Path $release $_ }
    foreach ($file in $payload) {
        if (-not (Test-Path -LiteralPath $file)) {
            throw "Expected $file after the build"
        }
        Assert-NoTestText $file
        Assert-NoUserFolder $file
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
    $signature = "$target.sig"
    if (Test-Path -LiteralPath $signature) {
        Remove-Item -Force -LiteralPath $signature
    }
    $setup = Join-Path $release "dwarpal-setup.exe"
    Assert-NoUserFolder $setup
    Copy-Item -Force $setup $target
    if ($signTool) {
        Invoke-Sign -SignTool $signTool -Plan $plan -File $target
    }

    $sums = Write-Sums -Dist $dist -Files @($target)
    if ($updateKeyFile) {
        Write-Host "Making the update signature..."
        Invoke-UpdateSign -Tool (Join-Path $release "dwarpal-updatesign.exe") -KeyFile $updateKeyFile -KeyList $keyList -File $target
    }

    $size = (Get-Item $target).Length
    Write-Host ""
    Write-Host ("Installer ready: {0}" -f $target)
    Write-Host ("Size: {0:N1} MB ({1:N0} bytes)" -f ($size / 1MB), $size)
    Write-Host ("Checksums: {0}" -f $sums)
    Write-Host ("Signed: {0}" -f $(if ($signTool) { "yes ($($plan.Mode))" } else { "NO" }))
    Write-Host ("Update signature: {0}" -f $(if ($updateKeyFile) { $signature } else { "NO" }))
    if ($updateKeyFile) {
        Write-Host "Upload these three files to the GitHub release for v${version}:"
        foreach ($file in @($target, $signature, $sums)) {
            Write-Host "  $file"
        }
    }
    elseif ($updateKeys.Count) {
        Write-Warning "Don't publish yet. Make the update signature first, then upload the installer, the .sig file and SHA256SUMS.txt:"
        Write-Host "  cargo run --release -p dwarpal-updatesign -- sign `"$target`" --key <key file>"
    }
    else {
        Write-Host "Upload both files to the GitHub release for v$version."
    }
}
finally {
    Pop-Location
    if ($null -eq $savedFlags) {
        Remove-Item Env:\CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    }
    else {
        $env:CARGO_ENCODED_RUSTFLAGS = $savedFlags
    }
}
