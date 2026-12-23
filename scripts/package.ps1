$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    function Invoke-Cargo {
        param([string[]]$CargoArgs)
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo $($CargoArgs -join ' ') failed with exit code $LASTEXITCODE"
        }
    }

    $manifest = Get-Content -Raw (Join-Path $root "installer\Cargo.toml")
    $match = [regex]::Match($manifest, '(?m)^\s*version\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
        throw "Could not read the version from installer\Cargo.toml"
    }
    $version = $match.Groups[1].Value

    Write-Host "Building Dwarpal $version (engine and desktop app)..."
    Invoke-Cargo @("build", "--release", "-p", "dwarpal", "-p", "dwarpal-ui")

    $release = Join-Path $root "target\release"
    foreach ($name in @("dwarpal.exe", "dwarpal-ui.exe")) {
        if (-not (Test-Path (Join-Path $release $name))) {
            throw "Expected $name in $release after the build"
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

    $size = (Get-Item $target).Length
    Write-Host ""
    Write-Host ("Installer ready: {0}" -f $target)
    Write-Host ("Size: {0:N1} MB ({1:N0} bytes)" -f ($size / 1MB), $size)
}
finally {
    Pop-Location
}
