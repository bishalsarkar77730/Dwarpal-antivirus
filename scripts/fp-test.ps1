[CmdletBinding()]
param(
    [string[]]$Paths = @(
        (Join-Path $env:SystemRoot "System32"),
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)}
    ),
    [string]$Exe,
    [string]$DatabaseDir,
    [string]$OutDir = (Join-Path $env:TEMP ("dwarpal-fp-" + (Get-Date -Format "yyyyMMdd-HHmmss"))),
    [switch]$KeepScratch
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot

function Find-Dwarpal {
    if ($Exe) {
        if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
            throw "$Exe does not exist"
        }
        return (Resolve-Path -LiteralPath $Exe).Path
    }
    $candidates = @(
        (Join-Path $root "target\release\dwarpal.exe"),
        (Join-Path $root "target\debug\dwarpal.exe"),
        (Join-Path $env:ProgramFiles "Dwarpal\dwarpal.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return $c
        }
    }
    throw "dwarpal.exe was not found. Build it with 'cargo build --release -p dwarpal' or pass -Exe."
}

function Read-ScanOutput {
    param([string[]]$Lines, [string]$Folder)
    $hits = @()
    $summary = $null
    foreach ($line in $Lines) {
        if ($line -match '^\[MALICIOUS\]\s+(.+?)\s+->\s+(.+)$') {
            $hits += [pscustomobject]@{ Folder = $Folder; Verdict = "malicious"; Path = $Matches[1]; Detail = $Matches[2] }
        }
        elseif ($line -match '^\[SUSPICIOUS\]\s+(.+?)\s+->\s+(.+)$') {
            $hits += [pscustomobject]@{ Folder = $Folder; Verdict = "suspicious"; Path = $Matches[1]; Detail = $Matches[2] }
        }
        elseif ($line -match '^Scanned (\d+) files in ([\d.]+)s: (\d+) malicious, (\d+) suspicious, (\d+) unreadable') {
            $summary = [pscustomobject]@{
                Folder     = $Folder
                Files      = [int]$Matches[1]
                Seconds    = [double]$Matches[2]
                Malicious  = [int]$Matches[3]
                Suspicious = [int]$Matches[4]
                Unreadable = [int]$Matches[5]
            }
        }
    }
    return [pscustomobject]@{ Hits = $hits; Summary = $summary }
}

$Paths = @($Paths | ForEach-Object {
        if ($_ -and -not (Test-Path -LiteralPath $_) -and $_ -match '[;,]') { $_ -split '[;,]' } else { $_ }
    } | Where-Object { $_ })
$dwarpal = Find-Dwarpal
$tempRoot = [System.IO.Path]::GetFullPath($env:TEMP)
$scratchName = "dwarpal-fp-home-" + [guid]::NewGuid().ToString("N")
$scratch = Join-Path $tempRoot $scratchName
New-Item -ItemType Directory -Path $scratch | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

try {
    & $dwarpal --home $scratch init | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "dwarpal init failed with exit code $LASTEXITCODE"
    }
    $configPath = Join-Path $scratch "config.json"
    $config = Get-Content -Raw $configPath | ConvertFrom-Json
    $config.auto_quarantine = $false
    $config.defender_check = $false
    $config.watch_paths = @()
    if ($DatabaseDir) {
        if (-not (Test-Path -LiteralPath $DatabaseDir -PathType Container)) {
            throw "$DatabaseDir is not a folder"
        }
        $dbPath = (Resolve-Path -LiteralPath $DatabaseDir).Path
        if ($config.PSObject.Properties.Name -contains "detection") {
            $config.detection | Add-Member -Force -NotePropertyName data_dir -NotePropertyValue $dbPath
            $config.detection | Add-Member -Force -NotePropertyName location_confirmed -NotePropertyValue $true
        }
        else {
            $config | Add-Member -NotePropertyName detection -NotePropertyValue ([pscustomobject]@{ data_dir = $dbPath; location_confirmed = $true })
        }
    }
    else {
        Write-Warning "No -DatabaseDir given, so only the signatures built into dwarpal.exe are tested. Pass the folder of a downloaded detection database to test it too."
    }
    [System.IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "Dwarpal false-positive test"
    Write-Host "  engine:  $dwarpal"
    Write-Host "  scratch: $scratch (temporary Dwarpal home, deleted afterwards)"
    Write-Host "  results: $OutDir"
    Write-Host "  mode:    read-only scan, nothing is quarantined or changed"
    Write-Host ""

    $allHits = @()
    $summaries = @()
    foreach ($folder in $Paths) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) {
            Write-Warning "Skipping $folder (not a folder)"
            continue
        }
        Write-Host "Scanning $folder ..."
        $lines = & $dwarpal --home $scratch scan $folder 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
        if ($code -ne 0 -and $code -ne 2) {
            Write-Warning "dwarpal exited with code $code while scanning $folder"
        }
        $parsed = Read-ScanOutput -Lines $lines -Folder $folder
        $allHits += $parsed.Hits
        if ($parsed.Summary) {
            $summaries += $parsed.Summary
            Write-Host ("  {0:N0} files in {1:N0} s: {2} malicious, {3} suspicious, {4} unreadable" -f $parsed.Summary.Files, $parsed.Summary.Seconds, $parsed.Summary.Malicious, $parsed.Summary.Suspicious, $parsed.Summary.Unreadable)
        }
        else {
            Write-Warning "Could not read the scan summary for $folder"
        }
    }

    $hitsCsv = Join-Path $OutDir "likely-false-positives.csv"
    $summaryCsv = Join-Path $OutDir "summary.csv"
    if ($allHits.Count) {
        $allHits | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $hitsCsv
    }
    else {
        Set-Content -Encoding UTF8 -Path $hitsCsv -Value '"Folder","Verdict","Path","Detail"'
    }
    if ($summaries.Count) {
        $summaries | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $summaryCsv
    }

    $files = 0
    foreach ($s in $summaries) {
        $files += $s.Files
    }
    $mal = @($allHits | Where-Object Verdict -eq "malicious").Count
    $sus = @($allHits | Where-Object Verdict -eq "suspicious").Count
    Write-Host ""
    Write-Host "Every detection below is in a folder that should be clean, so treat it as a likely false positive."
    Write-Host "Check each one (signed by Microsoft or a known vendor? same hash known-good elsewhere?) before calling it real."
    Write-Host ""
    if ($files -gt 0) {
        Write-Host ("Files scanned:          {0:N0}" -f $files)
        Write-Host ("Malicious verdicts:     {0}  ({1:P4} of files)" -f $mal, ($mal / $files))
        Write-Host ("Suspicious verdicts:    {0}  ({1:P4} of files)" -f $sus, ($sus / $files))
    }
    foreach ($h in ($allHits | Select-Object -First 40)) {
        Write-Host ("  [{0}] {1}  ->  {2}" -f $h.Verdict, $h.Path, $h.Detail)
    }
    if ($allHits.Count -gt 40) {
        Write-Host "  ... and $($allHits.Count - 40) more in $hitsCsv"
    }
    Write-Host ""
    Write-Host "Saved: $hitsCsv"
    Write-Host "Saved: $summaryCsv"
}
finally {
    $safe = (Split-Path -Leaf $scratch) -eq $scratchName -and
        (Split-Path -Parent $scratch) -eq $tempRoot.TrimEnd('\') -and
        (Test-Path -LiteralPath (Join-Path $scratch "config.json"))
    if ($KeepScratch) {
        Write-Host "Kept the temporary Dwarpal home at $scratch"
    }
    elseif ($safe) {
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
}
