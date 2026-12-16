#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Check driver manifests for bare kernel assignment keys.
.DESCRIPTION
    Locally scans Cargo.toml files in immediate subdirectories of drivers/.
    - Flags bare 'rany_kernel' and legacy 'kernel' assignment keys.
    - Warns if the bare 'kernel_api' assignment key is missing.

    Exits with non-zero code if a prohibited key is found. Does not resolve dependencies.
#>

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root\.. | Out-Null

$drivers = Get-ChildItem -Path "drivers" -Directory 2>$null

if (-not $drivers) {
    Write-Output "No drivers directory found; nothing to check."
    Pop-Location | Out-Null
    exit 0
}

$foundViolation = $false
$foundWarnings = @()

foreach ($driver in $drivers) {
    $cargoPath = Join-Path $driver.FullName 'Cargo.toml'

    if (-not (Test-Path $cargoPath)) {
        Write-Output "[$($driver.Name)] - No Cargo.toml found"
        continue
    }

    $content = Get-Content $cargoPath -Raw

    # Match bare assignment keys, not resolved packages; excludes kernel_api.
    if ($content -match '(^|\n)\s*(?:rany_)?kernel\s*=') {
        Write-Output "ERROR: [$($driver.Name)] Cargo.toml contains a prohibited kernel assignment key ('rany_kernel' or 'kernel')."
        $foundViolation = $true
    }

    # Warn if kernel_api is missing
    if (-not ($content -match '(^|\n)\s*kernel_api\s*=')) {
        $foundWarnings += "[$($driver.Name)] Cargo.toml does not depend on 'kernel_api' (recommended)."
    }

}

if ($foundWarnings.Count -gt 0) {
    Write-Output ""
    Write-Output "Warnings:"
    foreach ($w in $foundWarnings) {
        Write-Output $w
    }
}

if ($foundViolation) {
    Write-Output ""
    Write-Output "One or more driver manifests contain a prohibited kernel assignment key. Depend on 'kernel_api' instead."
    Pop-Location | Out-Null
    exit 1
}

Write-Output "No bare 'rany_kernel' or 'kernel' assignment keys found in driver manifests."
Pop-Location | Out-Null
exit 0
