#!/usr/bin/env pwsh
<#
.SYNOPSIS
    QEMU-first test entrypoint.
.DESCRIPTION
    With no CargoArgs, runs the required full-boot QEMU suite:
    cargo test -p qemu-tests fullboot_pr_required -- --exact --nocapture
    The suite can start QEMU.
.PARAMETER CargoArgs
    When nonempty, replaces all default arguments after cargo test.
#>

[CmdletBinding()]
param(
    [string[]]$CargoArgs = @()
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Join-Path $PSScriptRoot ".."
Push-Location $root
try {
    if ($null -eq $CargoArgs -or $CargoArgs.Count -eq 0) {
        Write-Output "Running the required full-boot QEMU suite via cargo test..."
        $cargoTestArgs = @("test", "-p", "qemu-tests", "fullboot_pr_required", "--", "--exact", "--nocapture")
    } else {
        Write-Output "Running cargo test with the supplied CargoArgs..."
        $cargoTestArgs = @("test") + $CargoArgs
    }
    & cargo @cargoTestArgs
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
