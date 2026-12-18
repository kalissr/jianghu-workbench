# Restore split large files (files > 100MB cannot be stored directly on GitHub)
# Usage: run from the repository root:  powershell -ExecutionPolicy Bypass -File scripts/restore-large-files.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$large = Join-Path $root '_large-files'

function Restore-File {
    param([string]$BaseName, [string]$TargetRelativePath, [string]$ExpectedSha256)
    $target = Join-Path $root $TargetRelativePath
    $parts = Get-ChildItem -Path $large -Filter "$BaseName.*" -File |
        Where-Object { $_.Name -match "^$([regex]::Escape($BaseName))\.\d{3}$" } |
        Sort-Object Name
    if (-not $parts) { throw "No parts found for $BaseName in $large" }
    $targetDir = Split-Path -Parent $target
    if (-not (Test-Path $targetDir)) { New-Item -ItemType Directory -Force -Path $targetDir | Out-Null }
    $out = [System.IO.File]::Open($target, [System.IO.FileMode]::Create)
    try {
        foreach ($p in $parts) {
            $in = [System.IO.File]::OpenRead($p.FullName)
            try { $in.CopyTo($out) } finally { $in.Close() }
        }
    } finally { $out.Close() }
    if ($ExpectedSha256) {
        $actual = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $ExpectedSha256.ToLower()) {
            throw "SHA256 mismatch for $TargetRelativePath`: expected $ExpectedSha256, got $actual"
        }
        Write-Host "[OK] $TargetRelativePath ($($parts.Count) parts) SHA256 verified"
    } else {
        Write-Host "[OK] $TargetRelativePath ($($parts.Count) parts)"
    }
}

Restore-File -BaseName 'jianghu-workbench.exe' -TargetRelativePath '江湖工作台.exe' `
    -ExpectedSha256 '51d67fc37e2b0e9991b2629371383ead89fe4d5f65af7d88aa5eaca9f043d65d'
Restore-File -BaseName 'app.asar' -TargetRelativePath 'resources/app.asar' `
    -ExpectedSha256 '3352e24e296fd3230caf0ffde7e46daec26a668720d09193c52058787dcd8407'
