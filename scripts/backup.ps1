#requires -Version 5.1
<#
.SYNOPSIS
    Creates a timestamped zip backup of the Sentinel project.

.DESCRIPTION
    Backs up the whole repository (including uncommitted work) while excluding
    backups, VCS metadata, dependencies, caches and build outputs. The backup
    is written to <ProjectRoot>\backups\sentinel_backup_<yyyyMMdd_HHmmss>.zip
    and logged to backups\backup_log.txt.

    Works on Windows PowerShell 5.1+ and PowerShell 7+ without requiring the
    external `zip` binary.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup.ps1
#>
[CmdletBinding()]
param(
    [string]$ProjectRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    # $PSScriptRoot is not reliably populated inside param() defaults on PS 5.1.
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$backupDir = Join-Path $root 'backups'
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$zipPath = Join-Path $backupDir "sentinel_backup_$timestamp.zip"
$logPath = Join-Path $backupDir 'backup_log.txt'

$excludeDirs = @(
    'backups', '.git', 'node_modules', '__pycache__', '.venv', 'venv',
    'dist', 'build', '.pytest_cache', '.mypy_cache', '.ruff_cache',
    '.idea', '.vscode', 'bin', 'obj', 'coverage', '.coverage', '.tox',
    '.next', '.nuxt', '.cache'
)
$excludeExt = @('.pyc', '.pyo', '.log', '.tmp', '.swp')
$excludeNames = @('.DS_Store', 'Thumbs.db')

$rootPrefix = $root.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
$files = New-Object System.Collections.Generic.List[System.IO.FileInfo]

foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Force) {
    $relative = $file.FullName.Substring($rootPrefix.Length)
    $parts = $relative -split '[\\/]'
    $excluded = $false
    for ($i = 0; $i -lt ($parts.Length - 1); $i++) {
        if ($excludeDirs -contains $parts[$i]) { $excluded = $true; break }
    }
    if ($excluded) { continue }
    if ($excludeExt -contains $file.Extension.ToLowerInvariant()) { continue }
    if ($excludeNames -contains $file.Name) { continue }
    $files.Add($file)
}

if ($files.Count -eq 0) {
    throw "No files found to back up under $root"
}

$zip = $null
try {
    $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    foreach ($file in $files) {
        $entryName = $file.FullName.Substring($rootPrefix.Length).Replace('\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $file.FullName, $entryName, [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
}
finally {
    if ($zip) { $zip.Dispose() }
    if (-not (Test-Path -LiteralPath $zipPath)) {
        # Never leave a half-written archive behind.
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
    }
}

$sizeKb = [Math]::Round((Get-Item -LiteralPath $zipPath).Length / 1KB, 1)
$logLine = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Backup created: $zipPath ($($files.Count) files, $sizeKb KB)"
Add-Content -LiteralPath $logPath -Value $logLine -Encoding UTF8

Write-Output $zipPath
