#!/usr/bin/env pwsh
# Build Sentinel Manager EXE (Network Admin version)
# This creates a Windows EXE that includes the FastAPI backend + embedded frontend + SQLite

set -ErrorActionPreference Stop

$ErrorActionPreference = "Stop"

$basedir = "C:\شرکت\itsentry"
$backend_dir = Join-Path $basedir "manager\backend"
$frontend_dir = Join-Path $basedir "manager\frontend"
$dist_dir = Join-Path $basedir "dist"
$exe_name = "SentinelManager.exe"

# Ensure dist directory exists
if (-not (Test-Path $dist_dir)) {
    New-Item -ItemType Directory -Path $dist_dir | Out-Null
}

# Build frontend if not exists
$frontend_built = Join-Path $frontend_dir "dist\index.html"
if (-not (Test-Path $frontend_built)) {
    Write-Host "Building frontend..."
    Set-Location $frontend_dir
    npm.cmd run build | Out-String
}

# Create PyInstaller spec file
$spec_content = @"
# -*- mode: python ; pyinstaller: single -*-
a = Analysis(
    ["manager/backend/app/main.py"],
    pathex=[r"manager/backend"],
    binaries=[],
    clean=True,
    inferredfrom=["manager.backend.app:app"],
    runtime_hooks=[],
    excludes=[
        "unittest",
        "pathlib",
        "http.client",
        "ftplib",
        "smtplib",
        "telnetlib",
        "uuid",
    ],
    win_no_prefer_redirects=True,
    win_private_consoles=True,
    cipher=None,
)
pyz = PYZ(a.codes, a.scripts, cipher=None)
exe = EXE(
    pyz,
    a.scripts,
    [],
    "manager/backend/app/main.py",
    name="SentinelManager",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    target_name="SentinelManager.exe",
    version="1.0.0",
    company_name="Sentinel Security",
    icon=None,
)
"@

$spec_path = Join-Path $dist_dir "manager_spec.py"
Set-Location $dist_dir
[System.IO.File]::WriteAllText($spec_path, $spec_content)

# Run PyInstaller
Write-Host "Running PyInstaller for Manager EXE..."
pyinstaller.exe $spec_path

Write-Host "Manager EXE built at: $dist_dir\$exe_name"
Write-Host "--------------------------------------------------"