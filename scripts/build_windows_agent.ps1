#!/usr/bin/env pwsh
# Build Sentinel Agent EXE (Network Admin / User version)
# This creates a Windows EXE that includes the sentinel_agent with mode switch

set -ErrorActionPreference Stop

$ErrorActionPreference = "Stop"

$basedir = "C:\شرکت\itsentry"
$agent_dir = Join-Path $basedir "agent"
$dist_dir = Join-Path $basedir "dist"
$exe_name_admin = "SentinelAgentAdmin.exe"
$exe_name_user = "SentinelAgentUser.exe"

# Ensure dist directory exists
if (-not (Test-Path $dist_dir)) {
    New-Item -ItemType Directory -Path $dist_dir | Out-Null
}

# Create PyInstaller spec for Admin mode
$spec_admin = @"
# -*- mode: python ; pyinstaller: single -*-
a = Analysis(
    ["sentinel_agent/main.py"],
    pathedh=[agent],
    binaries=[],
    clean=True,
    inferredfrom=["sentinel_agent.main"],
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
    "sentinel_agent/main.py",
    name="SentinelAgentAdmin",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    target_name="SentinelAgentAdmin.exe",
    version="1.0.0",
    company_name="Sentinel Security",
    icon=None,
)
"@

$spec_admin_path = Join-Path $dist_dir "agent_admin_spec.py"
[System.IO.File]::WriteAllText($spec_admin_path, $spec_admin)

# Create PyInstaller spec for User mode (with remote_actions_enabled=false and collectors trimmed)
$spec_user = @"
# -*- mode: python ; pyinstaller: single -*-
a = Analysis(
    ["sentinel_agent/main.py"],
    pathedh=[agent],
    binaries=[],
    clean=True,
    inferredfrom=["sentinel_agent.main"],
    runtime_hooks=[],
    excludes=[
        "unittest",
        "pathlib",
        "http.client",
        "ftplib",
        "smtplib",
        "telnetlib",
        "uuid",
        "sentinel_agent.modules.dlp",
        "sentinel_agent.modules.dns_monitor",
        "sentinel_agent.modules.usb_control",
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
    "sentinel_agent/main.py",
    name="SentinelAgentUser",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    target_name="SentinelAgentUser.exe",
    version="1.0.0",
    company_name="Sentinel Security",
    icon=None,
)
"@

$spec_user_path = Join-Path $dist_dir "agent_user_spec.py"
[System.IO.File]::WriteAllText($spec_user_path, $spec_user)

# Run PyInstaller for Admin mode
Write-Host "Building SentinelAgent Admin EXE..."
pyinstaller.exe $spec_admin_path

# Run PyInstaller for User mode
Write-Host "Building SentinelAgent User EXE..."
pyinstaller.exe $spec_user_path

Write-Host "--------------------------------------------------"
Write-Host "Admin EXE built at: $dist_dir\$exe_name_admin"
Write-Host "User EXE built at:  $dist_dir\$exe_name_user"
Write-Host "--------------------------------------------------"
Write-Host ""
Write-Host "Usage:"
Write-Host "  SentinelAgentAdmin.exe -c config.yaml    # Full features, all collectors enabled"
Write-Host "  SentinelAgentUser.exe -c config.yaml     # Monitoring only, remote actions disabled"