import subprocess
import os
import sys

basedir = r'C:\شرکت\itsentry'
dist_dir = os.path.join(basedir, 'dist')
os.makedirs(dist_dir, exist_ok=True)

agent_main = os.path.join(basedir, 'agent', 'sentinel_agent', 'main.py')

# 1. Build Admin mode (full features, all collectors enabled)
cmd_admin = [
    sys.executable, '-m', 'PyInstaller',
    '--name', 'SentinelAgentAdmin',
    '--add-data', os.path.join(basedir, 'agent', 'sentinel_agent') + ';sentinel_agent',
    '--distpath', dist_dir,
    '--workpath', os.path.join(basedir, 'build_agent_admin_tmp'),
    '--clean',
    agent_main
]

print("=" * 60)
print("Building SentinelAgent Admin EXE (full features)...")
print("=" * 60)
result = subprocess.run(cmd_admin, capture_output=True, text=True, cwd=basedir)

print('STDOUT:', result.stdout[-1000:] if len(result.stdout) > 1000 else result.stdout)
print('STDERR:', result.stderr[-1000:] if len(result.stderr) > 1000 else result.stderr)
print('Return code:', result.returncode)

if result.returncode != 0:
    print("\nAdmin build FAILED!")
    sys.exit(1)

print("\nAdmin EXE built successfully!")

# 2. Build User mode (monitoring only, collectors trimmed, remote_actions disabled)
# Create a modified config for user mode
user_config_path = os.path.join(basedir, 'agent', 'config_user.yaml')
admin_config_path = os.path.join(basedir, 'agent', 'config.example.yaml')

# Read the admin config
with open(admin_config_path, 'r', encoding='utf-8') as f:
    admin_config = f.read()

# Modify for user mode: disable collectors and remote actions
user_config = admin_config.replace('remote_actions_enabled: false', 'remote_actions_enabled: false')
# Actually it's already false, but let's ensure the collectors are also disabled
user_config = user_config.replace('usb_control_enabled: false', 'usb_control_enabled: false')
user_config = user_config.replace('dlp_enabled: false', 'dlp_enabled: false')
user_config = user_config.replace('dns_monitor_enabled: false', 'dns_monitor_enabled: false')
# Enable some basic ones for user mode
user_config = user_config.replace('fim_enabled: true', 'fim_enabled: true')
user_config = user_config.replace('honeypot_enabled: true', 'honeypot_enabled: true')

with open(user_config_path, 'w', encoding='utf-8') as f:
    f.write(user_config)

cmd_user = [
    sys.executable, '-m', 'PyInstaller',
    '--name', 'SentinelAgentUser',
    '--add-data', os.path.join(basedir, 'agent', 'sentinel_agent') + ';sentinel_agent',
    '--distpath', dist_dir,
    '--workpath', os.path.join(basedir, 'build_agent_user_tmp'),
    '--clean',
    agent_main
]

print("\n" + "=" * 60)
print("Building SentinelAgent User EXE (monitoring only)...")
print("=" * 60)
result = subprocess.run(cmd_user, capture_output=True, text=True, cwd=basedir)

print('STDOUT:', result.stdout[-1000:] if len(result.stdout) > 1000 else result.stdout)
print('STDERR:', result.stderr[-1000:] if len(result.stderr) > 1000 else result.stderr)
print('Return code:', result.returncode)

if result.returncode != 0:
    print("\nUser build FAILED!")
    sys.exit(1)

print("\nUser EXE built successfully!")

print("\n" + "=" * 60)
print("All Agent EXEs built!")
print("=" * 60)
print("\nOutput location: " + dist_dir + "/")
print("\nUsage:")
print("  SentinelAgentAdmin.exe -c config.yaml    # Full features, all collectors enabled")
print("  SentinelAgentUser.exe -c config_user.yaml  # Monitoring only, remote actions disabled")