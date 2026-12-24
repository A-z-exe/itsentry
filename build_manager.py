import subprocess
import os
import sys

basedir = r'C:\شرکت\itsentry'
dist_dir = os.path.join(basedir, 'dist')
os.makedirs(dist_dir, exist_ok=True)

# Change to backend directory
os.chdir(os.path.join(basedir, 'manager', 'backend'))

# Build Manager EXE with PyInstaller (full build, not --collect-only)
cmd = [
    sys.executable, '-m', 'PyInstaller',
    '--name', 'SentinelManager',
    '--add-data', 'app/__init__.py:app',
    '--add-data', os.path.join(basedir, 'manager', 'frontend', 'dist') + ';manager/frontend',
    '--distpath', dist_dir,
    '--workpath', os.path.join(basedir, 'build_manager_tmp'),
    '--clean',
    'app/main.py'
]

print(f"Running: {' '.join(cmd[:8])} ...")
result = subprocess.run(cmd, capture_output=True, text=True, cwd=os.path.join(basedir, 'manager', 'backend'))

print('STDOUT:', result.stdout[-1000:] if len(result.stdout) > 1000 else result.stdout)
print('STDERR:', result.stderr[-1000:] if len(result.stderr) > 1000 else result.stderr)
print('Return code:', result.returncode)

if result.returncode != 0:
    sys.exit(1)

print("\nManager EXE build complete!")
print("Output location: " + dist_dir + "/SentinelManager.exe")