#!/usr/bin/env python3
"""Compile and sign the optional manual owner tool. Never run it on a build host."""
from pathlib import Path
import os
import subprocess
import sys

root = Path(__file__).resolve().parent / 'aks-associate'
if len(sys.argv) != 2:
    raise SystemExit('usage: build-aks-associate.py OUTPUT')
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)
exe = out / 'unixnu-aks-associate'
if exe.exists() or exe.is_symlink():
    raise SystemExit('expected an empty new output path')
pagesize = os.environ.get('UNIXNU_PAGE_SIZE', '16384')
if pagesize not in ('4096', '16384'):
    raise SystemExit('invalid page size')
subprocess.run([
    'xcrun', 'clang', '-std=gnu11', '-arch', 'arm64', '-mmacosx-version-min=13.0', '-fobjc-arc',
    '-Os', '-Wall', '-Wextra', '-Werror=implicit-function-declaration', '-Werror=return-type',
    '-fstack-protector-strong', '-framework', 'Foundation', '-framework', 'OpenDirectory',
    '-framework', 'IOKit', '-framework', 'Security',
    str(root / 'Associate.m'), '-o', str(exe),
], check=True)
exe.chmod(0o755)
subprocess.run(['codesign', '--force', '--sign', '-', '--pagesize', pagesize, '--options', 'runtime',
                '--identifier', 'org.unixnu.sheng.aks-associate', str(exe)], check=True)
subprocess.run(['codesign', '--verify', '--strict', str(exe)], check=True)
subprocess.run(['xcrun', 'lipo', '-verify_arch', 'arm64', str(exe)], check=True)
