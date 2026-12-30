#!/usr/bin/env python3
"""Keep only bounded diagnostic tails inside the encrypted failure bundle."""
from pathlib import Path
import sys
source, dest = map(Path, sys.argv[1:])
with dest.open('wb') as stream:
    if source.is_dir():
        logs = (p for p in source.glob('*.log') if p.is_file() and not p.is_symlink())
        for p in sorted(logs, key=lambda p: p.stat().st_mtime, reverse=True)[:8]:
            stream.write(('\n-- ' + p.name + ' --\n').encode())
            with p.open('rb') as log:
                log.seek(max(0, p.stat().st_size - 96 * 1024))
                for line in log:
                    if not any(x in line.lower() for x in (b'password', b'chip_id', b'token=', b'private key', b'secret')):
                        stream.write(line)
