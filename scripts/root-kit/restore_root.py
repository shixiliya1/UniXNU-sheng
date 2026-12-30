#!/usr/bin/env python3
"""Verify and reconstruct an offline sheng 26C91 root package. Requires Python 3.11+."""
import argparse
import os
from pathlib import Path
import tempfile

import root_image as ri


def restore(folder, output, expected=None):
    ri.check_codec()
    ri.require(not output.exists() and not output.is_symlink(), 'Output file already exists')
    meta, rows, total = ri.read_index(folder, expected)
    output.parent.mkdir(parents=True, exist_ok=True)
    ri.space(output.parent, total + 64 * ri.MIB)
    with tempfile.TemporaryDirectory(prefix='.root-verify-', dir=output.parent) as td:
        candidate = Path(td) / 'candidate.img'
        with candidate.open('xb') as target:
            for i, part in enumerate(meta['parts'], 1):
                src = folder / part['name']
                ri.require(ri.file_sha(src) == part['sha256'], f"Compressed SHA-256 mismatch: {src.name}")
                digest = ri.decompress_chunk(src, target, part['raw_bytes'])
                ri.require(digest == part['raw_sha256'], f"Uncompressed SHA-256 mismatch: {src.name}")
                print(f"Verified {i}/{len(meta['parts'])}", flush=True)
        facts, _ = ri.verify_image(candidate, rows, total)
        ri.require(all(meta[k] == v for k, v in facts.items()), 'Final manifest or root image mismatch')
        # Windows rename fails if the target appears during verification. On POSIX use a no-clobber link.
        if os.name == 'nt':
            candidate.rename(output)
        else:
            os.link(candidate, output)
    print(f"Verified SHNGROOT v2, {total} bytes, SHA-256 {meta['image_sha256']}")
    return facts


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input', type=Path, required=True, help='Directory with root.json and root-NNN.zst')
    ap.add_argument('--output', type=Path, required=True, help='New regular image file')
    ap.add_argument('--manifest-sha256', help='Trusted root.json digest from the build or authenticated transfer')
    args = ap.parse_args()
    if not args.manifest_sha256:
        print('Checking local consistency. No external root.json digest provided.')
    restore(args.input, args.output, args.manifest_sha256)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit(f'Root verification failed ({type(error).__name__}): {error}') from None
