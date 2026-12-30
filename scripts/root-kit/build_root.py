#!/usr/bin/env python3
"""Package an existing sheng 26C91 build on its macOS runner. No publication or device access."""
import argparse
import contextlib
import copy
import ctypes
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

import root_image as ri


def check_board(ctx):
    board = ctx.board
    spec = board['userdata']
    ri.require(ctx.name == 'sheng' and board['board']['os_profile'] == ri.PROFILE and
               board['ipsw']['build'] == '26C91' and board['ipsw']['version'] == '27.3.1',
               'Expected sheng macOS 27.3.1 26C91')
    ri.require(all(spec.get(k) == v for k, v in ri.GEOMETRY.items()), 'Unexpected unixnu partition geometry')
    ri.require(board['payload']['runtime']['data_gib'] == 108 and
               int(os.environ.get('UNIXNU_DATA_GIB') or '108') == 108, 'Expected 108 GiB Data')
    ri.require(all(not a.startswith('log-reserve=') or a == 'log-reserve=1024'
                   for a in board['payload'].get('kernel_args', [])), 'Expected 1 GiB log reserve')
    ri.require([(w['name'], w['component']) for w in spec['windows']] == list(zip(ri.NAMES, ri.COMPONENTS)),
               'Incorrect root window order or component selection')
    ri.require(tuple(board['root'][n.lower() + '_image_sha256'] for n in ri.NAMES) == ri.PINS,
               'Unexpected 26C91 window pins')
    ri.require(ctx.need_config().get('XNU_SOURCE_STORAGE_TABLES') == 'userdata',
               'The selected build must store root tables in userdata')


def check_bundle(path, headers):
    """Match exactly the signed 544-byte headers handed to the firmware in this build."""
    ri.require(regular_size(path) == 32 + 16 * 3 + 544 * 3, 'Invalid root policy bundle length')
    raw = path.read_bytes()
    ri.require(struct.unpack_from('<8sQQQ', raw) == (b'VROOTB01', 1, 3, len(raw)), 'Wrong policy bundle')
    for i, header in enumerate(headers):
        offset = 32 + 16 * 3 + 544 * i
        ri.require(len(header) == 544 and struct.unpack_from('<QQ', raw, 32 + i * 16) == (offset, 544)
                   and raw[offset:offset + 544] == header, f'{ri.NAMES[i]} differs from boot policy')


def regular_size(path):
    return ri.regular(path).stat().st_size


def policies(ctx, root_policies):
    build = ctx.tree / 'build'
    verifier = ri.regular(build / 'verified-root-host/verified-root.dylib')
    library = ctypes.CDLL(str(verifier))
    sizes, tables, headers, objects = [], [], [], []
    anchors = set()
    for name, pin in zip(ri.NAMES, ri.PINS):
        directory = build / f'verified-root-{name}'
        table = ri.regular(directory / 'hashes.bin')
        ri.require(0 < regular_size(table) <= (ri.LIMIT // 4096 + 1) * 32 and
                   regular_size(directory / 'manifest.bin') == 544 + table.stat().st_size,
                   f'Bad policy size for {name}')
        table_digest = ri.file_sha(table)
        evidence = root_policies.validate(directory, pin, ctx.board['root'][name.lower() + '_volume_uuid'],
                                          library=library, full=True)
        record = json.loads(evidence['verification.json'])
        ri.require(table.stat().st_size == 32 * record['blocks_verified'] and
                   ri.file_sha(table) == table_digest, f'Changed or invalid table for {name}')
        anchors.add(evidence['trusted-key.bin'])
        headers.append(evidence['manifest.header.bin'])
        sizes.append(record['image_bytes'])
        tables.append(table_digest)
        objects.append(f'{name}.vroot={table}')
    ri.require(len(anchors) == 1, 'The three verified policies must share one public anchor')
    check_bundle(build / 'sheng-source-storage/root-policies.bin', headers)
    rows, total = ri.row_plan(sizes, tables)
    return objects, rows, total


def package(ctx, cli, output, rows, total):
    """Put the project's uncompressed output and unfiltered report in a fresh private directory."""
    ri.check_codec()
    ri.require(not output.is_symlink() and (not output.exists() or
               (output.is_dir() and not any(output.iterdir()))), 'Output must be absent or empty')
    output.parent.mkdir(parents=True, exist_ok=True)
    # Even incompressible frames have bounded overhead. Only one frame overlaps its source.
    ri.space(output.parent, total + ri.PART + 512 * ri.MIB)
    print(f'Validated policies. Expected SHNGROOT size {total} bytes.', flush=True)
    with tempfile.TemporaryDirectory(prefix='.sheng-26C91-', dir=output.parent) as tmp:
        work = Path(tmp)
        isolated = copy.copy(ctx)
        isolated.work = work
        _, image, report = cli.userdata.paths(isolated)
        ri.require(image.parent == work / 'userdata' and report.parent == image.parent, 'Unexpected CLI paths')
        # The official "unixnu build userdata" entry point normally logs a device
        # command and writes absolute paths. Keep those details out of both CI output and exports.
        with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink):
            cli.cmd_build(isolated)
        ri.require(regular_size(report) <= ri.MIB, 'Missing userdata report')
        official = json.loads(report.read_bytes())
        facts, chunks = ri.verify_image(image, rows, total)
        ri.require(official['partition'] == 'unixnu' and official['userdata_bytes'] == ri.CAPACITY and
                   all(official[k] == v for k, v in facts.items()), 'UniXNU report mismatch')
        export = work / 'parts'
        export.mkdir()
        meta = ri.split_scratch(image, export, facts, chunks)
        index = export / 'root.json'
        index.write_text(json.dumps(meta, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        ri.read_index(export)
        digest = ri.file_sha(index)
        # Atomic directory rename on macOS. An existing nonempty destination is never replaced.
        export.rename(output)
    print(f'root.json SHA-256 {digest}', flush=True)
    return meta


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--device', type=Path, default=Path('../device'), help='UniXNU-sheng checkout')
    ap.add_argument('--output', type=Path, required=True, help='Absent or empty private export directory')
    args = ap.parse_args()
    ri.require(sys.platform == 'darwin', 'Root generation requires the existing macOS build environment')
    ri.require((Path.cwd() / 'scripts/unixnu/userdata.py').is_file(), 'Run in the UniXNU checkout')
    sys.path.insert(0, str(Path.cwd() / 'scripts'))
    from unixnu import cli, root_policies
    from unixnu.config import Context

    common = ['-D', str(args.device.resolve()), '--os', ri.PROFILE]
    # "status" resolves an existing target without changing the saved selection or fetching a new SoC.
    parser = cli.parser()
    ctx = Context(parser.parse_args(['status', *common]))
    check_board(ctx)
    objects, rows, total = policies(ctx, root_policies)
    options = ['build', 'userdata', *common]
    for obj in objects:
        options += ['--object', obj]
    build_args = parser.parse_args(options)
    # Keep the IPSW and output root resolved by Context. Change just the requested CLI action.
    ctx.args.command = build_args.command
    ctx.args.steps = build_args.steps
    ctx.args.object = build_args.object
    ctx.args.dry_run = build_args.dry_run
    package(ctx, cli, args.output.absolute(), rows, total)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit(f'26C91 root build failed ({type(error).__name__}): {error}') from None
