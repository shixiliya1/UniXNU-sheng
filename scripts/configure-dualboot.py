#!/usr/bin/env python3
"""Configure and validate UniXNU-sheng macOS 27 dual-boot geometry in board.toml."""
import argparse
import json
import math
import re
import sys
import tomllib
from pathlib import Path

MACOS_PROFILE = 'macos-27.3-26C5035r'
STOCK_256G_FIRST_LBA = 3094592
STOCK_256G_LAST_LBA = 64007162
ROOT_AND_RESERVE_GIB = 19  # ~16.4 GiB root + 1 GiB log reserve + safety guard
MIN_DATA_GIB = 24
MAX_KERNEL_ARGS_BYTES = 1000
GIB = 1 << 30

USERDATA_HEADER = '["os_overrides"."macos-27.3-26C5035r"."userdata"]'
RUNTIME_HEADER = '["os_overrides"."macos-27.3-26C5035r"."payload"."runtime"]'


def effective_config(doc, profile=MACOS_PROFILE):
    base_ud = doc.get('userdata', {})
    mac = doc.get('os_overrides', {}).get(profile, {})
    mac_ud = mac.get('userdata', {})
    payload = mac.get('payload', {})
    runtime = payload.get('runtime', {})
    return {
        'partition': mac_ud.get('partition', base_ud.get('partition', 'userdata')),
        'first_lba': mac_ud.get('first_lba', base_ud.get('first_lba')),
        'last_lba': mac_ud.get('last_lba', base_ud.get('last_lba')),
        'lba_bytes': mac_ud.get('lba_bytes', base_ud.get('lba_bytes')),
        'data_gib': runtime.get('data_gib'),
        'kernel_args': payload.get('kernel_args', []),
    }


def validate_config(cfg):
    errors = []
    if cfg['partition'] != 'unixnu':
        errors.append(
            f'macOS [userdata] partition must be "unixnu", got {cfg["partition"]!r}'
        )

    kargs = cfg['kernel_args']
    if not isinstance(kargs, list) or 'native-ufs-unixnu=1' not in kargs:
        errors.append('macOS payload.kernel_args must contain "native-ufs-unixnu=1"')
    else:
        for key, value in (('dpu-layers', '1'), ('gpu-ifpc', '0'), ('log-display', '1')):
            entries = [arg for arg in kargs if arg.partition('=')[0] == key]
            if entries != [f'{key}={value}']:
                errors.append(f'Expected a single {key}={value} in macOS payload.kernel_args')
        for arg in kargs:
            if arg.partition('=')[0] in ('data-reset', 'aks-data-identity'):
                errors.append(f'Existing dual-boot Data and keychain require omitting {arg.partition("=")[0]}')
        joined_bytes = len(' '.join(kargs).encode('utf-8'))
        if joined_bytes >= MAX_KERNEL_ARGS_BYTES:
            errors.append(
                f'macOS payload.kernel_args length is {joined_bytes} bytes (must be < {MAX_KERNEL_ARGS_BYTES})'
            )

    first_lba = cfg['first_lba']
    last_lba = cfg['last_lba']
    lba_bytes = cfg['lba_bytes']
    if type(first_lba) is not int or first_lba <= 0:
        errors.append(f'first_lba must be a positive integer, got {first_lba!r}')
    if type(last_lba) is not int or (type(first_lba) is int and last_lba <= first_lba):
        errors.append(f'last_lba ({last_lba!r}) must be an integer > first_lba ({first_lba!r})')
    if lba_bytes != 4096:
        errors.append(f'lba_bytes must be 4096, got {lba_bytes!r}')

    if first_lba == STOCK_256G_FIRST_LBA and last_lba == STOCK_256G_LAST_LBA:
        errors.append(
            'Refusing stock 256GB full-userdata geometry (first_lba=3094592, last_lba=64007162). '
            'Supply your tablet\'s actual unixnu partition LBAs from plan.json '
            '(--plan / --first-lba & --last-lba / workflow inputs).'
        )

    data_gib = cfg['data_gib']
    if type(data_gib) is not int or data_gib < MIN_DATA_GIB:
        errors.append(f'data_gib must be an integer >= {MIN_DATA_GIB}, got {data_gib!r}')
    elif type(first_lba) is int and type(last_lba) is int and last_lba > first_lba and lba_bytes == 4096:
        part_bytes = (last_lba - first_lba + 1) * lba_bytes
        required_bytes = (data_gib + ROOT_AND_RESERVE_GIB) * GIB
        if part_bytes < required_bytes:
            errors.append(
                f'unixnu partition capacity ({part_bytes / GIB:.2f} GiB) is too small for '
                f'data_gib={data_gib} (needs >= {data_gib + ROOT_AND_RESERVE_GIB} GiB to avoid overlapping root image)'
            )

    return errors


def replace_section_kv(text, section_header, updates):
    lines = text.splitlines(keepends=True)
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip() == section_header:
            header_idx = i
            break
    if header_idx is None:
        raise ValueError(f'Missing TOML section {section_header}')

    end_idx = len(lines)
    for i in range(header_idx + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith('[') and not stripped.startswith('[['):
            end_idx = i
            break

    section_lines = lines[header_idx + 1 : end_idx]
    seen = set()
    new_section_lines = []
    kv_pattern = re.compile(r'^"?([A-Za-z0-9_]+)"?\s*=')

    for line in section_lines:
        m = kv_pattern.match(line.strip())
        if m and m.group(1) in updates:
            key = m.group(1)
            seen.add(key)
            val = updates[key]
            formatted = f'"{val}"' if isinstance(val, str) else str(val)
            newline = '\r\n' if line.endswith('\r\n') else ('\n' if line.endswith('\n') else '\n')
            new_section_lines.append(f'"{key}" = {formatted}{newline}')
        else:
            new_section_lines.append(line)

    # Append any missing keys right after existing content (before trailing blank lines)
    missing = [k for k in updates if k not in seen]
    if missing:
        insert_at = len(new_section_lines)
        while insert_at > 0 and new_section_lines[insert_at - 1].strip() == '':
            insert_at -= 1
        newline = '\r\n' if lines[header_idx].endswith('\r\n') else '\n'
        additions = []
        for k in missing:
            val = updates[k]
            formatted = f'"{val}"' if isinstance(val, str) else str(val)
            additions.append(f'"{k}" = {formatted}{newline}')
        new_section_lines = new_section_lines[:insert_at] + additions + new_section_lines[insert_at:]

    return ''.join(lines[: header_idx + 1] + new_section_lines + lines[end_idx:])


def load_plan(plan_path):
    plan = json.loads(Path(plan_path).read_text(encoding='utf-8'))
    try:
        first_lba = int(plan['layout']['unixnu_start'])
        last_lba = int(plan['layout']['unixnu_end'])
        lba_bytes = int(plan['identity']['sector'])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f'{plan_path}: missing layout.unixnu_start/unixnu_end or identity.sector: {exc}') from exc
    return first_lba, last_lba, lba_bytes


def main():
    default_board = Path(__file__).resolve().parents[1] / 'board.toml'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--board', type=Path, default=default_board, help='Path to board.toml')
    parser.add_argument('--plan', type=Path, help='Path to plan.json from UniXNU/scripts/dual_sys/partition.py')
    parser.add_argument('--first-lba', type=int, help='unixnu partition start LBA (4K sectors)')
    parser.add_argument('--last-lba', type=int, help='unixnu partition end LBA (4K sectors)')
    parser.add_argument('--lba-bytes', type=int, default=4096, help='Logical sector size in bytes (default: 4096)')
    parser.add_argument('--data-gib', type=int, help='macOS Data volume size in GiB')
    parser.add_argument('--dry-run', action='store_true', help='Print planned changes without writing board.toml')
    parser.add_argument('--check', action='store_true', help='Validate board.toml dual-boot safety invariants only')
    args = parser.parse_args()

    if args.plan and (args.first_lba is not None or args.last_lba is not None):
        parser.error('--plan is mutually exclusive with --first-lba / --last-lba')
    if (args.first_lba is None) != (args.last_lba is None):
        parser.error('--first-lba and --last-lba must be provided together')

    board_text = args.board.read_text(encoding='utf-8')
    doc = tomllib.loads(board_text)

    if args.check and not args.plan and args.first_lba is None and args.data_gib is None:
        cfg = effective_config(doc)
        errors = validate_config(cfg)
        for profile in ('macos-27.3.1-26C91',):
            if profile in doc.get('os_overrides', {}):
                other = effective_config(doc, profile)
                errors.extend(f'{profile}: {e}' for e in validate_config(other))
                if other != cfg:
                    errors.append(f'{profile}: dual-boot geometry or kernel arguments differ')
        if errors:
            for err in errors:
                print(f'ERROR: {err}', file=sys.stderr)
            return 1
        part_gib = (cfg['last_lba'] - cfg['first_lba'] + 1) * cfg['lba_bytes'] / GIB
        print(
            f'OK: partition={cfg["partition"]} first_lba={cfg["first_lba"]} '
            f'last_lba={cfg["last_lba"]} ({part_gib:.2f} GiB) data_gib={cfg["data_gib"]}'
        )
        return 0

    if not args.plan and args.first_lba is None and args.data_gib is None:
        parser.error('Specify --check, --plan, --first-lba/--last-lba, or --data-gib')

    cfg = effective_config(doc)
    first_lba = cfg['first_lba']
    last_lba = cfg['last_lba']
    lba_bytes = cfg['lba_bytes']
    lba_updated = False

    if args.plan:
        first_lba, last_lba, lba_bytes = load_plan(args.plan)
        lba_updated = True
    elif args.first_lba is not None:
        first_lba = args.first_lba
        last_lba = args.last_lba
        lba_bytes = args.lba_bytes
        lba_updated = True

    if args.data_gib is not None:
        data_gib = args.data_gib
    elif lba_updated:
        unixnu_gib = (last_lba - first_lba + 1) * lba_bytes / GIB
        data_gib = math.floor(unixnu_gib) - 20
    else:
        data_gib = cfg['data_gib']

    new_text = board_text
    if lba_updated:
        new_text = replace_section_kv(
            new_text,
            USERDATA_HEADER,
            {
                'partition': 'unixnu',
                'first_lba': first_lba,
                'last_lba': last_lba,
                'lba_bytes': lba_bytes,
            },
        )
    new_text = replace_section_kv(new_text, RUNTIME_HEADER, {'data_gib': data_gib})
    if 'macos-27.3.1-26C91' in doc.get('os_overrides', {}):
        if lba_updated:
            new_text = replace_section_kv(new_text, USERDATA_HEADER.replace(MACOS_PROFILE, 'macos-27.3.1-26C91'),
                                          {'first_lba': first_lba, 'last_lba': last_lba, 'lba_bytes': lba_bytes, 'partition': 'unixnu'})
        new_text = replace_section_kv(new_text, RUNTIME_HEADER.replace(MACOS_PROFILE, 'macos-27.3.1-26C91'),
                                      {'data_gib': data_gib})

    new_doc = tomllib.loads(new_text)
    new_cfg = effective_config(new_doc)
    errors = validate_config(new_cfg)
    if errors:
        for err in errors:
            print(f'ERROR: {err}', file=sys.stderr)
        return 1

    part_gib = (new_cfg['last_lba'] - new_cfg['first_lba'] + 1) * new_cfg['lba_bytes'] / GIB
    summary = (
        f'partition={new_cfg["partition"]} first_lba={new_cfg["first_lba"]} '
        f'last_lba={new_cfg["last_lba"]} lba_bytes={new_cfg["lba_bytes"]} '
        f'({part_gib:.2f} GiB) data_gib={new_cfg["data_gib"]}'
    )

    if args.dry_run:
        print(f'DRY-RUN: would configure {args.board}: {summary}')
        return 0

    args.board.write_text(new_text, encoding='utf-8')
    print(f'Configured {args.board}: {summary}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
