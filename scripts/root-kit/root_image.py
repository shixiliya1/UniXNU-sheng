"""Strict, streaming SHNGROOT v2 checks and independent zstd frames for sheng 26C91."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

try:
    from compression import zstd
except ImportError:
    zstd = None

MIB = 1 << 20
GIB = 1 << 30
PART = 512 * MIB
BUFFER = 4 * MIB
PROFILE = 'macos-27.3.1-26C91'
NAMES = ('OS', 'SystemOS', 'App')
COMPONENTS = ('OS', 'Cryptex1,SystemOS', 'Cryptex1,AppOS')
GEOMETRY = dict(partition='unixnu', first_lba=95030016, last_lba=128584447, lba_bytes=4096)
CAPACITY = (GEOMETRY['last_lba'] - GEOMETRY['first_lba'] + 1) * GEOMETRY['lba_bytes']
LIMIT = CAPACITY - 108 * GIB - GIB - 4 * MIB
LAYOUT = dict(**GEOMETRY, partition_bytes=CAPACITY, data_bytes=108 * GIB, log_bytes=GIB,
              guard_bytes=4 * MIB, max_root_bytes=LIMIT)
# Public raw APFS window digests from UniXNU 207a0895fcab, profiles/os/macos-27.3.1-26C91.
PINS = (
    'efda5932e82e16be774cc93f6fb75072dfc8033f44f2c4a7bcfd0ebc90679f02',
    'fb1c25bc24936addb7dbf524db6d57fb552abf5fdb4598d2631bbd28d5d2c4fc',
    'dce4486e4d8e380b32fff4500e10c60cd97ede2dccfa8a5e2b63f7a85d31a326',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def regular(path):
    require(not path.is_symlink() and path.is_file(), f'Expected regular file {path.name}')
    return path


def space(directory, needed):
    free = shutil.disk_usage(directory).free
    require(free >= needed, f'Insufficient free space. Need {needed} bytes, available {free} bytes.')


def check_codec():
    require(zstd is not None or shutil.which('zstd'), 'Use Python 3.14 compression.zstd or install zstd on PATH.')


def check_hash(digest):
    require(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest), 'Invalid SHA-256 field')


def aligned(size):
    return (size + MIB - 1) // MIB * MIB


def row_plan(sizes, tables):
    """Canonical ordered rows. Tables are 32 bytes per 4 KiB image block."""
    require(len(sizes) == len(tables) == 3, 'Three root windows and three tables required')
    rows = []
    start = MIB
    for i, name in enumerate(NAMES + tuple(n + '.vroot' for n in NAMES)):
        size = sizes[i % 3]
        require(type(size) is int and size > 0 and size % 512 == 0, 'Invalid window size')
        if i >= 3:
            size = ((size + 4095) // 4096) * 32
        digest = (PINS if i < 3 else tables)[i % 3]
        check_hash(digest)
        rows.append(dict(name=name, offset=start, size=size, sha256=digest))
        start += aligned(size)
    require(start <= LIMIT, 'SHNGROOT would overlap the Data, log or guard reservation')
    return rows, start


def check_header(header, rows, total):
    require(len(header) == 4096, 'Truncated header')
    require(hashlib.sha256(header[:4064]).digest() == header[4064:], 'Manifest checksum mismatch')
    require(struct.unpack_from('<8sIIQ', header) == (b'SHNGROOT', 2, 6, total),
            'Invalid SHNGROOT magic, version, entry count or image length')
    for i, row in enumerate(rows):
        block, flags = (512, 1) if i < 3 else (4096, 3)
        entry = struct.pack('<32sQQII32s40s', row['name'].encode(), row['offset'], row['size'],
                            block, flags, bytes.fromhex(row['sha256']), bytes(40))
        require(header[24 + i * 128:24 + (i + 1) * 128] == entry, f"Invalid entry {row['name']}")
    require(not any(header[24 + 6 * 128:4064]), 'Unexpected manifest extensions')


def verify_image(path, rows, total):
    """Verify complete file, each window/table, zero padding and every uncompressed chunk in one pass."""
    require(regular(path).stat().st_size == total, 'Image length mismatch')
    whole = hashlib.sha256()
    chunks = []
    chunk = hashlib.sha256()
    pos = 0
    with path.open('rb') as src:
        header = src.read(4096)
        check_header(header, rows, total)
        src.seek(0)

        def consume(end, data_hash=None):
            nonlocal pos, chunk
            while pos < end:
                count = min(BUFFER, end - pos, PART - pos % PART)
                data = src.read(count)
                require(len(data) == count, 'Truncated image')
                if data_hash is None:
                    require(data == bytes(count), 'Nonzero alignment padding')
                else:
                    data_hash.update(data)
                whole.update(data)
                chunk.update(data)
                pos += count
                if pos % PART == 0 or pos == total:
                    chunks.append(chunk.hexdigest())
                    chunk = hashlib.sha256()

        consume(4096, hashlib.sha256())
        for row in rows:
            consume(row['offset'])
            digest = hashlib.sha256()
            consume(row['offset'] + row['size'], digest)
            require(digest.hexdigest() == row['sha256'], f"Digest mismatch for {row['name']}")
        consume(total)
        require(not src.read(1), 'Unexpected bytes after root image')
    return {'image_bytes': total, 'image_sha256': whole.hexdigest(), 'manifest_sha256': sha(header),
            'windows': rows[:3], 'objects': rows[3:]}, chunks


def compress_chunk(source, size, target):
    """Read exactly size bytes, as a single frame. Return SHA-256 of the source bytes."""
    digest = hashlib.sha256()
    with target.open('xb') as output:
        encoder = zstd.ZstdCompressor(level=3) if zstd else None
        proc = None if encoder else subprocess.Popen(
            ['zstd', '-q', '-3', '-T1', '-c'], stdin=subprocess.PIPE, stdout=output)
        try:
            remaining = size
            while remaining:
                data = source.read(min(BUFFER, remaining))
                require(data, 'Truncated temporary image')
                digest.update(data)
                if encoder:
                    output.write(encoder.compress(data))
                else:
                    proc.stdin.write(data)
                remaining -= len(data)
            if encoder:
                output.write(encoder.flush())
            else:
                proc.stdin.close()
                require(proc.wait() == 0, 'zstd compression failed')
        finally:
            if proc and proc.poll() is None:
                proc.kill()
                proc.wait()
                proc.stdin.close()
    return digest.hexdigest()


def decompress_chunk(source, dest, size):
    """Bound decompressed output even if the payload is corrupt."""
    digest = hashlib.sha256()
    done = 0

    def write(data):
        nonlocal done
        done += len(data)
        require(done <= size, 'zstd frame exceeds expected size')
        digest.update(data)
        dest.write(data)

    with source.open('rb') as inp:
        if zstd:
            decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 26})
            while not decoder.eof:
                buf = inp.read(BUFFER) if decoder.needs_input else b''
                require(buf or not decoder.needs_input, 'Truncated zstd frame')
                write(decoder.decompress(buf, max_length=BUFFER))
            require(not decoder.unused_data and not inp.read(1), 'Trailing data in zstd frame')
        else:
            proc = subprocess.Popen(['zstd', '-q', '-d', '-c', '-M64MB'], stdin=inp, stdout=subprocess.PIPE)
            try:
                while buf := proc.stdout.read(BUFFER):
                    write(buf)
                require(proc.wait() == 0, 'zstd decompression failed')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()
    require(done == size, 'Short zstd frame')
    return digest.hexdigest()


def split_scratch(image, folder, facts, chunks):
    """Consume a private expendable image backwards. Never use on a source file."""
    parts = []
    with image.open('r+b') as stream:
        for i in reversed(range(len(chunks))):
            start = i * PART
            size = min(PART, facts['image_bytes'] - start)
            name = f'root-{i:03d}.zst'
            target = folder / name
            space(folder, size + 64 * MIB)
            stream.seek(start)
            require(compress_chunk(stream, size, target) == chunks[i], 'Image changed during compression')
            compressed = target.stat().st_size
            require(0 < compressed <= size + size // 100 + MIB, 'Abnormal compressed size')
            parts.append(dict(name=name, raw_bytes=size, raw_sha256=chunks[i],
                              bytes=compressed, sha256=file_sha(target)))
            stream.truncate(start)
            print(f'Compressed {len(parts)}/{len(chunks)}', flush=True)
    return dict(format='SHNGROOT-v2-zstd-1', profile=PROFILE, geometry=LAYOUT,
                **facts, part_bytes=PART, parts=parts[::-1])


def read_index(folder, expected=None):
    path = regular(folder / 'root.json')
    require(path.stat().st_size <= MIB, 'Manifest is too large')
    raw = path.read_bytes()
    if expected is not None:
        require(sha(raw) == expected.lower(), 'root.json digest mismatch')
    meta = json.loads(raw)
    require(meta['format'] == 'SHNGROOT-v2-zstd-1' and meta['profile'] == PROFILE and
            meta['part_bytes'] == PART and meta['geometry'] == LAYOUT, 'Incompatible root package')
    for field in ('image_sha256', 'manifest_sha256'):
        check_hash(meta[field])
    rows, total = row_plan([w['size'] for w in meta['windows']], [o['sha256'] for o in meta['objects']])
    require(meta['windows'] == rows[:3] and meta['objects'] == rows[3:] and
            meta['image_bytes'] == total, 'Invalid window, table or image layout')
    parts = meta['parts']
    require(isinstance(parts, list) and len(parts) == (total + PART - 1) // PART, 'Invalid part count')
    for i, part in enumerate(parts):
        name = f'root-{i:03d}.zst'
        size = min(PART, total - i * PART)
        require(part['name'] == name and part['raw_bytes'] == size and type(part['bytes']) is int and
                0 < part['bytes'] <= size + size // 100 + MIB, f'Invalid metadata for {name}')
        for field in ('sha256', 'raw_sha256'):
            check_hash(part[field])
        require(regular(folder / name).stat().st_size == part['bytes'], f'Wrong length for {name}')
    require({p.name for p in folder.glob('root-*.zst')} == {p['name'] for p in parts},
            'Missing or unexpected root fragments')
    return meta, rows, total
