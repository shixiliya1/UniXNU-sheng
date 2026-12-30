#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the optional NativeHexagon tools from a local pinned source checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/PiPiGaui/NativeHexagon.git"
REVISION = "0fe145349797624c750560b096b9ae7619e1a7fe"
HEADERS = ("BaldurCdsp/BaldurCdspAbi.h", "BaldurANE/BaldurVirtAne.h")
MAC_PRODUCTS = {
    "cdsp-userspace": ("libcdsprpc.dylib", "cdsp-smoke", "htp-smoke"),
    "ane-userspace": ("baldur-aned", "baldur-ane-compare"),
}


def abi(path):
    # The two public headers differ only in board-specific comments.
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(encoding="utf-8"), flags=re.S)
    return [line.strip() for line in text.splitlines() if line.strip()]


def check_source(src):
    def git(*args):
        return subprocess.check_output(["git", "-C", src, *args], text=True).strip()

    if git("rev-parse", "HEAD") != REVISION:
        raise SystemExit(f"Expected NativeHexagon at {REVISION} from {REPO}")
    if git("status", "--porcelain", "--untracked-files=all", "--", "package", "scripts"):
        raise SystemExit("Use a clean NativeHexagon checkout for package and scripts")
    for name in HEADERS:
        if abi(src / "package" / name) != abi(ROOT / "package" / name):
            raise SystemExit(f"NativeHexagon ABI mismatch in {name}")
    print(f"PASS NativeHexagon {REVISION}, sheng CDSP and ANE interfaces", flush=True)


def host_tests(src, tmp):
    htp = src / "package/BaldurHTP"
    ane = src / "package/BaldurANE"
    flags = ["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-fno-omit-frame-pointer"]
    for name, compiler, units in (
        ("htp", ["clang"], [htp / f"{n}.c" for n in ("kernels", "skel_entry", "check_baldur_htp")]),
        ("lowering", ["clang++", "-std=c++20"],
         [ane / "BaldurMilLowering.cpp", ane / "test_baldur_mil_lowering.cpp"]),
        ("parser", ["clang++", "-std=c++20"],
         [ane / "BaldurMilLowering.cpp", ane / "BaldurMilParser.cpp", ane / "check_baldur_mil_parser.cpp"]),
    ):
        exe = tmp / f"test-{name}"
        subprocess.run([*compiler, *flags, *units, "-o", exe], cwd=tmp, check=True)
        subprocess.run([exe], cwd=tmp, check=True)


def build_macos(src, tmp):
    host_tests(src, tmp)
    for tool, output in (("cdsp-userspace", "cdsp-userspace"), ("ane-daemon", "ane-userspace")):
        subprocess.run(["sh", src / f"scripts/build-baldur-{tool}.sh", tmp / output], cwd=src, check=True)
    files = {}
    for folder, products in MAC_PRODUCTS.items():
        for name in products:
            path = tmp / folder / name
            arch = subprocess.check_output(["xcrun", "lipo", "-archs", path], text=True).strip()
            if arch != "arm64":
                raise SystemExit(f"Unexpected architecture for {name}: {arch}")
            subprocess.run(["codesign", "--verify", "--strict", path], check=True)
            files[f"{folder}/{name}"] = path
    return files


def build_htp(src, tmp):
    # The single-worker v73 build uses no QuRT or HAP SDK inputs.
    env = {**os.environ, "HEXAGON_ARCH": "v73", "BH_ARCH": "73", "BH_WORKERS": "1"}
    env.pop("HAP_INCLUDE", None)
    folder = tmp / "htp-v73"
    subprocess.run(["sh", src / "scripts/build-baldur-htp.sh", folder], cwd=src, env=env, check=True)
    return {"hexagon/v73/libbaldur_htp_skel.so": folder / "libbaldur_htp_skel.so",
            "hexagon/v73/abi.txt": folder / "abi.txt"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help=f"local clone of {REPO} at {REVISION}")
    parser.add_argument("--target", choices=("check", "macos", "htp", "all"), required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "out/sheng-nativehexagon")
    args = parser.parse_args()
    src = args.source.resolve(strict=True)
    check_source(src)
    if args.target == "check":
        return
    if args.target in ("macos", "all") and sys.platform != "darwin":
        raise SystemExit("The macOS tools and sanitizer tests need macOS and Xcode command-line tools")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".nativehexagon-", dir=out) as directory:
        tmp = Path(directory)
        products = {}
        if args.target in ("macos", "all"):
            products.update(build_macos(src, tmp))
        if args.target in ("htp", "all"):
            products.update(build_htp(src, tmp))
        report = dict(source=REPO, revision=REVISION, target=args.target,
                      sha256={name: hashlib.sha256(path.read_bytes()).hexdigest()
                              for name, path in products.items()})
        for name, path in products.items():
            dest = out / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            path.replace(dest)
        manifest = tmp / f"manifest-{args.target}.json"
        manifest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        manifest.replace(out / manifest.name)
        print(f"Verified {len(products)} local outputs under {out}")


if __name__ == "__main__":
    main()
