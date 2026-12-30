#!/usr/bin/env python3
"""Verify board.toml, legacy-display-26C5035r.json ABI, and optional NativeLegacyDisplay.cpp ProMotion invariants."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_board_toml() -> None:
    doc = tomllib.loads((ROOT / "board.toml").read_text(encoding="utf-8"))
    mac_args = doc["os_overrides"]["macos-27.3-26C5035r"]["payload"]["kernel_args"]
    assert "vsync=120" in mac_args, f"Missing vsync=120 in macOS kernel_args: {mac_args}"
    assert "vsync-min=24" in mac_args, f"Missing vsync-min=24 in macOS kernel_args: {mac_args}"
    assert "vsync-fixed=1" not in mac_args, "vsync-fixed=1 should be removed from macOS kernel_args"
    joined = " ".join(mac_args)
    assert len(joined.encode("utf-8")) < 1000, f"macOS kernel_args too long: {len(joined.encode('utf-8'))} bytes"

    ios_args = doc["payload"]["kernel_args"]
    assert "vsync-fixed=1" in ios_args, "Base iPadOS kernel_args should keep vsync-fixed=1"
    print(f"board.toml OK (macOS kernel_args={len(joined.encode('utf-8'))} bytes, vsync=120, vsync-min=24)")


def check_driver_source(driver_path: Path) -> None:
    src = driver_path.read_text(encoding="utf-8")
    braces = src.count("{") - src.count("}")
    ifs = len(re.findall(r"^\s*#\s*(?:if|ifdef|ifndef)\b", src, re.M))
    endifs = len(re.findall(r"^\s*#\s*endif\b", src, re.M))
    assert braces == 0, f"Unbalanced braces in {driver_path}: {braces}"
    assert ifs == endifs, f"Unbalanced #if/#endif in {driver_path}: {ifs - endifs}"
    for required in (
        '"SupportsVariableRefreshRate"',
        '"MinimumVariableRefreshRate"',
        '"MaximumVariableRefreshRate"',
        "(uint64_t)refreshModes[0].minHz<<16",
        "(uint64_t)refreshModes[0].maxHz<<16",
        "IOReturn setBlock(",
        "blockType==51u || blockType==52u",
        "native_legacy_active_max_hz",
        "native_legacy_icc_stats",
    ):
        assert required in src, f"Missing VRR/ICC token in {driver_path}: {required}"
    assert "kDisplayTimingID" not in src, "Unused kDisplayTimingID should be removed"
    assert '"DPTimingModeId",activeTimingID,32' in src, "Expected activeTimingID to be used in setDigitalOutMode"
    print(f"NativeLegacyDisplay.cpp ProMotion source OK ({driver_path})")


def check_legacy_abi(build: str) -> None:
    spec = importlib.util.spec_from_file_location("gen_board_abi", ROOT / "scripts" / "gen-board-abi.py")
    assert spec and spec.loader
    gen_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_mod)

    abi = json.loads((ROOT / "scripts" / f"legacy-display-{build}.json").read_text(encoding="utf-8"))
    assert abi["methods"].get("setBlock") == 332, f"Expected setBlock at slot 332, got {abi['methods'].get('setBlock')}"
    assert "opaque332" not in abi["names"], "opaque332 should be replaced by setBlock"
    assert abi["names"].get("setBlock") == ["opaque332_141318", "EP4taskjjPKyjPKhm"]

    slots = abi["slots"]
    for base, (name, suffix) in abi["names"].items():
        slot = abi["methods"].get(base)
        if slot is None:
            slot = int(base[len("opaque"):])
        cv = "K" if abi["prototypes"].get(base, "").endswith(" const") else ""
        mangled = f"_ZN{cv}25IOMobileFramebufferLegacy{len(name)}{name}{suffix}"
        want = int(slots[slot][1], 16)
        got = gen_mod.discriminator(mangled)
        assert got == want, f"Slot {slot} ({base} -> {mangled}) discriminator {got:#x} != {want:#x}"
    print(f"legacy-display-{build}.json ABI OK ({len(abi['names'])} named slots verified, setBlock@332=0x769e)")


def main(argv: list[str]) -> int:
    check_board_toml()
    for build in ("26C5035r", "26C91"):
        check_legacy_abi(build)
    if len(argv) >= 2:
        check_driver_source(Path(argv[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
