#!/usr/bin/env python3
"""Verify board.toml, macos-lab.yml, and patch-promotion-display.py invariants."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_patch_module():
    spec = importlib.util.spec_from_file_location(
        "patch_promotion_display", ROOT / "scripts" / "patch-promotion-display.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_board_toml() -> None:
    text = (ROOT / "board.toml").read_text()
    m_sec = re.search(
        r'^\["os_overrides"\."macos-27\.3-26C5035r"\."payload"\](.*?)(?=^\[|\Z)',
        text,
        re.M | re.S,
    )
    assert m_sec, "Could not locate macos-27.3-26C5035r payload section in board.toml"
    m_mac = re.search(r'^\s*"kernel_args"\s*=\s*\[([^\]]+)\]', m_sec.group(1), re.M)
    assert m_mac, "Could not locate macos-27.3-26C5035r kernel_args in board.toml"
    mac_args = re.findall(r'"([^"]+)"', m_mac.group(1))
    assert "vsync=120" in mac_args, f"Missing vsync=120 in macOS kernel_args: {mac_args}"
    assert "vsync-min=24" in mac_args, f"Missing vsync-min=24 in macOS kernel_args: {mac_args}"
    assert "vsync-fixed=1" not in mac_args, "vsync-fixed=1 should be removed from macOS kernel_args"
    joined = " ".join(mac_args)
    assert len(joined) < 1000, f"macOS kernel_args too long: {len(joined)} bytes"

    # Ensure iPadOS kernel_args was not accidentally modified
    m_ios = re.search(
        r'^\s*"kernel_args"\s*=\s*\[([^\]]+)\]',
        text,
        re.M,
    )
    assert m_ios, "Could not locate base iPadOS kernel_args in board.toml"
    ios_args = re.findall(r'"([^"]+)"', m_ios.group(1))
    assert "vsync-fixed=1" in ios_args, "Base iPadOS kernel_args should keep vsync-fixed=1"
    print(f"board.toml OK (macOS kernel_args={len(joined)} bytes, vsync=120, vsync-min=24)")


def check_workflow() -> None:
    wf = (ROOT / ".github" / "workflows" / "macos-lab.yml").read_text()
    expected = "python3 device/scripts/patch-promotion-display.py UniXNU/drivers/GopFramebuffer/NativeLegacyDisplay.cpp"
    assert expected in wf, f"Workflow missing invocation: {expected}"
    assert wf.index(expected) < wf.index("scripts/package.sh"), "Patch must run before package.sh"
    print("macos-lab.yml OK")


def check_driver_patch(orig_path: Path, patched_out: Path | None = None) -> None:
    mod = load_patch_module()
    orig_src = orig_path.read_text()

    def count_tokens(src: str) -> tuple[int, int, int, int]:
        v_count = len(re.findall(r"\bvirtual\b", src))
        o_count = len(re.findall(r"\boverride\b", src))
        braces = src.count("{") - src.count("}")
        ifs = len(re.findall(r"^\s*#if\b", src, re.M))
        endifs = len(re.findall(r"^\s*#endif\b", src, re.M))
        return v_count, o_count, braces, ifs - endifs

    v0, o0, b0, if0 = count_tokens(orig_src)
    assert b0 == 0 and if0 == 0, f"Original file unbalanced: braces={b0}, #if={if0}"

    work_path = patched_out if patched_out is not None else orig_path.with_suffix(".patched.cpp")
    work_path.write_text(orig_src)

    changed1 = mod.patch_file(work_path)
    assert changed1 is True, "First patch_file pass did not modify file"
    changed2 = mod.patch_file(work_path)
    assert changed2 is False, "Second patch_file pass was not idempotent"

    patched_src = work_path.read_text()
    v1, o1, b1, if1 = count_tokens(patched_src)
    assert v1 == v0, f"virtual keyword count changed: {v0} -> {v1} (vtable ABI must not change!)"
    assert o1 == o0 + 1, f"override keyword count mismatch: expected {o0 + 1} (setBlock added), got {o1}"
    assert b1 == 0, f"Unbalanced braces after patch: {b1}"
    assert if1 == 0, f"Unbalanced #if/#endif after patch: {if1}"
    assert mod.MARKER in patched_src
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
        assert required in patched_src, f"Missing VRR/ICC token in patched output: {required}"
    assert "kDisplayTimingID" not in patched_src, "Unused kDisplayTimingID should be removed"
    assert '"DPTimingModeId",activeTimingID,32' in patched_src, "Expected activeTimingID to be used in setDigitalOutMode"
    print(
        f"NativeLegacyDisplay.cpp patch OK (virtual={v1}, override={o1}, "
        f"braces balanced, idempotent, saved to {work_path})"
    )


def check_legacy_abi() -> None:
    spec = importlib.util.spec_from_file_location("gen_board_abi", ROOT / "scripts" / "gen-board-abi.py")
    assert spec and spec.loader
    gen_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_mod)

    abi = json.loads((ROOT / "scripts" / "legacy-display-26C5035r.json").read_text())
    assert abi["methods"].get("setBlock") == 332, f"Expected setBlock at slot 332, got {abi['methods'].get('setBlock')}"
    assert "opaque332" not in abi["names"], "opaque332 should be replaced by setBlock"
    assert abi["names"].get("setBlock") == ["opaque332_141318", "EP4taskjjPKyjPKhm"]

    slots = abi["slots"]
    for base, (name, suffix) in abi["names"].items():
        slot = abi["methods"].get(base)
        if slot is None:
            slot = int(base[len("opaque"):])
        mangled = f"_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}"
        want = int(slots[slot][1], 16)
        got = gen_mod.discriminator(mangled)
        assert got == want, f"Slot {slot} ({base} -> {mangled}) discriminator {got:#x} != {want:#x}"
    print(f"legacy-display-26C5035r.json ABI OK ({len(abi['names'])} named slots verified, setBlock@332=0x769e)")


def main(argv: list[str]) -> int:
    check_board_toml()
    check_workflow()
    check_legacy_abi()
    if len(argv) >= 2:
        orig = Path(argv[1])
        out = Path(argv[2]) if len(argv) >= 3 else None
        check_driver_patch(orig, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
