#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check the real CDSP wire engine and page tables without starting either DSP."""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "package"
CDSP = PACKAGE / "BaldurCdsp"


def check_wiring():
    args = (ROOT / "board.toml").read_text(encoding="utf-8")
    for flag in ('"cdsp=1"', '"baldur-ane=1"'):
        if flag in args:
            raise SystemExit(f"Unexpected default accelerator boot argument {flag}")
    series = (ROOT / "patches/xnu-12377/series").read_text().splitlines()
    hook = "sheng-baldur-ane-scratch.patch"
    if series.count(hook) != 1:
        raise SystemExit("Expected one IOUserClient scratch patch in the board series")
    patch = (ROOT / "patches/xnu-12377" / hook).read_text()
    if not (patch.index("client->filterForTask") < patch.index("io_filter_applier(client")
            < patch.index("return client->callExternalMethod")):
        raise SystemExit("The connection policy must be applied before preparing a scratch surface")
    pas = (CDSP / "BaldurCdspPas.cpp").read_text(encoding="utf-8")
    if not (pas.index("!sheng_gpu_hfi_ready()") < pas.index('loadSplitFromModem("cdsp_dtb"')
            < pas.index('loadSplitFromModem("cdsp"') < pas.index("loadAndAuthPas(rt, BALDUR_CDSP_DTB_PAS_ID")
            < pas.index("loadAndAuthPas(rt, BALDUR_CDSP_PAS_ID") < pas.index("!baldur_cdsp_service_publish()")
            < pas.index('"READY+HTP_INFO+IOKit"')):
        raise SystemExit("Expected gated boot, both PAS checks and IOKit publication before READY")
    print("PASS sheng CDSP opt-in, firmware order and scratch filter wiring", flush=True)


if __name__ == "__main__":
    check_wiring()
    with tempfile.TemporaryDirectory(prefix="sheng-cdsp-") as tmp:
        exe = Path(tmp) / "sheng-cdsp-host"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        str(PACKAGE / "tests/sheng_cdsp_host.c"), str(CDSP / "BaldurCdspMmu.c"),
                        str(CDSP / "BaldurCdspProto.c"), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
