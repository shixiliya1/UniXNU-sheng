# Optional sheng accelerator tools

The board integrates the opt-in [sheng CDSP and virtual ANE kernel changes](https://github.com/UniXNU/UniXNU-sheng/pull/365).
The user tools use [NativeHexagon at 0fe1453](https://github.com/PiPiGaui/NativeHexagon/tree/0fe145349797624c750560b096b9ae7619e1a7fe).
This revision contains the SM8550 v73 transport profile and the sheng work from upstream PR 1.

Run from the device repository. Supply a separate, clean checkout.

```sh
git clone https://github.com/PiPiGaui/NativeHexagon.git out/NativeHexagon
git -C out/NativeHexagon checkout --detach 0fe145349797624c750560b096b9ae7619e1a7fe
python3 scripts/build-sheng-nativehexagon.py --source out/NativeHexagon --target check
python3 scripts/check-sheng-cdsp-host.py
```

The source check compares both ABI headers with the board. The CDSP host test runs synthetic FastRPC and DMA cases with ASan and UBSan. It uses no device.

## macOS tools

On a Mac with Xcode command-line tools, build and verify the five arm64 products.

```sh
python3 scripts/build-sheng-nativehexagon.py --source out/NativeHexagon --target macos
```

This runs the upstream host tests for the transport profiles, HTP operators, MIL parser and lowering with ASan and UBSan. The upstream scripts sign the arm64 products with 16 KiB code pages. The wrapper verifies the architecture and signatures. Outputs under `out/sheng-nativehexagon/` include `cdsp-userspace/{libcdsprpc.dylib,cdsp-smoke,htp-smoke}`, `ane-userspace/{baldur-aned,baldur-ane-compare}` and `manifest-macos.json` with SHA-256 digests.

## Hexagon module

On a host with Hexagon-enabled LLVM, LLD, llvm-readelf, shasum and Python 3, build the one-worker v73 module. Set `HEXAGON_CLANG`, `HEXAGON_LD` and `LLVM_READELF` if the tools are outside the search path.

```sh
python3 scripts/build-sheng-nativehexagon.py --source out/NativeHexagon --target htp
```

The upstream builder checks the Hexagon ELF target and QuRT load segments. Outputs are `hexagon/v73/libbaldur_htp_skel.so`, `hexagon/v73/abi.txt` and `manifest-htp.json`. A Mac with both toolchains can select `--target all` to create both sets with one manifest. Use a separate output directory with `--out` if needed.

## Runtime boundary

The builder only creates local files. It does not change the system image, launch a daemon, enable the kernel drivers, access a tablet or publish artifacts. Upstream has file-level licensing notices. Some MIL sources lack a file-level notice and the pinned repository has no top-level license file. Keep these outputs local pending a redistribution review.

The board reads the matching device's split `cdsp_dtb` and `cdsp` images from the modem partition with the existing sheng firmware reader and applies PAS authentication. The upstream runtime may require the matching device's FastRPC shell. Neither firmware nor a shell, SDK or model is bundled. The SM8550 module is selected by the runtime under `NATIVE_HEXAGON_DIR/v73`, and the daemon accepts `NATIVE_HEXAGON_LIBCDSPRPC` for the library location. A hardware result requires a separate device run.
