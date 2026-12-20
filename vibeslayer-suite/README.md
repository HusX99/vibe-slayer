# `vibeslayer-suite` (`v2.8.0`)

[Back to README](../README.md) | [Web & Web Components Guide](../docs/web-and-web-components.md) | [Threat Model](../docs/threat-model-and-benchmarks.md)

`vibeslayer-suite` is a zero-dependency Node.js (`>= 20`) toolkit for encrypting and delivering client assets across seven platforms: Web, WebAssembly, 3D, Native binaries (Linux ELF64, Windows PE32+, macOS Mach-O 64-bit), Desktop (Electron/Tauri), Mobile (Android JNI), and AI model weights. Includes a CLI (`cli/vs.js`), session lease authority (`src/index.js`), and optional `antiStealth` browser checks.

## How it protects client assets

1. **No plaintext in static sealed artifacts on disk or CDN:** Sealed files contain no embedded keys and hide original headers (such as `\0asm`, `glTF`, or wrapped native binaries). Offline scraping yields only encrypted bytes.
2. **Bound to the intended runtime:**
   - **Web / WASM / 3D:** Browser clients generate temporary WebCrypto keys that JavaScript cannot export, bound to the origin and asset ID.
   - **Cross-platform native kit (Linux ELF64, Windows PE32+, macOS Mach-O 64-bit):** Encrypts protected PIC `.text` machine code strictly in locked W^X RAM with zero plaintext on disk across all three OSes (`mmap`+`mprotect` on Linux/Intel macOS, `VirtualAlloc`+`VirtualProtect`+CFG `SetProcessValidCallTargets` on Windows, and hardware APRR `MAP_JIT`+`pthread_jit_write_protect_np` on Apple Silicon macOS). For sealing standalone executables (`protectBinary` / `--native-bin`), static artifacts on disk contain zero plaintext target bytes; at launch, Linux executes strictly zero-disk via an execute-only `0100` sealed `memfd` + `execveat`, whereas Windows and macOS briefly stage the decrypted image in a private temp directory (`CreateProcessW` in an owner-SID DACL directory with scrubbed UTF-16 env + Job Object + post-exit zero-wipe/delete on Windows; `0700` `openat` + masked signals + `posix_spawn` + immediate unlink on macOS). Every build folds live code/read-only/header integrity hashes and active platform anti-debug/anti-preload/anti-instrumentation guards into HKDF-SHA256 across four configurable levels (`standard`, `hardened`, `paranoid`, `fortress`). *(Keep secrets that must never face root/ring-0 memory inspection behind server-only actions.)*
   - **Desktop kit:** Verifies signed bundles and keeps secrets in a separate native sidecar process outside Electron/Tauri DevTools.
   - **Mobile kit:** Binds decryption in a C/JNI library to the app package name and APK signing certificate so repackaged APKs fail.
3. **Leak tracing:** The 3D and AI modules support invisible per-session watermarks so leaked files can be traced back to the originating lease.

## Measured size and unseal speed (`v2.0.0`)

Run `npm run bench --prefix vibeslayer-suite` to reproduce these local measurements:

| Target module | Raw input | Sealed output | Unseal speed | Notes |
| :--- | ---: | :--- | :--- | :--- |
| **Web** (`webProduct`) | 116 B | 233 B | 2.46 ms | Encrypted bundle + WebCrypto session keys |
| **WASM** (`wasmProduct`) | 100 B | 220 B | 0.97 ms | No plaintext `\0asm`; full WebAssembly speed |
| **3D** (`spatial3dProduct`) | 581 KiB | 749 KiB | 4.71 ms | Baked GPU buffers + per-lease watermark |
| **Native** (`nativeProduct`) | 16 KiB | 25 KiB | 2.01 ms | Encrypted `.rodata` + live code-hash binding |
| **Desktop** (`desktopProduct`) | 67 B rules | 649 B | 0.095 ms | Signed bundle + out-of-process sidecar |
| **Mobile** (`mobileProduct`) | 44 B shader | 24 KiB `.so` + 143 B | 1.30 ms | Bound to APK signing certificate |
| **AI weights** (`dataAiProduct`) | 256 KiB | 256 KiB (+165 B) | 1.45 ms | 64 KiB random-access encrypted chunks + weight watermark |

See [Vision & Benchmarks](../docs/vision-and-benchmarks.md) for comparisons against `esbuild`, `terser`, `javascript-obfuscator`, `strip`, `UPX`, and `OpenSSL`.

## Commands

```bash
npm run build:native --prefix vibeslayer-suite
npm test --prefix vibeslayer-suite
npm run coverage --prefix vibeslayer-suite
npm run bench --prefix vibeslayer-suite
```

When building the optional native/desktop/mobile binaries outside the Cargo workspace, point `VIBESLAYER_FFI_LIB` to `libvibeslayer.a` and `VIBESLAYER_FFI_INCLUDE` to the directory containing `vibeslayer.h`.

## License

Apache License 2.0. See [LICENSE](./LICENSE).
