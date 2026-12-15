# `vibeslayer-suite` (`v2.4.0`)

[Back to README](../README.md) | [Web & Web Components Guide](../docs/web-and-web-components.md) | [Threat Model](../docs/threat-model-and-benchmarks.md)

`vibeslayer-suite` is a zero-dependency Node.js (`>= 20`) toolkit for encrypting and delivering client assets across seven platforms: Web, WebAssembly, 3D, Native Linux binaries, Desktop (Electron/Tauri), Mobile (Android JNI), and AI model weights. Includes a CLI (`cli/vs.js`), session lease authority (`src/index.js`), and optional `antiStealth` browser checks.

## How it protects client assets

1. **No plaintext on disk or CDN:** Sealed files contain no embedded keys and hide original headers (such as `\0asm` or `glTF`). Offline scraping yields only encrypted bytes.
2. **Bound to the intended runtime:**
   - **Web / WASM / 3D:** Browser clients generate temporary WebCrypto keys that JavaScript cannot export, bound to the origin and asset ID.
   - **Linux native kit:** Encrypts protected PIC `.text` machine code (W^X in non-dumpable RAM) and standalone ELF64 executables (no plaintext executable file on disk: sealed execute-only `0100` `memfd` + `execveat`, keeping unprivileged children non-dumpable when `fs.suid_dumpable=0` and the kernel denies `MAY_READ` on the `0100` memfd), bound to live `RX` SHA-256 (plus read-only segment SHA-256 when `bindRodata` is enabled in `hardened`/`paranoid`/`fortress`) and a cryptographic guard interlock across four configurable levels (`standard`, `hardened`, `paranoid`, `fortress`). *(Notes: plaintext exists in both the anonymous decryption mapping if best-effort `mlock` fails and the `memfd` backing pages — disable host swap to prevent swap writes, or encrypt swap to protect swapped contents at rest without preventing those writes; wrapped executables cannot reopen `/proc/self/exe` for reading because the `memfd` is `0100` execute-only; keep secrets that must never face root/ring-0 memory inspection behind server-only actions.)*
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
