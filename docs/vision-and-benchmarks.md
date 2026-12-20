# Vision & Benchmarks

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Threat Model](./threat-model-and-benchmarks.md)

This page covers why VibeSlayer replaces static obfuscation with encryption, server-side execution, and watermarking, along with measured throughput and footprint benchmarks. For the attacker matrix, client-side boundaries, and where secrets belong, see [Threat Model & Security Boundaries](./threat-model-and-benchmarks.md).

## 1. Why static obfuscation is no longer enough

Traditional code protection relied on renaming variables, flattening control flow, and padding small scripts into huge unreadable files. That worked against casual manual reading, but AI coding agents bypass it quickly:

1. **Agents dump at runtime instead of reading obfuscated code:** Instead of untangling 100 KB of messy JavaScript, an agent runs a short script that hooks `fetch`, `eval`, `WebAssembly.instantiate`, or WebGL buffers and dumps clean data directly from memory.
2. **Heavy obfuscation hurts normal visitors:** Inflating a tiny script by 100x slows page load and still leaves the logic callable offline.
3. **3D models and AI weights are usually left wide open:** Standard 3D viewers send full `.glb` meshes directly to the browser, and `.safetensors` or `.onnx` files sit unencrypted on disk.

VibeSlayer focuses on four practical boundaries instead of bloated obfuscation:

1. **Encrypt files at rest** with authenticated 256-bit encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) and no plaintext headers or embedded keys.
2. **Keep 3D geometry on your server** (`serve-3d`) when you cannot risk mesh extraction, streaming only rendered frames to the browser.
3. **Keep private business logic on your server** (`vibeslayer-policy-kit` `server-only` actions) rather than hiding formulas in browser JS.
4. **Watermark authorized outputs** (`trace-3d` and AI/3D SDK watermarks) so leaks from legitimate accounts can still be traced.

## 2. `v2.0.0` streaming vault benchmarks (Linux `x86_64`)

Measured on Linux `x86_64` with `vibe-slayer v2.0.0` (`--cipher chacha20`, 64 KiB streaming chunks):

| Workload | Throughput / Latency | Peak RAM (RSS) |
| :--- | :--- | :--- |
| `vault seal` (256 MiB file) | 1,856 to 2,085 MiB/s (~1.8 to 2.0 GiB/s) | ~12.8 MiB |
| `vault unseal` (256 MiB file) | 1,991 to 2,106 MiB/s (~1.9 to 2.1 GiB/s) | ~13.1 MiB |
| Built-in self-test (`vibe-slayer demo`) | ~5.9 ms | Constant |

Because `vault` processes files in fixed 64 KiB chunks (~134 KiB core streaming buffer), multi-GB model files encrypt and decrypt without spiking memory.

## 3. Baseline comparisons vs. common tools (`benchmarks/results.json`)

Archived baseline measurements in [`benchmarks/results.json`](../benchmarks/results.json) compare common public tools on identical Linux `x86_64` inputs (Node.js tools run in a warm process). Section 2 above holds the latest `v2.0.0` streaming vault figures.

### JavaScript delivery (878 B module)

| Tool | Output size | Warm build | Callable offline? | Trade-off |
| :--- | ---: | :-: | :-: | :--- |
| Raw unprotected JS | 878 B (1.00x) | 0.00 ms | Yes | Unprotected baseline |
| `esbuild --minify` | 527 B (0.60x) | 2.39 ms | Yes | Fastest minifier; no protection |
| `terser` | 534 B (0.61x) | 8.89 ms | Yes | Standard minifier; no protection |
| `javascript-obfuscator` (default) | 2,169 B (2.47x) | 48.88 ms | Yes | Static CDN; literals remain visible |
| `javascript-obfuscator` (high) | 5,733 B (6.53x) | 35.66 ms | Yes | Hides literals; still callable offline |
| `js-confuser` (medium) | 147,313 B (167.78x) | 889.10 ms | Yes | Heavy bloat (42.75 ms exec); still callable offline |
| VibeSlayer `.vsweb` (fast baseline) | 906 B (1.03x) + loader | 1.60 ms | No (encrypted) | Encrypted at rest; requires `serve` runtime |

### Native Linux `ELF64` binary (15,992 B C binary)

| Tool | Size | Ratio | Cold start | `.rodata` readable? | Trivially unpacked? |
| :--- | ---: | :-: | :-: | :-: | :-: |
| Raw `gcc -O2` binary | 15,992 B | 1.00x | 0.39 ms | Yes | Yes |
| `strip --strip-all` | 14,480 B | 0.91x | 0.35 ms | Yes | Yes |
| `UPX 4.2.4 --best` | 5,348 B | 0.33x | 0.44 ms | No | Yes (`upx -d` in ~10 ms) |
| VibeSlayer archived ELF baseline (`results.json`) | 273,544 B | 17.11x | 2.17 ms | No | No (lease-bound static wrapper) |
| VibeSlayer `vibeslayer-suite` native kit (`npm run bench`) | 25,656 B | 1.60x | 2.01 ms | No | No (bound to code hash + lease) |

### AI model weights (262,240 B `.safetensors` file)

| Tool | Size | Ratio | Median time | Random access? | Raw weights exposed? |
| :--- | ---: | :-: | :-: | :-: | :-: |
| Raw `.safetensors` | 262,240 B | 1.00x | 0.02 ms | Yes | Yes |
| OpenSSL `AES-256-CBC` (whole file) | 262,256 B | 1.00x | 2.76 ms | No | No (unauthenticated CBC) |
| VibeSlayer `VSPK3` (whole file) | 263,260 B | 1.004x | 1.66 ms | No | No (authenticated encryption, key-committing AEAD) |
| VibeSlayer `VSRA` (64 KiB chunks) | 327,869 B | 1.25x* | 1.67 ms | Yes (`O(1)`) | No (64 KiB chunks + per-lease watermark) |

*On a 262 KiB sample, the trailing partial chunk pads to 64 KiB; on multi-GB models the trailing pad is under 0.01%.*

## 4. `vibeslayer-suite` 7-target footprint (`npm run bench --prefix vibeslayer-suite`)

| Target module | Raw input | Sealed output | Cold unseal | Notes |
| :--- | ---: | ---: | :--- | :--- |
| Web (`webProduct`) | 116 B | 233 B | 2.46 ms | Encrypted bundle + WebCrypto session keys |
| WebAssembly (`wasmProduct`) | 100 B | 220 B | 0.97 ms | No plaintext `\0asm`; full WebAssembly speed |
| 3D Spatial (`spatial3dProduct`) | 581 KiB | 749 KiB | 4.71 ms | Baked GPU buffers + watermark |
| Native Linux (`nativeProduct`) | 16 KiB | 25 KiB | 2.01 ms | Encrypted `.rodata` + live code-hash binding |
| Desktop (`desktopProduct`) | 67 B | 649 B | 0.095 ms | Signed bundle + out-of-process sidecar |
| Mobile (`mobileProduct`) | 44 B | 24 KiB `.so` + 143 B | 1.30 ms | Bound to APK signing certificate |
| AI weights (`dataAiProduct`) | 256 KiB | 256 KiB (+165 B) | 1.45 ms | Random-access 64 KiB chunk unseal + weight watermark |

## 5. Reproducing benchmarks locally

```bash
# Built-in vault + watermark latency self-check
./target/release/vibe-slayer demo

# 7-target footprint & unseal latency benchmarks
npm run bench --prefix vibeslayer-suite

# API policy gateway mode comparison benchmarks
npm run bench --prefix vibeslayer-policy-kit
```

For full verification test commands and the canonical client-side security boundary, see [Threat Model & Security Boundaries](./threat-model-and-benchmarks.md).
