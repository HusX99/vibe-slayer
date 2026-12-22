# VibeSlayer Ecosystem Tool Matrix

Use this reference when comparing tools, selecting hardness presets, or integrating SDKs.

## Tool Comparison

| Tool | Language & Runtime | Primary Problem Solved | Key Format / Protocol | Do NOT Use For |
|---|---|---|---|---|
| **`vibe-slayer`** (`HusX99/vibe-slayer`) | Rust CLI + WebCrypto `SubtleCrypto` `.vsweb` loader + standalone `vs-web-wasm` crate + C99/Go/Node SDKs | Encrypting static web/SPAs (`.vsweb v2`), streaming AEAD vaults for AI weights/binaries (`VSPK3 v2`), server-rendered 3D `.glb` streaming + blind forensic leak tracing, deterministic silent-UX & `.vsweb` CSP auditing (`audit-ux`), distroless `doctor` probes & SARIF 2.1.0 scans | `.vsweb v2`, `VSPK3 v2` (AES-256-GCM / ChaCha20-Poly1305), 64-bit DCT/FFT watermark | Pure reverse-proxy anti-Repeater header defense on dynamic JSON APIs (use `proxysnare`) |
| **`proxysnare`** (`HusX99/proxysnare`) | Zero-dep Node.js (`>=20`) CLI & middleware | Blocking Burp Suite / Caido Repeater, MITM replay, body tampering, DevTools console injection, and AI crawlers | `PS_ECDH_V2` (ECDH P-256 + ECDSA + rotating honey-canary + blind server telemetry judge) | Static file encryption or 3D mesh streaming (pair with `vibe-slayer`) |
| **`veilbreak`** (`HusX99/veilbreak`) | Zero-dep Node.js (`>=20`) CLI & middleware | Blocking Playwright, Puppeteer, Selenium, Firecrawl, stealth forks, and headless scrapers while keeping real browsers & privacy forks working | `VB_HS_V4` keyed hardware witnesses + progressive IP/subnet ban ledger | High-ratio multi-node archive compression |
| **`crushgrid`** (`HusX99/crushgrid`) | Rust single binary (`6` statically bundled codecs) | Distributed multi-node (`2-100+` hosts) or local high-ratio compression with content-classified per-slab routing | `.sqz v3` (BLAKE3 slab dedup, Bzip3/LZMA2+BCJ/PPMd7/Zstd/LZ4, AES-256-GCM TCP) | Web anti-bot or runtime binary obfuscation |

## Hardness Presets (`proxysnare` & `veilbreak`)

> **Scope note:**
> - **Both `proxysnare` and `veilbreak` (`--hardness <level>`):** Configures the trial rate-limiter profile (`IP / Subnet Ban Schedule`, trial limits, and lockout escalation).
> - **`proxysnare/polymorphic` blind server-side shields (`evaluateBlindTelemetry`):** Additionally enforces the `PoW Bits`, `Software WebGL`, `GPU Timing`, and `requireHumanKinematics` columns below.
> - **`veilbreak protect` CLI ticket difficulty:** Starts from the selected `--mode`'s `ticketPowBits` (adaptive cap `20` by default unless overridden via `--pow-bits`), independent of the `proxysnare/polymorphic` `PoW Bits` column below.

| Preset | Polymorphic PoW Bits | Software WebGL *(polymorphic)* | GPU Timing *(polymorphic)* | IP / Subnet Ban Schedule *(both)* | Best For |
|---|---|---|---|---|---|
| `relaxed` | `12..16` | Allowed | Off | `30s -> 2m -> 10m` (no subnet ban) | Internal tools, staging, corporate VDI/remote desktop users |
| `standard` | `14..18` | Blocked | Off | `2m -> 15m -> 1h -> 6h` | General SaaS apps with broad hardware diversity |
| `strict` | `15..20` | Blocked | On (`<=150ms`) | `10m -> 1h -> 6h -> 24h`, `/24` at `4` IPs | Authenticated APIs, paid portals |
| `hardened` *(recommended public default)* | `16..20` | Blocked | On (`<=135ms`) | `15m -> 2h -> 24h -> 7d`, `/24` at `3` IPs | Public high-value sites & APIs (**override `requireHumanKinematics: false` + sliding cross-route verified session cookie for silent UX**) |
| `fortress` | `18..22` | Blocked | On (`<=95ms`) | `1h -> 24h -> 7d -> 30d`, `/24` at `2` IPs + tarpit | Active scraping siege where interactive friction is acceptable |

## Language SDK Selection (`vibe-slayer`)

- **Rust**: Workspace crates (`vs-crypto`, `vs-nl`, `vs-vault`, `vs-watermark`, `vs-3d`, `vs-server`, `vs-mcp`, `vibeslayer-core`) plus standalone browser WASM crate (`crates/vs-web-wasm`).
- **Node.js / Express**: `vibeslayer-suite`, `vibeslayer-policy-kit`, `proxysnare` (`proxysnare/unified`, `proxysnare/polymorphic`, `proxysnare/rate-limit`), `veilbreak` (`veilbreak/rate-limit`).
- **Go & C99 (`vibeslayer-native-core`)**:
  - **Go** (`sdk_go/vibeslayer.go`): `VSPK3 v2 STREAM` (`AES-256-GCM` seal & unseal) + legacy `VSPK2`/`VSPK3 v1` interop.
  - **C99** (`sdk_c/vibeslayer.h` + `libvibeslayer.{so,dylib,dll}`): `VSPK3 v2 STREAM` (`AES-256-GCM` & `ChaCha20-Poly1305` file and streaming-callback seal & unseal) + legacy `VSPK2`/`VSPK3 v1` interop.
