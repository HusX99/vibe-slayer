# Changelog

All notable changes to **VibeSlayer** are documented in this file.
This project adheres to strict `MAJOR.MINOR.PATCH` Semantic Versioning and is licensed under the **Apache License 2.0**.

## [2.9.1] - 2026-12-22

### Fixed
- **Strict FIFO Scheduling in `vs-mcp` `CountingSemaphore` (`crates/vs-mcp/src/server.rs`):** Enqueued monotonic RAII ticket guards on the dispatch thread before spawning tool workers to eliminate `Mutex`/`Condvar` barging under `--max-concurrent 1` and prevent starvation under concurrent pipelining, with deterministic cancel/timeout queue cleanup and regression unit coverage.

## [2.9.0] - 2026-12-22

### Added
- **Built-In Workspace-Jailed Rust MCP Server (`crates/vs-mcp`, `vibe-slayer mcp`):** Added a zero-new-dependency, `#![forbid(unsafe_code)]`, Apache-2.0 stdio Model Context Protocol server supporting `MCP 2025-11-25` stateful sessions plus `2026-07-28` `server/discover` and stateless `_meta` parity:
  - **6 Read-Only Tools (Default):** `vs_recommend_stack`, `vs_scan_secrets`, `vs_audit_ux`, `vs_doctor`, `vs_vault_inspect`, and `vs_trace_3d`.
  - **4 Write-Gated Tools (`--allow-write` opt-in):** `vs_keygen`, `vs_vault_seal`, `vs_vault_unseal`, and `vs_seal_website`, backed by pinned parent-identity `(dev, ino)` verification, atomic `0600` temp staging, and key-file overwrite guards.
  - **Fail-Closed Security Controls:** Canonical `--root` (`VS_MCP_ROOT`) workspace jail rejecting symlinks/FIFOs/dotfiles/bidi control chars, zero raw cryptographic secrets on the wire (`key_file` `0600` paths or explicit `--allow-env-key` opt-in), explicit startup loopback pinning (`--allow-probe 127.0.0.1:<port> | [::1]:<port> | localhost:<port>`) for `vs_doctor` `/healthz` probes, bounded concurrency/timeouts with cooperative cancellation and ABA-safe `InFlightTable`, and universal ANSI/C1/bidi sanitization on untrusted tool text and errors.
- **Shared Security Operations (`vs-mcp::ops`) & End-to-End Verification:** Extracted shared non-blocking `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` file helpers, secret scanning, SARIF 2.1.0 builder, loopback `/healthz` prober, and `.vsweb` asset collector into `crates/vs-mcp` (reused by `vs-cli` with zero duplication), added comprehensive E2E/red-team/regression tests (`crates/vs-cli/tests/mcp_e2e.rs`), and synchronized `README.md`, `docs/cli-and-configuration.md`, `skills/vibe-slayer/SKILL.md`, and live MCP tool-name parity in `skills/vibe-slayer/scripts/self-test.js`.

### Security & Fixed
- **Hardened `audit-ux` & Secret Scanning (`crates/vs-server/src/ux_audit.rs`, `crates/vs-mcp/src/ops/scan.rs`):** Eliminated relative `../../` host-path existence probing by lexically validating local HTML asset paths inside the site root before touching disk, failed closed on dangling symlinks (`SEC_SYMLINK_ESCAPE`), bounded `audit-ux` total bytes/directories/entries/findings with O(N) line tracking, tightened secret-scanner token boundaries to prevent identifier false positives (`highp_shader`, `weighs_kg`, `sk_live_REPLACE_ME`), and skipped NUL-containing binary files via a 4 KiB stack pre-probe.

## [2.8.0] - 2026-12-20

### Added
- **ECDH P-256 Wrapped `client-sealed` Mode (`vibeslayer-policy-kit`):** Replaced plaintext `leaseKey` delivery on `client-sealed` actions with fail-closed ephemeral P-256 ECDH + HKDF-SHA256 transcript-bound wrapping (`clientPubB64` required with pre-auth curve validation and percent-encoded AAD), plus `unsealClientSealedEnvelope` (Node.js) and `unsealClientSealedEnvelopeWebCrypto` (browser `SubtleCrypto`) helpers.
- **`serve-3d` & `trace-3d` Forensic Audit Log (`--audit-log`):** Added append-only, TOCTOU-safe `0600` (no-symlink/no-hardlink) JSONL `--audit-log` persistence on `serve-3d` (including turntable endpoints) and bounded 16 KiB/line subject lookup on `trace-3d --audit-log`.
- **`.vsweb v2` Public SEO Metadata & Asset Opt-Ins, HTTP `304`, and Loader Polish (`crates/vs-cli`, `crates/vs-server/src/web/`):** Added fail-closed opt-in `--public-meta` (HTML5 raw-text/comment-safe allowlisted OG/Twitter/SEO `<head>` extractor) and `--public-assets` (MIME, 8 MiB/file, 32 MiB/total, 64-file, and `default-src 'none'; sandbox` CSP guards), `--include-sourcemaps` (excluding `*.map` by default), RFC 9110 `If-None-Match` `304 Not Modified` with VeilBreak parity, pre-derived per-asset lease key caching, multi-page route resolution, dark-mode class preservation, concurrent CSS/media decode, and `<noscript>` + CSP-safe error/retry UI (`vs-lease-error`).
- **Cross-Platform Keygen, Distroless Health Probes, SARIF 2.1.0 & `.vsweb` `SHELL_CSP` Readiness (`crates/vs-cli`, `crates/vs-server/src/ux_audit.rs`):**
  - Added `vibe-slayer keygen -o <PATH>` (`create_new`, `0600`, stack-zeroized `Zeroizing<[u8; 65]>`).
  - Added `vibe-slayer doctor` (`--probe <HOST:PORT>` zero-dep loopback raw-TCP `/healthz` probe with HTTP/1.1 `Content-Length` + `chunked` framing and per-read deadlines, plus no-symlink/no-FIFO `--key-file`, `--bundle`, and `--check-veilbreak-env` checks) and wired distroless `HEALTHCHECK` into `Dockerfile`, `packaging/Dockerfile.oci`, and `docker-compose.yml`.
  - Added deterministic OASIS SARIF 2.1.0 output (`--format sarif`) and explicit plain-text output (`--format text`) on `scan` and `audit-ux`, plus four `.vsweb` `SHELL_CSP` readiness rules (`VSWEB_CSP_INLINE_EVENT_HANDLER`, `VSWEB_CSP_EXTERNAL_SUBRESOURCE`, `VSWEB_CSP_EXTERNAL_CONNECT`, `VSWEB_CSP_DYNAMIC_EVAL`).
- **Ed25519 Signed Auto-Protect Manifests (`vibeslayer-suite/src/auto/`):** Added canonical Ed25519 signing (`VS_MANIFEST_V1|`) for `vibeslayer.manifest.json`, rejecting `__proto__` pollution, non-Ed25519 keys, rogue `.vibeslayer/keys.json` files, symlinked manifests, and POSIX hardlink spoofing.
- **OIDC Trusted Publishing, Reproducible Releases & Step Summary Ledger (`.github/workflows/release.yml`):** Added Node 24 OIDC `publish-npm` (`--provenance`, monorepo `repository.directory`), upgraded `publish-crates` to post-toolchain fail-closed `rust-lang/crates-io-auth-action` OIDC + `rust-cache` + crates.io metadata/MSRV (`1.88` workspace, `1.85` WASM), added `--remap-path-prefix` + `SOURCE_DATE_EPOCH` deterministic Linux/macOS/Windows release archives, aligned `Dockerfile` on `rust:1-alpine3.22`, and added a `$GITHUB_STEP_SUMMARY` channel ledger.
- **CLI Ergonomics, Reproducible Benchmarks, Systemd Hardening, OSS Baseline & Composite Action:** Added `terminal_size` TTY width detection, grouped `--help`, structured `--json` stderr errors with 6-way oracle-safe vault hints, `benchmarks/run-vault-bench.js` (refreshing `benchmarks/results.json`), hardened fail-closed `packaging/systemd/vibe-slayer@.service`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, SHA-pinned OpenSSF `scorecard.yml`, runnable `examples/`, and SHA-256-verified composite `action.yml`.

### Fixed
- **`serve-3d` Default Forensic Audit Logging & Viewer Hardening:** Fixed default `EnvFilter` to `"warn,vs_server::audit=info"` so `buyer_id_hex <-> sub` attribution logs are emitted by default; validated 12-byte glTF v2 headers upfront before writing `--key-out`; fixed `<vs-3d-viewer>` mobile `touch-action: none`, pinch-zoom, `pointercancel`/`lostpointercapture`, `canvas:focus-visible`, `ResizeObserver` DPR sizing, `r`/double-click reset, `vs-error`, and `disconnectedCallback`.
- **`.vsweb` Complete Font & Media MIME Coverage:** Added missing MIME types (`woff2`, `woff`, `ttf`, `otf`, `avif`, `webp`, `mp4`, `webm`, `mp3`, `ogg`, `wasm`, `webmanifest`, etc.) to `website` bundling.
- **Auto-Protect `>2 GiB` Streaming & Registry Concurrency (`vibeslayer-suite/src/auto/`):** Replaced whole-file reads and `/tmp` plaintext staging with 64 KiB header peeking, `openRegularFileNoFollow`, zero-allocation magic scanning, direct streaming into `vibe-slayer vault seal`, batched atomic `keys.json` flushes behind an `O_CREAT|O_EXCL` `O_NOFOLLOW` lockfile, `O(N)` preloaded directory verify/unseal, fail-closed SHA-256 `copy-public` restore, and `vs demo` clean `outDir` isolation.
- **`vs-nl` & Skill Documentation Accuracy:** Updated `vs-nl` to emit `vibe-slayer` (not `./vibe-slayer`), include `--key-out` on `website`/`serve-3d`, and support `keygen`/`doctor` intents; corrected `skills/vibe-slayer/` to accurately describe WebCrypto `SubtleCrypto` for `.vsweb v2` (separate from standalone `crates/vs-web-wasm`).

## [2.7.0] - 2026-12-20

### Changed
- **Unified Workspace Layout (`crates/vs-cli`):** Relocated `vibeslayer-native-core/rust_core` to `crates/vs-cli` while preserving `package.name = "vibeslayer-core"`, `[lib] name = "vibeslayer_core"`, `[[bin]] name = "vibe-slayer"`, and `cargo-binstall` metadata for 100% backward compatibility. Updated `Cargo.toml`, `Dockerfile`, `vibeslayer-native-core/Makefile` (including nested `crates/*/src/*/*.rs` rebuild tracking), `.gitleaks.toml` (retaining historical paths alongside `crates/vs-cli/src/lib.rs`), and `.coderabbit.yaml`.
- **Modular Sealed Web Runtime (`crates/vs-server/src/web/`):** Decomposed the 2,020-line monolithic `crates/vs-server/src/web.rs` into focused `#![forbid(unsafe_code)]` modules (`mod.rs`, `handlers.rs`, `loader.rs`, `tests.rs`) with unchanged public exports, security headers, and `.vsweb v2` session semantics.
- **Modular Auto-Protect Suite (`vibeslayer-suite/src/auto/`):** Decomposed the 3,169-line `vibeslayer-suite/src/auto.js` into focused zero-dependency modules (`vspk3.js`, `registry.js`, `scanner.js`, `runtime.js`, `verify.js`, `protect.js`, `demo.js`) behind a 47-line `auto.js` facade preserving all public exports and `.d.ts` contracts.
- **Single-Provider GitHub Actions CI Consolidation:** Removed redundant `.circleci/config.yml` and updated `scripts/ci-contracts.test.js`, `.coderabbit.yaml`, `.dockerignore`, and `renovate.json`, keeping all GitHub Actions CI, security, cross-platform (`ubuntu-latest`, `windows-2025`, `macos-15`), ASan/UBSan, WASM, and multi-channel release workflows intact.
- **Docker Compose Default Versions:** Updated `docker-compose.yml` defaults to `VIBESLAYER_VERSION:-v2.7.0` and `VEILBREAK_VERSION:-v2.5.1`.

### Fixed
- **Reverse-Proxied VeilBreak Lease `Origin` Handling & Async Guard Lock (`crates/vs-server/src/web/`):** Added verified `VeilBreakVerified` request marker and trusted-proxy `X-Forwarded-Host` support so `POST /__vibeslayer/lease` behind VeilBreak (`docker-compose.yml`) accepts browser-enforced `Sec-Fetch-Site: same-origin` requests while rejecting `cross-site`, `same-site` sibling origins, `Origin: null`, and HTTP downgrades; migrated `WebServerState::guard_state` to `tokio::sync::Mutex`.
- **Sealed Web Loader Script Fidelity (`crates/vs-server/src/web/loader.rs`):** Preserved classic script execution order (`async = false` when absent), kept non-executable `<script type="application/json|ld+json|importmap">` data blocks inline, scanned dynamic `import()` inside template literal `${...}` expressions in strict `O(N)` time, and retained single-use bearer tokens on transient `500` responses.
- **Auto-Protect Vault & Manifest Fail-Closed Hardening (`vibeslayer-suite/src/auto/`):** Refused to overwrite corrupt existing `keys.json` vaults (`INVALID_VAULT_FILE`), ensured `.gitignore` entries always start on a fresh newline, and hardened `verifyTarget` directory checks to reject tampered `copy-public` manifest entries against vault records and SHA-256 digests.

## [2.6.0] - 2026-12-20

### Added
- **Cryptographic VeilBreak Upstream Handoff (`VB_VERIFIED_V1` / `X-VeilBreak-Verified`):**
  - Added pre-expanded constant-time HMAC-SHA256 verification (`vs_crypto::HmacKey::verify_parts`, `crates/vs-server/src/lib.rs`, `web.rs`, `--require-veilbreak-key` / `VS_VEILBREAK_KEY` on `serve` & `serve-3d`, `>= 32` UTF-8 bytes, `<= 30s` skew, duplicate-header rejection, zeroized key storage) gating sensitive lease/asset/3D API routes while allowing initial browser bootstrap shells, `/healthz`, and CORS `OPTIONS` preflights.
  - Added `verifyVeilBreakHandoff` and pre-body `veilbreakKey` enforcement (with CORS `OPTIONS` exemption and deprecation note for standalone `antiStealth`) in `vibeslayer-policy-kit`.
  - Added hardened root `docker-compose.yml` pairing `veilbreak` + `vibe-slayer` over an internal Docker network with `VEILBREAK_UPSTREAM_SIGN_KEY` / `VS_VEILBREAK_KEY`.
- **Standalone Native Binary Resolution & Streaming File Delegation (`vibeslayer-suite/src/auto.js`):**
  - Updated `ensureNativeBinary()` with fail-closed `VIBESLAYER_BIN` override and absolute-only `PATH` resolution (restricting Windows candidates to directly spawnable `.exe` binaries).
  - Added native-first streaming `sealVspk3V2File` / `unsealVspk3V2File` (`--key-stdin`, `nativeCliBin` override), atomic verify-before-rename `unsealTarget`, and 64 KiB streaming `sha256File` / entropy calculation.
- **Security Testing & Fuzzing Coverage:**
  - Added deterministic zero-dependency untrusted-input fuzz suites (`crates/{vs-vault,vs-3d,vs-server}/tests/fuzz_invariants.rs`), cross-OS Cargo CLI E2E integration tests (`vibeslayer-native-core/rust_core/tests/cli_e2e.rs`), C99 SDK + Rust FFI ASan/UBSan CI sanitizer checks, `cargo fmt --check`, and Trivy `HIGH,CRITICAL` SARIF + zero-dep JS supply-chain gates.
  - Added `crates/vs-web-wasm/README.md` documenting standalone browser WebAssembly vault usage and deduplicated `docs/threat-model-and-benchmarks.md` vs `docs/vision-and-benchmarks.md`.

### Changed
- **Thin Modular Rust CLI Facade:** Decomposed `vibeslayer-native-core/rust_core/src/main.rs` (`2,577 -> 294` lines) into focused `#![forbid(unsafe_code)]` modules under `src/commands/{mod,vault,web,stream3d,security}.rs` with byte-identical `--help` output across all subcommands.

### Fixed
- **Untrusted GLB Parser Hardening (`crates/vs-3d/src/lib.rs`):** Fixed 6 uncaught panic vectors in `Scene3D::from_glb_bytes` via upstream `gltf 1.4.1` (out-of-bounds primitive attribute accessors, empty/missing-MIME images, invalid `indices`/`TEXCOORD_0` component types, undersized `byteStride`, and zero-count/overflowing accessor & sparse spans).

## [2.5.0] - 2026-12-15

### Added
- **Cross-Platform Binary & Encrypted `.text` W^X Protection (Linux ELF64, Windows PE32+ x64, macOS Mach-O 64-bit ARM64/x86_64):**
  - Added unified cross-platform APIs in `vibeslayer-suite/native` (`buildProtectedBinary`, `protectBinary`, `auditProtectedBinary`, `inspectRunnableBinary`) plus platform-specific modules (`buildProtectedPe`, `protectPeBinary`, `auditProtectedPe`, `inspectRunnablePe64`, `buildProtectedMachO`, `protectMachOBinary`, `auditProtectedMachO`, `inspectRunnableMachO64`) and CLI commands (`vs audit-bin`, `--native-bin`), sharing the exact four hardening presets (`standard`, `hardened`, `paranoid`, `fortress`) and 15 granular overrides across all three OSes.
  - **Windows PE32+ x64 (`vs_win_guards.h`, `vs_win_native_template.c`, `vs_win_loader_template.c`, `native-pe.js`):**
    - Pre-`main` TLS callback (`.CRT$XLB`, fail-closed if stripped) + `SetProcessMitigationPolicy` (`ProcessExtensionPointDisablePolicy` + `ProcessImageLoadPolicy`) + `GetEnvironmentStringsW` hostile env scan + `PEB->Ldr` strict System32 DLL allowlist + own-IAT pointer range validation.
    - Fail-closed anti-debug (`PEB->BeingDebugged`/`NtGlobalFlag`, `NtQueryInformationProcess` `DebugPort`/`DebugFlags`/`DebugObjectHandle` `STATUS_PORT_NOT_SET`, `NtSetInformationThread(ThreadHideFromDebugger)`, `DR0..DR3`) and anti-instrumentation (`VirtualQuery` RWX/WCX scan, `ntdll` syscall stub `4C 8B D1 B8` check, PEB module marker scan).
    - ASLR & `/GUARD:CF`-compatible live PE64 self-hashing covering immutable PE headers, `.reloc` table, `.text`, and `.rdata` (excluding `.reloc` slots, walked `FirstThunk` IAT arrays, DelayImport, and LoadConfig CFG/XFG pointer slots), plus W^X encrypted PIC `.text` execution (`VirtualAlloc` -> `VirtualProtect(RX)` -> `FlushInstructionCache` -> `SetProcessValidCallTargets` -> wipe) and sealed PE64 `.exe` loader (owner-SID DACL private staging under `GetTempPath2W`, scrubbed UTF-16 `CreateProcessW` environment, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object + Ctrl+C cleanup, Rich/Debug metadata stripping, and static `libssp` linkage).
  - **macOS Mach-O 64-bit ARM64 & x86_64 (`vs_macos_guards.h`, `vs_macos_native_template.c`, `vs_macos_loader_template.c`, `native-macho.js`):**
    - `__RESTRICT,__restrict` segment + early constructor (`RLIMIT_CORE=0`, `_NSGetEnviron` `DYLD_*`/`Malloc*` scan, `sysctl` `P_TRACED`, `PT_DENY_ATTACH`) + `_dyld_image_count` strict OS/Cryptex allowlist + task & thread Mach breakpoint exception port checks + submap-aware `mach_vm_region_recurse` leaf RWX scan.
    - `codesign`-invariant live self-hashing across `__TEXT` (`__text`, `__stubs`, `__stub_helper`, `__init_offsets`, `__const`, `__cstring`) plus `LC_MAIN.entryoff`, `__RESTRICT,__restrict`, `LC_LOAD_DYLIB` paths, and `LC_DYLD_CHAINED_FIXUPS` / `LC_DYLD_INFO_ONLY` bind tables.
    - Apple Silicon hardware APRR W^X encrypted PIC `.text` execution (`MAP_JIT` + Hardened Runtime `codesign --options runtime --entitlements` `com.apple.security.cs.allow-jit` + `pthread_jit_write_protect_np` before `sys_icache_invalidate`), plus sealed Mach-O loader embedding ciphertext inside a per-build randomized `__DATA,<sec>` section (zero trailing bytes after `__LINKEDIT`), staging via `fstat`-verified `0700` `openat(O_NOFOLLOW)` with immediate post-`posix_spawn` unlink and scrubbed child env.
  - **Zero-Allocation Streaming `vs_sha256_iovec` (`crates/vs-crypto`, `crates/vs-ffi`):** Added `vs_crypto::Sha256Stream` and upgraded `vs_sha256_iovec` to stream directly into `ring::digest::Context` with zero heap allocation and up to `65536` scatter-gather slices.
  - **Live Cross-Platform CI Coverage (`.github/workflows/ci.yml`, `vibeslayer-suite/test/cross-platform-binary.test.js`):** Added native cross-platform binary protection, tamper-rejection, and CLI test execution on `ubuntu-latest`, `windows-2025` (MSVC `/GUARD:CF`), and `macos-15` (Apple Silicon ARM64 `MAP_JIT`).

## [2.4.0] - 2026-12-15

### Added
- **Hardened Linux ELF64 Binary & `.text` Protection (`vibeslayer-suite/native`, `cli/vs.js`, `crates/vs-ffi`, `crates/vs-crypto`):**
  - Added zero-allocation in-place ChaCha20-Poly1305 AEAD open (`vs_crypto::aead_open_in_place` + C ABI `vs_chacha20_poly1305_open_in_place`) so native loaders decrypt directly inside anonymous mappings hardened with best-effort `mlock`, `MADV_DONTDUMP`, and `MADV_WIPEONFORK` with zero intermediate heap copies.
  - Added encrypted relocation-free PIC `.text` kernel execution in `buildProtectedElf()` (`vs_protected_kernel.c` or custom `kernelSource`): `.text` machine code is AEAD-encrypted on disk with `code_entry_offset` cryptographically bound in HKDF + Poly1305 AAD, and executed strictly under W^X (`RW` -> `RX` -> execute -> `RW` -> zeroize -> `munmap`).
  - Added full ELF64 binary protector `protectElfBinary()` (`vs_elf_loader_template.c` + CLI `--native-elf`): validates runnable host-architecture ELF64 executables (rejecting mismatched `e_machine` and `$ORIGIN`-relative `DT_RPATH`/`DT_RUNPATH`), encrypts 100% of the binary on disk, and executes with no plaintext executable file on disk via an execute-only sealed anonymous `memfd` (`MFD_EXEC` fallback + `fchmod(mfd, 0100)` enforcing `PR_SET_DUMPABLE=0` across `execveat` under `fs.suid_dumpable=0` + `F_ADD_SEALS`, plus `--vs-verify-only` positive verification mode).
  - Added four configurable native hardening profiles (`NATIVE_HARDENING_PROFILES`: `standard`, `hardened`, `paranoid`, `fortress`) plus 15 granular override parameters (`resolveNativeHardening`) and matching CLI flags (`--level`, `--native-elf`, `--encrypt-text`, `--anti-debug`, `--anti-preload`, `--anti-frida`, `--timing-guard`, `--timing-budget-ms`, `--strip-sections`, `--stdin-only`, `--direct-syscalls`).
  - Added `.preinit_array` early lockdown + fail-closed `/proc/self/environ` scanning (terminates hostile `LD_PRELOAD`/`LD_AUDIT`/`GLIBC_TUNABLES` before library constructors execute), `/proc/self/maps` strict runtime DSO allowlist + `/proc/self/exe` anti-`ld.so --preload` guard, `PT_DYNAMIC`/`DT_INIT_ARRAY` ownership verification, raw Linux LP64 `x86_64`/`aarch64` inline-assembly syscalls (`vs_syscall.h`), cryptographic guard-interlock folding per-build randomized tokens into HKDF-SHA256, per-string randomized XOR stack-string obfuscation, `panic=abort` + `-C force-unwind-tables=no` + `-Wl,--no-eh-frame-hdr` + in-place `.eh_frame` unwind-table zeroing (preserving `PT_GNU_RELRO`), path-prefix remapping across Rust/C builds, `fortress` sectionless ELF64 (`e_shnum=0`, `0` `PT_GNU_EH_FRAME` ranges), and deterministic `auditProtectedElf()` / `vs audit-elf` auditor.

### Security & Fixes
- Redacted raw 256-bit `leaseKeyHex` from `protectTarget` / `vs --json` stdout output, closed `native-elf` TOCTOU via `0700` private execution staging + `--vs-lease-fd 3` pipe handoff, sanitized spawned environments in `desktop.js` and `mobile.js`, hardened `vs_desktop_enclave.c` / `vs_mobile_jni.c` / `vs_mobile_runner.c`, and fixed malformed ELF64 `PT_NOTE` / `SHN_XINDEX` bounds handling in `auditProtectedElf()`.

## [2.3.0] - 2026-12-15

### Added
- Expanded `vibeslayer-suite/src/client/web-client.js` browser attestation from 6 bits (`0..63`) to **12 bits (`STEALTH_FLAG_MASK = 0xfff`, `0..4095`)** while keeping `VS_ATTEST_V1` wire compatibility:
  - Added `CROSS_ENGINE_IDENTITY_LIE`, `UA_DATA_CONTRADICTION`, `MEDIA_GEOMETRY_CONTRADICTION`, `RUNTIME_INJECTION_LEAK`, `HARDWARE_SPEC_LIE`, and `WORKER_REALM_CONTRADICTION` (comparing Worker UA, platform, CPU cores, `deviceMemory`, language, timezone, `userAgentData.platform`, JS stack dialect, and `webdriver`).
  - Added server-side RFC 8941 `Sec-CH-UA-Platform` parsing, `Sec-CH-UA` vs. `User-Agent` Chromium major version coherence (`SEC_CH_UA_VERSION_LIE`), word-bounded stealth/AI-crawler UA matching (`STEALTH_AUTOMATION_UA_RE`), `x-steel-browser-` header detection, and Android Desktop-Site / iPadOS Desktop-Mode / FreeBSD / unfolded foldable / `; wv` WebView 0-FP handling.
  - Added `WeakMap`-keyed per-document static hardware probe caching so concurrent `createBrowserEphemeralSession()` and `unsealVspkClient()` calls execute WebGL, Audio, Worker, DOMRect, and OS font probes once per tab while always checking live `navigator.webdriver`, `Error.prepareStackTrace`, and fresh ticket-bound SHA-256 attestation digests.

### Changed
- Captured core JS/DOM intrinsics in `web-client.js`, switched `Error.stack` detection to linear-time 3-state matching (`MetaMask`/SES/`Error.stackTraceLimit = 0` safe), added Trusted Types Worker skip, WebGL `WEBGL_lose_context` cleanup, parallel `OfflineAudioContext` execution, early OS font loop exit, and Brave plain-HTTP LAN / Intel Mac NVIDIA / Android Shield Tegra 0-FP exemptions.

## [2.2.0] - 2026-12-14

### Added
- Zero-dependency, `#![forbid(unsafe_code)]` interactive terminal UI (`ui.rs`) across all `vibe-slayer` CLI commands (`demo`, `vault seal/unseal/inspect`, `website`, `serve`, `serve-3d`, `trace-3d`, `token mint/verify`, `scan`, `audit-ux`, `explain`, `ask`, `version`, and legacy `pack`/`unseal`/`pack-v3`/`unseal-v3`): brief cipher-decrypt header, live Braille spinners, bouncing comet pulse bars, 8-stop truecolor cobalt-to-emerald streaming progress bars with real-time `MiB/s`/`GiB/s` throughput, and aligned summary cards calibrated for both dark and light terminals.
- Global `--json` and `--no-anim` CLI flags (`VIBESLAYER_NO_ANIM=1`, `NO_COLOR=1`, `TERM=dumb`, and `LC_ALL=C` ASCII fallback), keeping piped stdout and non-TTY/CI output 100% pure JSON with zero ANSI overhead.
- Additive, backward-compatible progress hooks: `WebBundle::seal_files_with_progress`, `audit_site_ux_with_progress`, and `scan::scan_path_with_progress`.
- One-line SHA-256-verified Linux, macOS, and Windows install commands alongside source build instructions in `README.md`.

## [2.1.7] - 2026-12-11

### Changed
- Added concise `AI Agent Skill` one-command install section (`npx skills add HusX99/vibe-slayer` + `skills.sh` registry link) to `README.md`.
- Added `agentskills.io` `compatibility` metadata to `skills/vibe-slayer/SKILL.md` and automated Agent Skill contract assertions to `scripts/ci-contracts.test.js`.

## [2.1.6] - 2026-12-11

### Changed
- Parallelized Ubuntu CI into three concurrent jobs (`Linux Polyglot Suite`, `WASM & Feature-Split Suite`, and `Node.js, TypeScript & Skill Suite`) with `CARGO_PROFILE_DEV_DEBUG: line-tables-only`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS: "16"`, and cached `~/.npm` downloads.
- Merged `vibeslayer-native-core/Makefile` CLI + `vs-ffi` builds into a single `cargo build --locked --release -p vibeslayer-core -p vs-ffi` pass and parallelized all three `tsc` suites inside `scripts/ci-typecheck.sh` with `--prefer-offline`.
- Accelerated release and CircleCI verification without reducing coverage or security: upgraded GitHub Actions to Node 24 native pinned releases, parallelized Debian 13 / Fedora 42 / Alpine 3.21 release container smoke tests, shared the Trivy DB cache (`skip-setup-trivy` + `cache: 'false'` on the second OCI arch scan), enabled thin-LTO (`codegen-units=16`) for CircleCI packaging smoke builds (keeping full LTO on shipped GitHub Release binaries), and trimmed redundant apt/dnf metadata overhead.
- Added automated CI/CD, Makefile, TypeScript script, and SemVer lockstep contract regression tests (`scripts/ci-contracts.test.js`).

## [2.1.5] - 2026-12-10

### Changed
- Eliminated CI/CD duplication and bottlenecks between GitHub Actions and CircleCI: GitHub Actions owns cross-platform Linux, Windows (`windows-2025`), and macOS ARM64 (`macos-15`) test suites with `Swatinem/rust-cache`, `concurrency` guards, and shared `scripts/ci-typecheck.sh`, while CircleCI runs parallel Docker-executor static musl packaging (`rust:1-alpine3.22`) and baseline glibc `vs-ffi` builds (`rust:1-slim-bookworm`) with `rustc`-keyed caches and 5-distro verification.
- Upgraded `macos-check` to execute the full Rust workspace test suite (`cargo test --locked --workspace` with `ulimit -n 4096`), CLI smoke tests, and `vs-ffi` C99 dylib verification on Apple Silicon.
- Hardened release and security workflows: added 5-second `preflight` SemVer lockstep guard, gated `publish-oci` on `release`, added prerelease guards on stable registry jobs, pinned 100% of GitHub Actions to commit SHAs, switched `security.yml` to a single-pass Trivy FS SARIF CRITICAL gate (`vuln,secret,misconfig`) and full-history Gitleaks fallback, pinned Arch AUR Ed25519 host key, and replaced transitive WinGet publishing with SHA-256-verified Komac v2.17.2.

## [2.1.4] - 2026-12-10

### Changed
- Added website link (`https://vibeslayer.temperature0.org`) to the `README.md` header navigation.

## [2.1.3] - 2026-12-10

### Changed
- Removed decorative ordinal numbers from `README.md` flow and architecture diagrams (`assets/vibeslayer-flow-{light,dark}.svg`, `assets/vibeslayer-arch-{light,dark}.svg`).
- Cleaned up `.gitignore` to retain only project build and runtime ignore patterns.

## [2.1.2] - 2026-12-10

### Changed
- Replaced the clipped Mermaid "How it works" diagram in `README.md` with clean, theme-aware (`<picture>` light/dark) vector flowcharts (`assets/vibeslayer-flow-{light,dark}.svg`).
- Redesigned the architecture diagram (`assets/vibeslayer-arch-{light,dark}.svg`) into a light, plain-English 3-zone trust-boundary diagram with native light and dark themes and accessible SVG `<title>`/`aria-label` metadata.

## [2.1.1] - 2026-12-10

### Changed
- Updated packaging maintainer metadata (`packaging/nfpm.yaml`, `packaging/aur/PKGBUILD`) to `HusX <95679389+HusX99@users.noreply.github.com>`.

## [2.1.0] - 2026-12-10

### Added
- **Single-source-of-truth `vs-ffi` crate (`crates/vs-ffi`):** Exports audited `ring`-backed `vs-vault` and `vs-crypto` routines over a hardened C ABI (`libvibeslayer.so`, `libvibeslayer.a`, `libvibeslayer.dylib`, `vibeslayer.dll`), including 64-bit streaming `VSPK3 v2` file & callback seal/unseal (`AES-256-GCM` & `ChaCha20-Poly1305`), length-bearing metadata variants (`*_bytes`), and `ring` SHA-256/HKDF/ChaCha20-Poly1305 primitives.
- **`audit-ux` CLI subcommand & VibeSlayer AI Skill (`skills/vibe-slayer`):** Checks silent human UX, cross-page session continuity, tablet/mobile hero WCAG contrast, and social in-app browser compatibility, paired with a deterministic advisor skill and self-test suite.

### Changed
- **Eliminated duplicated hand-rolled cryptography across C, Go, and WebAssembly:**
  - Deleted custom C99 cryptography (`vibeslayer-native-core/sdk_c/vibeslayer.c` and `vibeslayer-suite/native_src/vs_crypto_core.h`); all C, desktop enclave, mobile JNI, and native ELF kits now link directly to Rust `vs-ffi` (`ring`).
  - Migrated the Go SDK (`vibeslayer-native-core/sdk_go/`) to delegate all `VSPK2`, `VSPK3 v1`, `VSPK3 v2` STREAM, and AEAD operations to `vs-ffi` (`libvibeslayer.a`) via `cgo` with panic-safe callback bridges.
  - Replaced custom lookup-table AES-256-GCM in `crates/vs-web-wasm` with audited constant-time RustCrypto `aes-gcm` + unified `zeroize` feature clearing (`aes`, `ctr`, `ghash`, `polyval`, `cipher`).
- Switched repository, manifests, crates, npm packages, and packaging metadata to **Apache License 2.0** (removing non-permissive license allowances from `deny.toml` and bundling `LICENSE` in `vibeslayer-suite` and `vibeslayer-policy-kit`).
- Simplified `README.md` and technical documentation across `docs/`.

### Security
- Hardened `vs-ffi` file I/O (`O_NOFOLLOW | O_NONBLOCK`, regular-file check, Windows `share_mode(0)`, bounded sibling temp files, RAII staging cleanup), variadic `libc::prctl`, aliasing-safe in-place primitive helpers, and pipe-delimiter rejection in `unseal_vspk2`.
- Hardened native desktop enclave (`_IONBF` stdin, immediate `secret_page` wipe/unmap before IPC loop, strict `strtol` parsing), mobile JNI (`-Wl,--exclude-libs,ALL` reducing exported symbols to 2 JNI entrypoints), and removed forged Intel CET linker flags (`-z,ibt,-z,shstk`) on non-CET Rust archives.
- Added deterministic fuzz and invariant tests across Rust crates, `vibeslayer-suite`, and `vibeslayer-policy-kit`.

## [2.0.0] - 2026-12-09

### Added
- Pure-Rust, zero-dependency `vs-web-wasm` WebAssembly AES-256-GCM vault crate (`crates/vs-web-wasm`) compiling cleanly to `wasm32-unknown-unknown` with private linear-memory key slots and one-shot slot burning.
- Modular Rust workspace architecture (`vs-crypto`, `vs-vault`, `vs-watermark`, `vs-3d`, `vs-server`, `vs-nl`, `vibeslayer-core`) with `#![forbid(unsafe_code)]` across workspace crates and wire-compatible C99, Go, and Node.js (`vibeslayer-suite`, `vibeslayer-policy-kit`) SDKs.
- Static musl, multi-architecture Linux packages (`.deb`, `.rpm`, `.apk`), OCI container image, SBOM, SLSA provenance, Cosign signing, Trivy/Gitleaks/cargo-deny security pipelines, and CI/CD matrix verification across Ubuntu, Debian 13, Fedora 42, Rocky 9, Alpine 3.21, Windows MSVC, and macOS ARM64.
- Official light and dark VibeSlayer knight SVG brand assets.

### Security
- Added RAII `Drop` zeroization (`ZeroizeKey`, `ZeroizeRoundKeys`, `AssetSlot`), permanent post-seal vault lockout, malformed-input buffer wiping, null-AAD guards, and burn-only-on-authentication in `vs-web-wasm`.
- Added strict `?v=` asset version validation (`409 Conflict`, non-cacheable on mismatch), `try/finally` secret buffer zeroization, ref-counted lease eviction retirement, and mid-flight seal guards in `vs-server`.
- Updated `serde_json` lockfile pin (`1.0.157`) for clean security scanning.

### Changed
- Standardized all workspace crates, `vs-web-wasm`, `vibeslayer-suite`, and `vibeslayer-policy-kit` to strict lockstep `2.0.0` (`MAJOR.MINOR.PATCH`, no pre-release suffix).

## [1.0.0-beta.3] - 2026-11-24

### Added
- Initial public multi-surface runtime protection release for web bundles, AI model vaults, 3D showrooms, APIs, and compiled binaries.
