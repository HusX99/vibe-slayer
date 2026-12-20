# Streaming File Vaults & Multi-Language SDKs

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [CLI & Configuration](./cli-and-configuration.md) | [Websites & Web Components](./web-and-web-components.md) | [Threat Model](./threat-model-and-benchmarks.md)

VibeSlayer encrypts multi-GB AI model weights (`.safetensors`, `.onnx`, `.gguf`), binaries, and archives into streaming `VSPK3 v2` vaults using a ~134 KiB streaming buffer (~13 MiB total process RAM), with compatible SDKs in **Rust, Go, and C99**, plus companion **Node.js** packages (`vibeslayer-suite` and `vibeslayer-policy-kit`).

## 1. Encrypting and verifying files with `vault`

```bash
VS=./target/release/vibe-slayer

# Create a 32-byte key once (0600 permissions; fails if the file already exists)
(umask 077; set -C; openssl rand -hex 32 > ./vault.key)

# Seal a file using streaming VSPK3 v2 (default cipher: aes-gcm; or --cipher chacha20)
"$VS" vault seal ./weights.safetensors \
  --out ./weights.vsp3 \
  --key-file ./vault.key \
  --domain billing \
  --asset-id model-v1 \
  --context prod

# Verify header and final chunk integrity without writing plaintext
"$VS" vault inspect ./weights.vsp3 \
  --key-file ./vault.key \
  --domain billing \
  --asset-id model-v1 \
  --context prod

# Unseal safely (atomic 0600 temp file staged before rename)
"$VS" vault unseal ./weights.vsp3 \
  --out ./weights.restored.safetensors \
  --key-file ./vault.key \
  --domain billing \
  --asset-id model-v1 \
  --context prod
```

How `VSPK3 v2` works in plain terms:

- Splits any file into 64 KiB authenticated chunks so multi-GB models stream in constant memory.
- Uses `HKDF-SHA256` to bind the encryption key to your `domain`, `asset-id`, and `context` labels.
- Supports `AES-256-GCM` (`--cipher aes-gcm`, Rust + Go + C) and `ChaCha20-Poly1305` (`--cipher chacha20`, Rust + C; Go VSPK3 v2 streaming uses `AES-256-GCM`).
- Leaves no plaintext file headers on disk and rejects any modified byte or mismatched label with a generic authentication error.
- Pass `--v1` (or use `pack-v3` / `unseal-v3`) when you need legacy `VSPK3 v1` compatibility.

## 2. Workspace crates and packages

| Crate or Package | Path | Role |
| :--- | :--- | :--- |
| `vs-crypto` | `crates/vs-crypto` | Authenticated encryption, key derivation (HKDF), session grants, and clearing keys from memory (using `ring`) |
| `vs-vault` | `crates/vs-vault` | Streaming `VSPK3 v2` vault seal, unseal, inspect, and random access |
| `vs-ffi` | `crates/vs-ffi` | Single-source C ABI (`libvibeslayer`) exposing `ring`-backed `vs-vault` and `vs-crypto` to C, Go, and native enclaves |
| `vs-watermark` | `crates/vs-watermark` | Crop- and JPEG-resilient 64-bit forensic image watermarking |
| `vs-3d` | `crates/vs-3d` | Server-side glTF/GLB software 3D renderer |
| `vs-server` | `crates/vs-server` | Async Tokio/Axum `.vsweb` web server and multi-SKU 3D streaming server |
| `vs-nl` | `crates/vs-nl` | Offline plain-English translator (`explain` / `ask`) |
| `vs-web-wasm` | [`crates/vs-web-wasm`](../crates/vs-web-wasm/README.md) | Independent browser WebAssembly (`wasm32-unknown-unknown`) in-WASM AES-256-GCM key vault |
| `vibeslayer-core` | `crates/vs-cli` | Standalone `vibe-slayer` CLI binary and Rust library facade |
| `vibeslayer-native-core` | [`vibeslayer-native-core/`](../vibeslayer-native-core/README.md) | Makefile wrapper, Go and C99 `VSPK3` SDKs, and polyglot interop tests |
| `vibeslayer-suite` | [`vibeslayer-suite/`](../vibeslayer-suite/README.md) | Zero-dependency Node.js toolkit for Web, WASM, 3D, Native Linux, Desktop, Mobile, and 64 KiB random-access `.vsra` AI weights |
| `vibeslayer-policy-kit` | [`vibeslayer-policy-kit/`](../vibeslayer-policy-kit/README.md) | Zero-dependency Node.js policy gateway (`server-only`, `public-preview`, `client-sealed`) |
| `skills/vibe-slayer` | [`skills/vibe-slayer/SKILL.md`](../skills/vibe-slayer/SKILL.md) | Coding-agent skill for choosing and verifying the VibeSlayer stack |

## 3. Native SDK examples

### Rust (`crates/vs-vault`)

```rust
use std::io::Cursor;
use vs_crypto::{AeadAlg, SecretKey32};
use vs_vault::{seal_vspk3_v2_stream, unseal_vspk3_v2_stream};

let mut sealed = Vec::new();
seal_vspk3_v2_stream(
    &master_key,
    AeadAlg::Aes256Gcm,
    "billing",
    "pricing-rules-v1",
    "prod-eu",
    Cursor::new(plaintext),
    &mut sealed,
)?;

let mut opened = Vec::new();
unseal_vspk3_v2_stream(
    &master_key,
    AeadAlg::Aes256Gcm,
    "billing",
    "pricing-rules-v1",
    "prod-eu",
    Cursor::new(&sealed),
    &mut opened,
)?;
```

### Go (`vibeslayer-native-core/sdk_go/vibeslayer.go`)

Backed by the single audited Rust `vs-ffi` (`ring`) library via `cgo`. Stage `libvibeslayer.a` before building Go:

- **Linux:** `make -C vibeslayer-native-core all`
- **macOS:** `cargo build --locked --release -p vs-ffi && mkdir -p vibeslayer-native-core/bin && cp target/release/libvibeslayer.a vibeslayer-native-core/bin/`
- **Windows (MinGW GNU):** `make -C vibeslayer-native-core windows` (stages `vibeslayer-native-core/bin/win64/libvibeslayer.a`)

```go
// Direct streaming seal/unseal
_, err := vibeslayer.SealVspk3V2Stream(
    masterKey32, "billing", "pricing-rules-v1", "prod-eu", inFile, outFile,
)

// Or validate typed action parameters before unsealing
policy := &vibeslayer.Policy{
    Enabled:   true,
    MasterKey: masterKey32,
    Actions: map[string]vibeslayer.ActionRule{
        "billing.load": {
            Domain:  "billing",
            Context: "prod-eu",
            AssetID: "pricing-rules-v1",
            Params: map[string]vibeslayer.ParamRule{
                "seats": {Kind: vibeslayer.ParamInt, Min: 1, Max: 1000},
                "tier":  {Kind: vibeslayer.ParamEnum, Values: []string{"pro", "enterprise"}},
            },
        },
    },
}

_, err = policy.UnsealActionVspk3V2(
    "billing.load",
    map[string]any{"seats": int64(25), "tier": "enterprise"},
    "pricing-rules-v1",
    vaultReader,
    plainWriter,
)
```

### C / C++ (`vibeslayer-native-core/sdk_c/vibeslayer.h`)

The C ABI (`vs-ffi`) supports streaming both `AES-256-GCM` (`VS_ALG_AES256_GCM`) and `ChaCha20-Poly1305` (`VS_ALG_CHACHA20_POLY1305`) via `vs_seal_vspk3_v2_file` / `vs_unseal_vspk3_v2_file`, plus the convenience wrapper `vs_unseal_vspk3_v2_chacha20_file` for ChaCha20 vaults:

```bash
"$VS" vault seal ./weights.safetensors \
  --out ./weights-chacha.vsp3 \
  --key-file ./vault.key \
  --domain billing \
  --asset-id model-v1 \
  --context prod \
  --cipher chacha20
```

Build the shared library on Linux with `make -C vibeslayer-native-core all`, then link against `vibeslayer-native-core/bin/libvibeslayer.so`:

```bash
gcc -O2 my_app.c \
  -Ivibeslayer-native-core/sdk_c \
  -Lvibeslayer-native-core/bin \
  -lvibeslayer \
  -Wl,-rpath,'$ORIGIN/vibeslayer-native-core/bin' \
  -o my_app
```

```c
#include <stdint.h>
#include "vibeslayer.h"

int64_t load_model(const uint8_t master_key[32]) {
    /* Sets PR_SET_DUMPABLE=0 on Linux to harden against core dumps and ptrace */
    vs_harden_process();

    /* Streams VSPK3 v2 ChaCha20-Poly1305 in ~132 KiB buffer RAM (handles multi-GB files) */
    return vs_unseal_vspk3_v2_chacha20_file(
        master_key,
        "billing",
        "model-v1",
        "prod",
        "./weights-chacha.vsp3",
        "./weights.bin"
    );
}
```

Legacy in-memory functions (`vs_unseal_vspk3`, `vs_unseal_vspk2`, `vs_unseal_vspk2_for_asset`) and zero-allocation in-place decryption (`vs_chacha20_poly1305_open_in_place`) are also exported. Every function returns `VS_ERR_AUTH` (`-1`) on any authentication or bounds error.

## 4. Cross-Platform Binary & `.text` Protection (`v2.5.0`)

`vibeslayer-suite/native` provides unified cross-platform hardening across **Linux (ELF64)**, **Windows (PE32+ x64)**, and **macOS (Mach-O 64-bit ARM64 & x86_64)** backed by the same audited `ring` cryptography (`vs-ffi` `vs_chacha20_poly1305_open_in_place` + zero-alloc streaming `vs_sha256_iovec`):

- **`buildProtectedBinary()` (Encrypted PIC `.text` Vault — Zero-Disk on All 3 OSes):** Compiles a relocation-free PIC kernel (`vs_protected_kernel` or custom `kernelSource`), encrypts both the secret payload and `.text` machine code on disk with RFC 8439 ChaCha20-Poly1305, and decrypts strictly under W^X in locked memory:
  - **Linux (`buildProtectedElf`):** `mmap(RW)` -> decrypt -> `mprotect(RX)` -> execute -> `mprotect(RW)` -> zeroize -> `munmap` (best-effort `mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`).
  - **Windows (`buildProtectedPe`):** `VirtualAlloc(RW)` + `VirtualLock` -> decrypt -> `VirtualProtect(RX)` + `FlushInstructionCache` + `SetProcessValidCallTargets` (`/GUARD:CF` CFG-compatible) -> execute -> `VirtualProtect(RW)` -> zeroize -> `VirtualUnlock` -> `VirtualFree`.
  - **macOS (`buildProtectedMachO`):** On Apple Silicon (`arm64`), hardware APRR W^X via `MAP_JIT` (`com.apple.security.cs.allow-jit` + `--options runtime` Hardened Runtime `codesign`) toggling `pthread_jit_write_protect_np(0/1)` before `sys_icache_invalidate`; on Intel (`x86_64`), `mmap(RW)` -> `mprotect(RX)` -> `mprotect(RW)` -> zeroize -> `munmap`.
- **`protectBinary()` (Full Self-Contained Executable Protection):** Encrypts 100% of any self-contained runnable host-architecture ELF64, PE32+ `.exe`, or thin Mach-O 64-bit executable on disk (zero plaintext target code, imports, or strings statically), authenticating live stub integrity + platform guards before execution (plus `--vs-verify-only` strictly in RAM). Because execution launches from an isolated `memfd` or private temp directory, binaries that rely on sibling application-local DLLs or `@executable_path`/`@loader_path` relative dylibs should be statically linked or placed beside their shared libraries rather than wrapped directly:
  - **Linux (`protectElfBinary`):** Zero-disk execute-only `0100` sealed `memfd` + direct-syscall `execveat(..., AT_EMPTY_PATH)` (keeping unprivileged children `PR_SET_DUMPABLE=0` under `fs.suid_dumpable=0`). Rejects `$ORIGIN`-relative `DT_RPATH`/`DT_RUNPATH` and mismatched `e_machine`.
  - **Windows (`protectPeBinary`):** Stages decrypted `.exe` into an owner-SID-only DACL private directory under `GetTempPath2W` (rejecting reparse points), spawns via `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (inheriting only standard streams) + a scrubbed UTF-16 environment (`CREATE_UNICODE_ENVIRONMENT`), binds a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object + `SetConsoleCtrlHandler`, and zero-overwrites + deletes on exit (failing closed if cleanup cannot complete).
  - **macOS (`protectMachOBinary`):** Embeds sealed ciphertext + trailer inside a per-build randomized `__DATA,<sec>` section (zero trailing bytes after `__LINKEDIT` so `codesign --verify --deep --strict` and AMFI pass cleanly), masks `SIGINT`/`SIGTERM`/`SIGHUP` across staging, writes into a `fstat`-verified `0700` directory under `_CS_DARWIN_USER_TEMP_DIR` via `openat(O_NOFOLLOW)`, spawns with `posix_spawn` (restoring the child's signal mask and scrubbing env), and confirms immediate unlink + rmdir right after `posix_spawn` returns `0`.

### Platform Security Matrix & Self-Hashing

| Layer | Linux (ELF64) | Windows (PE32+ x64) | macOS (Mach-O 64-bit) |
| :--- | :--- | :--- | :--- |
| **Pre-`main` Lockdown** | `.preinit_array` (glibc) / `constructor(101)` | Pre-`main` TLS callback (`.CRT$XLB`, fail-closed) + `SetProcessMitigationPolicy` | `__RESTRICT,__restrict` + `constructor` + `RLIMIT_CORE=0` |
| **Live Self-Hash** | `PT_LOAD` `PF_X` + `RO` | Immutable PE headers + `.reloc` + `.text` + `.rdata` (excluding `.reloc` slots, walked `FirstThunk` IATs, CFG/XFG LoadConfig ptrs) | `__TEXT` (`__text`, `__stubs`, `__stub_helper`, `__init_offsets`, `__const`, `__cstring`) + `LC_MAIN` + `__RESTRICT` + `LC_LOAD_DYLIB` + `LC_DYLD_CHAINED_FIXUPS` |
| **Anti-Preload / DLL** | `/proc/self/environ` + `/proc/self/maps` DSO allowlist + `PT_DYNAMIC` check | `GetEnvironmentStringsW` + `PEB->Ldr` System32 allowlist + own-IAT pointer range check | `_NSGetEnviron` (`DYLD_*`/`Malloc*`) + `_dyld_image_count` allowlist |
| **Anti-Debug** | `TracerPid` + `PR_SET_DUMPABLE=0` | `PEB->BeingDebugged`/`NtGlobalFlag` + `NtQueryInformationProcess` (`DebugPort`/`DebugFlags`/`STATUS_PORT_NOT_SET`) + `ThreadHideFromDebugger` + `DR0..DR3` | `sysctl` `P_TRACED` + `PT_DENY_ATTACH` + task & thread `EXC_MASK_BREAKPOINT` port checks |
| **Anti-Instrumentation** | `/proc/self/maps` RWX & Frida/GumJS scan | `VirtualQuery` RWX/WCX scan + `ntdll` syscall stub (`4C 8B D1 B8`) check + PEB module markers | `mach_vm_region_recurse` leaf RWX scan (submap-aware) + Frida/Substrate/Substitute scan |
| **Deterministic Audit** | `auditProtectedElf` / `vs audit-bin` | `auditProtectedPe` / `vs audit-bin` (ASLR, HighEntropyVA, NX, CFG, 0 RWX, 0 Debug/Rich, 0 non-OS DLLs) | `auditProtectedMachO` / `vs audit-bin` (PIE, NX, 0 RWX, `__RESTRICT`, `LC_CODE_SIGNATURE`, 0 local symbols) |

### Configurable Hardening Levels & Parameters

Choose a preset via `hardening: "standard" | "hardened" | "paranoid" | "fortress"` (CLI `--level <preset>`) or override any individual layer (`encryptText`, `obfuscateStrings`, `bindRodata`, `antiDebug`, `antiPreload`, `antiInstrumentation`, `timingGuard`, `timingBudgetMs`, `requireStdinLease`, `stripMetadata`, `stripUnwindTables`, `stripSectionHeaders`, `zeroCallUsedRegs`, `directSyscalls`, `wipeAfterExec`):

| Preset | Protected `.text` (W^X) | `RO` + `RX` Self-Hash | Pre-`main` Anti-Preload + Allowlist | Anti-Debug | Anti-Instrumentation + Timing Guard | Stdin/FD-Only Lease | Metadata / Section Hardening |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `standard` | Yes | `RX` only | No | No | No | No | Minimal |
| `hardened` *(default)* | Yes | `RX` + `RO` | Yes | Yes | No | No | Path remap + metadata strip |
| `paranoid` | Yes | `RX` + `RO` | Yes | Yes | Yes (`2500 ms`) | Yes | Path remap + metadata strip |
| `fortress` | Yes | `RX` + `RO` | Yes | Yes | Yes (`1000 ms`) | Yes | Sectionless ELF64 / 0 Debug+Rich PE64 / Hardened Runtime Mach-O |

```bash
# Seal a native Linux ELF64, Windows PE64 (.exe), or macOS Mach-O64 executable at fortress level
node vibeslayer-suite/cli/vs.js ./my_binary --native-bin --level fortress
node vibeslayer-suite/cli/vs.js audit-bin ./my_binary.sealed.* --json
node vibeslayer-suite/cli/vs.js run ./my_binary.sealed.* -- --arg1
```

**Threat model boundary:** Across all three OSes, static `.text`/payload bytes are encrypted on disk, live self-hashing prevents byte-patching, and every active runtime guard folds cryptographically into HKDF-SHA256. For `protectBinary()`, Linux executes wrapped ELF64 binaries without writing a plaintext file to disk (`memfd`+`execveat`), whereas Windows and macOS kernels require a filesystem path for `CreateProcessW`/`posix_spawn` — VibeSlayer minimizes exposure via owner-only ACLs/modes, reparse-point checks, immediate post-`posix_spawn` unlink (macOS), and Job Object + Ctrl+C zero-overwrite cleanup (Windows). Once a valid 256-bit lease key is delivered to a machine controlled by a ring-0 kernel debugger, root/Administrator, or hypervisor, local memory inspection remains the fundamental limit — keep secrets that must never leave your trust boundary behind server-only actions.

## 5. Build and verification commands

```bash
# Rust workspace lint and tests (safe Rust, zero unsafe)
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --release

# Linux C99 SDK + cross-language polyglot tests (Rust <-> Go <-> C99)
make -C vibeslayer-native-core all
./vibeslayer-native-core/bin/test_c_sdk
node --test vibeslayer-native-core/tests/test_v2_polyglot.js
(cd vibeslayer-native-core/sdk_go && go test -a -count=1 -v ./...)

# Companion Node.js toolkits and AI agent skill self-test
npm test --prefix vibeslayer-suite
npm test --prefix vibeslayer-policy-kit
VS_REQUIRE_NATIVE=1 node skills/vibe-slayer/scripts/self-test.js
```
