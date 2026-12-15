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
| `vs-web-wasm` | `crates/vs-web-wasm` | Audited constant-time RustCrypto (`aes-gcm`) WebAssembly in-WASM key vault |
| `vibeslayer-native-core` | [`vibeslayer-native-core/`](../vibeslayer-native-core/README.md) | `vibe-slayer` CLI binary plus Go and C99 `VSPK3` SDKs |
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

## 4. Hardened Linux ELF64 Binary & `.text` Protection (`v2.4.0`)

`vibeslayer-suite/native` provides two Linux ELF64 hardening workflows built on the same audited `ring` cryptography (`vs-ffi` `vs_chacha20_poly1305_open_in_place`):

- **`buildProtectedElf()` (Encrypted PIC `.text` Vault):** Compiles a relocation-free PIC kernel (`vs_protected_kernel` or custom `kernelSource`), encrypts both the secret payload and the `.text` machine code on disk with RFC 8439 ChaCha20-Poly1305, and decrypts strictly under W^X (`RW` -> `RX` -> execute -> `RW` -> zeroize -> `munmap`) inside anonymous memory hardened with best-effort `mlock`, `MADV_DONTDUMP`, and `MADV_WIPEONFORK`.
- **`protectElfBinary()` (Full Arbitrary ELF64 Anonymous-RAM Loader):** Encrypts 100% of any self-contained host-architecture Linux ELF64 executable (`.text`, `.rodata`, `.data`, symbols, strings) inside a self-verifying loader that decrypts strictly in-place in RAM (with best-effort `mlock`, `MADV_DONTDUMP`, and `MADV_WIPEONFORK`), writes no plaintext executable file to disk (no `/tmp` staging), applies `fchmod(mfd, 0100)` + `F_ADD_SEALS`, and runs via direct-syscall `execveat(..., AT_EMPTY_PATH)` — causing unprivileged executions under `fs.suid_dumpable=0` (without `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`) to run with `PR_SET_DUMPABLE=0` across `execveat`. *(Notes: plaintext resides in both the anonymous decryption mapping if `mlock` fails and the `memfd` pages — disable swap to prevent swap writes, or encrypt swap to protect swapped contents at rest without preventing writes; `protectElfBinary()` rejects executables with mismatched CPU `e_machine` or `$ORIGIN`-relative `DT_NEEDED`/`DT_RPATH`/`DT_RUNPATH` because anonymous `memfd` `/proc/self/exe` has no application directory, and wrapped executables cannot reopen `/proc/self/exe` for reading because the `memfd` is execute-only `0100`.)*

### Configurable Hardening Levels & Parameters

Choose a preset via `hardening: "standard" | "hardened" | "paranoid" | "fortress"` (CLI `--level <preset>`) or override any individual layer (`encryptText`, `obfuscateStrings`, `bindRodata`, `antiDebug`, `antiPreload`, `antiInstrumentation`, `timingGuard`, `timingBudgetMs`, `requireStdinLease`, `stripMetadata`, `stripUnwindTables`, `stripSectionHeaders`, `zeroCallUsedRegs`, `directSyscalls`, `wipeAfterExec`):

| Preset | Protected `.text` (W^X / memfd) | `.rodata` + `RX` Self-Hash | `.preinit_array` Anti-Preload + DSO Allowlist | Anti-Debug (`TracerPid`) | Anti-Frida / RWX + Timing Guard | Stdin/FD-Only Lease | Sectionless ELF64 (`e_shnum=0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `standard` | Yes | `RX` only | No | No | No | No | No |
| `hardened` *(default)* | Yes | `RX` + `RO` | Yes | Yes | No | No | No |
| `paranoid` | Yes | `RX` + `RO` | Yes | Yes | Yes (`2500 ms`) | Yes | No |
| `fortress` | Yes | `RX` + `RO` | Yes | Yes | Yes (`1000 ms`) | Yes | Yes (`0` sections, `0` `PT_GNU_EH_FRAME`) |

```bash
# Seal a Linux ELF64 executable at fortress level and audit it deterministically
node vibeslayer-suite/cli/vs.js ./my_binary --native-elf --level fortress
node vibeslayer-suite/cli/vs.js audit-elf ./my_binary.sealed.elf --json
node vibeslayer-suite/cli/vs.js run ./my_binary.sealed.elf -- --arg1
```

**Threat model boundary:** Across all presets, static `.text`/payload bytes are encrypted on disk and live `RX` self-hashing prevents byte-patching (`bindRodata` adds read-only segment hashing on `hardened`/`paranoid`/`fortress`). When enabled (`hardened`/`paranoid`/`fortress` or `--anti-preload` / `--anti-debug`), hardening blocks `LD_PRELOAD` (including `unsetenv()` constructors, killed in `.preinit_array` on glibc before library constructors run, with a `constructor(101)` fallback on musl), `ld.so --preload`, `GLIBC_TUNABLES`, and userland `gdb`/`ptrace` attachment; on `paranoid`/`fortress` (or `--anti-frida` / `--timing-guard`), it additionally blocks Frida/RWX injection and single-step timing stalls, folding every active guard cryptographically into HKDF-SHA256. Note that on dynamically linked stubs, `LD_AUDIT` dynamic-linker hooks execute inside `ld.so` prior to `.preinit_array` (though `.preinit_array` still aborts with exit `4` before `main()` or any lease key is read). Once a valid 256-bit lease key is delivered to a machine controlled by a ring-0 kernel debugger, root user (`CAP_SYS_PTRACE`), or hypervisor, local physical memory inspection remains the fundamental limit — keep secrets that must never leave your trust boundary behind server-only actions.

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
