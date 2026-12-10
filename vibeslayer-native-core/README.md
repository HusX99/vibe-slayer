# `vibeslayer-native-core` (`v2.0.0`)

[Back to README](../README.md) | [Native Binaries & SDKs](../docs/native-binaries-and-sdks.md) | [Security Policy](../SECURITY.md)

The native core pairs the standalone **Rust CLI** (`vibe-slayer`) with compatible **Go** and **C99** SDKs for reading and writing encrypted `VSPK3 v2` vaults.

## Build outputs

- `target/release/vibe-slayer` (and `bin/vibe-slayer` via `make`): standalone CLI supporting `demo`, `vault`, `website`, `serve`, `token`, `scan`, `audit-ux`, `serve-3d`, `trace-3d`, `explain`, and `ask`.
- `bin/libvibeslayer.so` (or `.dll`/`.dylib`): C99 shared library for C, C++, and FFI callers.

## SDK support

| SDK | Path | Supported `VSPK3 v2` operations | Crypto backend |
| :--- | :--- | :--- | :--- |
| **Rust** | `crates/vs-vault`, `rust_core/` | Seal, unseal, inspect, random access (`AES-256-GCM` & `ChaCha20-Poly1305`) | `ring` (BoringSSL) |
| **Go** | `sdk_go/vibeslayer.go` | Seal & unseal (`AES-256-GCM`) + legacy `VSPK2`/`VSPK3 v1` | Go stdlib `crypto/*` (v2); in-tree (legacy v1) |
| **C99** | `sdk_c/vibeslayer.c` | Unseal (`ChaCha20-Poly1305`) + legacy `VSPK2`/`VSPK3 v1` | In-tree C99 (`vs_crypto_core.h`) |

## Build and test

```bash
# Cross-platform Rust CLI only
cargo build --locked --release --bin vibe-slayer

# Linux: build Rust CLI + C99 shared library (requires gcc)
make -C vibeslayer-native-core all
./vibeslayer-native-core/bin/test_c_sdk

# Workspace lint and tests
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --release

# Cross-language vault compatibility tests (Rust <-> Go <-> C99)
node --test vibeslayer-native-core/tests/test_v2_polyglot.js
(cd vibeslayer-native-core/sdk_go && go test -v ./...)
```

## License

Apache License 2.0. See [LICENSE](../LICENSE).
