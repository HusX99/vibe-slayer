# `vibeslayer-native-core` (`v2.7.0`)

[Back to README](../README.md) | [Native Binaries & SDKs](../docs/native-binaries-and-sdks.md) | [Security Policy](../SECURITY.md)

The native core pairs the standalone **Rust CLI** (`vibe-slayer`) with compatible **Go** and **C99** SDKs for reading and writing encrypted `VSPK3 v2` vaults.

## Build outputs

- `target/release/vibe-slayer` (and `bin/vibe-slayer` via `make`): standalone CLI supporting `demo`, `vault`, `website`, `serve`, `token`, `scan`, `audit-ux`, `serve-3d`, `trace-3d`, `explain`, and `ask`.
- `bin/libvibeslayer.so` / `bin/libvibeslayer.a` (or `bin/vibeslayer.dll` + `bin/win64/libvibeslayer.a` via `make windows`): single-source Rust `vs-ffi` library for C, C++, and Go `cgo` callers.

## SDK support

| SDK | Path | Supported `VSPK3 v2` operations | Crypto backend |
| :--- | :--- | :--- | :--- |
| **Rust** | `crates/vs-vault`, `crates/vs-cli` | Seal, unseal, inspect, random access (`AES-256-GCM` & `ChaCha20-Poly1305`) | `ring` (BoringSSL) |
| **C ABI (`vs-ffi`)** | `crates/vs-ffi`, `sdk_c/vibeslayer.h` | Seal & unseal (`AES-256-GCM` & `ChaCha20-Poly1305`) + legacy `VSPK2`/`VSPK3 v1` | Single Rust `vs-vault` + `ring` core |
| **Go (`cgo`)** | `sdk_go/vibeslayer.go` | Streaming seal & unseal (`AES-256-GCM`) + legacy `VSPK2`/`VSPK3 v1` | Single Rust `vs-ffi` + `ring` core |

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
(cd vibeslayer-native-core/sdk_go && go test -a -count=1 -v ./...)
```

## License

Apache License 2.0. See [LICENSE](../LICENSE).
