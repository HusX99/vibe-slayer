# Contributing to VibeSlayer

Thank you for helping improve VibeSlayer. Every contribution is licensed under the **Apache License 2.0** (`SPDX-License-Identifier: Apache-2.0`).

## Local development setup

Prerequisites:

- **Rust** `1.88+` (`rustfmt`, `clippy`, and `wasm32-unknown-unknown` target for `crates/vs-web-wasm`)
- **Node.js** `20+` (for `vibeslayer-suite`, `vibeslayer-policy-kit`, AI skill tests, and CI contract checks)
- **Go** `1.23+` and a **C99 compiler** (`gcc` or `clang`) when touching `vibeslayer-native-core` or `crates/vs-ffi`

## Running tests locally

```bash
# Rust workspace formatting, strict clippy, and unit/integration tests
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Pure-Rust WASM vault
cargo fmt --manifest-path crates/vs-web-wasm/Cargo.toml -- --check
cargo test --locked --release --manifest-path crates/vs-web-wasm/Cargo.toml

# JS SDKs, strict TypeScript declarations, skill & CI contract checks
(cd vibeslayer-policy-kit && npm test)
(cd vibeslayer-suite && npm test)
bash scripts/ci-typecheck.sh
node --test scripts/ci-contracts.test.js
node skills/vibe-slayer/scripts/self-test.js
```

## Engineering standards

- Keep `#![forbid(unsafe_code)]` intact across all workspace crates (only `crates/vs-ffi` and `crates/vs-web-wasm` expose FFI/WASM boundaries).
- Keep `vibeslayer-suite` and `vibeslayer-policy-kit` strictly **zero runtime dependencies**.
- Prefer small, focused pull requests with targeted unit and regression tests.
- Never weaken fail-closed security defaults, remove cryptographic authentication checks, or introduce copyleft (`GPL`/`LGPL`/`AGPL`) dependencies.
- Report security vulnerabilities privately per [SECURITY.md](SECURITY.md) rather than opening a public issue.
