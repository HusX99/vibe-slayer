# Changelog

All notable changes to **VibeSlayer** are documented in this file.
This project adheres to strict `MAJOR.MINOR.PATCH` Semantic Versioning and is licensed under the **MIT License**.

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
