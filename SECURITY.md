# Security Policy

[Back to README](README.md)

This page explains how VibeSlayer (`v2.9.0`) handles cryptography, what issues are in scope, and what no client-side defense can stop.

## How cryptography is built

- **Rust core & C ABI (`vs-ffi`):** All 8 core workspace crates (`vs-crypto`, `vs-vault`, `vs-watermark`, `vs-3d`, `vs-server`, `vs-nl`, `vs-mcp`, and the CLI) forbid `unsafe` Rust and use [`ring`](https://github.com/briansmith/ring) (BoringSSL assembly) for encryption, key exchange, hashing, and random numbers. Keys are cleared from memory on drop, and file writes stage to a `0600` temporary file before replacing the destination. A thin C ABI shim crate (`crates/vs-ffi`, building `libvibeslayer`) exposes those same `ring`-backed routines to C/C++, Go (`cgo`), and the native desktop/mobile/ELF reference kits.
- **Node.js and browser WASM:** Node.js packages use Node's built-in OpenSSL and WebCrypto APIs. The standalone browser WebAssembly key vault (`crates/vs-web-wasm`, using minimal `unsafe` for WASM memory allocation) uses constant-time RustCrypto `aes-gcm` with `zeroize` key clearing on drop.
- **Server limits:** The built-in HTTP server (`vs-server`) enforces request body size limits (`16 KiB` JSON, `4 MiB` image uploads), 20-second timeouts, render concurrency limits, image decompression caps (`2048x2048` / `32 MiB`), scoped bearer tokens with replay checks, and trusted-proxy IP ranges (CIDR).

> [!NOTE]
> **Audit status:** While the underlying primitives in Rust (`ring`, RustCrypto `aes-gcm`) and Node.js OpenSSL/WebCrypto are widely audited, VibeSlayer's higher-level file formats (`VSPK3 v2`, `.vsweb v2`, `VSR2`), C ABI shim (`vs-ffi`), Go bindings, WASM vault, and servers have not had a formal third-party security audit. Evaluate this before regulated or high-assurance deployments.

## What is in scope

- Flaws in file vault encryption, chunk ordering, truncation checks, or header verification (`VSPK3 v2`).
- Flaws in `.vsweb v2` web bundles, session key exchange, token verification, or replay checks.
- Authentication, CORS, CSP, path-traversal, header-smuggling, or denial-of-service bugs in `vs-server` or `vibeslayer-policy-kit`.
- Memory-safety bugs in the Rust crates, C99 SDK, or Go SDK.

## Known limits (out of scope)

- **Attacker-controlled browsers or devices:** Any JavaScript or asset decrypted inside a browser that an attacker fully controls can be read from RAM. Keep real secrets and proprietary geometry on your server (`serve-3d` or `vibeslayer-policy-kit` `server-only`).
- **Camera or screen recording:** Server-side 3D streaming prevents mesh and shader extraction because raw 3D data never leaves the server. Invisible watermarks help trace leaked screenshots back to a user, even after cropping, scaling, or JPEG recompression, but no tool can stop someone from photographing a screen.
- **Root access on the host:** Local `0600` key files and memory zeroing cannot defend against a root or kernel debugger (`ptrace`) on the machine running the CLI.

## Verifying official releases

Every GitHub Release ships `SHA256SUMS.txt`, a keyless OIDC Cosign bundle (`SHA256SUMS.txt.sigstore.json`), a CycloneDX SBOM (`vibe-slayer-sbom.cdx.json`), and GitHub SLSA build provenance attestations:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/HusX99/vibe-slayer/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS.txt
gh attestation verify ./vibe-slayer-v<ver>-x86_64-unknown-linux-musl.tar.gz --repo HusX99/vibe-slayer
```

## Reporting a vulnerability & response SLA

Report suspected security issues privately via [GitHub Security Advisories](https://github.com/HusX99/vibe-slayer/security/advisories/new). Include reproduction steps, the affected version, and the impact.

- **Acknowledgment:** Within **72 hours** of receiving a report.
- **Initial triage & severity assessment:** Within **7 days**.
- **Coordinated disclosure:** Target remediation and advisory publication within **30 days** for confirmed high/critical flaws, coordinated with the reporter before public disclosure.
