# Security Policy

[Back to README](README.md)

This page explains how VibeSlayer (`v2.0.0`) handles cryptography, what issues are in scope, and what no client-side defense can stop.

## How cryptography is built

- **Rust workspace crates:** All 7 workspace crates forbid `unsafe` Rust and use [`ring`](https://github.com/briansmith/ring) (BoringSSL assembly) for encryption, key exchange, hashing, and random numbers. Keys are cleared from memory on drop, and file writes stage to a `0600` temporary file before replacing the destination.
- **Node.js and Go:** Node.js packages use Node's built-in OpenSSL and WebCrypto APIs. The Go SDK's `VSPK3 v2` vault path uses Go's standard `crypto/aes`, `crypto/cipher`, `crypto/hmac`, and `crypto/sha256` packages.
- **C library, WASM vault, and legacy paths:** The C99 shared library (`libvibeslayer.so`), the standalone browser WASM crate (`crates/vs-web-wasm`, which uses minimal `unsafe` for WASM memory allocation), the C reference templates under `vibeslayer-suite/native_src/`, and Go's legacy `VSPK2`/`VSPK3 v1` path use custom in-tree implementations.
- **Server limits:** The built-in HTTP server (`vs-server`) enforces request body size limits (`16 KiB` JSON, `4 MiB` image uploads), 20-second timeouts, render concurrency limits, image decompression caps (`2048x2048` / `32 MiB`), scoped bearer tokens with replay checks, and trusted-proxy IP ranges (CIDR).

> [!NOTE]
> **Audit status:** While the underlying primitives in Rust (`ring`), Node.js, and Go stdlib are widely audited, VibeSlayer's higher-level file formats (`VSPK3 v2`, `.vsweb v2`, `VSR2`), C99 library, WASM vault, and servers have not had a formal third-party security audit. Evaluate this before regulated or high-assurance deployments.

## What is in scope

- Flaws in file vault encryption, chunk ordering, truncation checks, or header verification (`VSPK3 v2`).
- Flaws in `.vsweb v2` web bundles, session key exchange, token verification, or replay checks.
- Authentication, CORS, CSP, path-traversal, header-smuggling, or denial-of-service bugs in `vs-server` or `vibeslayer-policy-kit`.
- Memory-safety bugs in the Rust crates, C99 SDK, or Go SDK.

## Known limits (out of scope)

- **Attacker-controlled browsers or devices:** Any JavaScript or asset decrypted inside a browser that an attacker fully controls can be read from RAM. Keep real secrets and proprietary geometry on your server (`serve-3d` or `vibeslayer-policy-kit` `server-only`).
- **Camera or screen recording:** Server-side 3D streaming prevents mesh and shader extraction because raw 3D data never leaves the server. Invisible watermarks help trace leaked screenshots back to a user, even after cropping, scaling, or JPEG recompression, but no tool can stop someone from photographing a screen.
- **Root access on the host:** Local `0600` key files and memory zeroing cannot defend against a root or kernel debugger (`ptrace`) on the machine running the CLI.

## Reporting a vulnerability

Report suspected security issues privately via [GitHub Security Advisories](https://github.com/HusX99/vibe-slayer/security/advisories/new). Include reproduction steps, the affected version, and the impact.
