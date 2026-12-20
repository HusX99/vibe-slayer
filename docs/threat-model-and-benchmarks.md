# Threat Model & Security Boundaries

[Back to README](../README.md) | [Security Policy](../SECURITY.md) | [Websites & Web Components](./web-and-web-components.md) | [3D Streaming](./3d-shield-and-stream.md) | [Vision & Benchmarks](./vision-and-benchmarks.md)

This page is the canonical reference for what VibeSlayer stops, when to pair it with [ProxySnare](https://github.com/HusX99/proxysnare) and [VeilBreak](https://github.com/HusX99/veilbreak), and where client-side protection ends. For throughput figures, bundle sizes, and baseline comparisons, see [Vision & Benchmarks](./vision-and-benchmarks.md).

## 1. What each attacker sees

| Attacker type | Sealed website (`website` + `serve`) | 3D pixel streaming (`serve-3d`) | Encrypted file vault (`vault`) |
| :--- | :--- | :--- | :--- |
| **Static scrapers (`curl`, `wget`, CDN mirrors)** | Blocked. `GET /` returns only a bootstrap shell; assets stay encrypted as `.vsweb` chunks. | Blocked. No `.glb` mesh or WebGL endpoints exist. | Blocked. Ciphertext only; no embedded keys and no plaintext headers. |
| **Headless browsers & AI coding agents** | Pair with [VeilBreak](https://github.com/HusX99/veilbreak) and [ProxySnare](https://github.com/HusX99/proxysnare) to block automation and replay before a lease is issued. | Geometry stays on the server; view-sphere cap (`--max-sphere-coverage`) and camera jitter disrupt 3D reconstruction. | Files stay encrypted on disk until an authorized process provides the key. |
| **Anti-detect browsers (such as CloakBrowser)** | Blocked when paired with [VeilBreak](https://github.com/HusX99/veilbreak) or the Node.js SDK `antiStealth` gate. | Blocked before session init when paired with VeilBreak; mesh never leaves the server regardless. | Not applicable (server/native key control). |
| **Authorized user who controls their own browser or OS** | Client-side limit: any code running in a browser the user controls can be read from memory once unlocked. Keep true secrets server-side (`vibeslayer-policy-kit`). | No `.glb` mesh or texture recovery. Only rate-limited 2D frames leave the server, each carrying an invisible 64-bit forensic watermark (`trace-3d`). | Host-root limit: an attacker with root access on the host running decryption can inspect live RAM. |

## 2. Where secrets belong

Keep this rule simple:

- **Secrets you cannot afford to expose** (API keys, private pricing formulas, billing logic, raw 3D geometry): **keep them on your server** using `vibeslayer-policy-kit` (`server-only` actions) or `serve-3d`.
- **Assets that must ship to the client** (front-end UI bundles, offline AI weights, native payloads): **encrypt them at rest** with `website` / `vault` / `vibeslayer-suite`, gate access with signed tokens (`token mint`), and watermark leaks where supported.
- **Active bot and proxy blocking:** Place [ProxySnare](https://github.com/HusX99/proxysnare) (for Burp/Caido/`curl`/tampering) and [VeilBreak](https://github.com/HusX99/veilbreak) (for Playwright/Puppeteer/Firecrawl/stealth browsers) in front of your web or 3D server.

## 3. Operational boundaries to keep in mind

1. **Public vs. private web sites:** `--allow-anonymous-public-site` lets any visitor request a web lease so public sites work without logins. Use `--auth-key-file` (plus ProxySnare/VeilBreak in front) when access must be gated.
2. **Privacy browsers and open DevTools (Node.js SDK `antiStealth`):** Setting `antiStealth: "strict"` in `vibeslayer-suite` or `vibeslayer-policy-kit` can block Tor Browser, Brave Aggressive Shields, Firefox `privacy.resistFingerprinting`, or open DevTools. Use `balanced` or `off` if your audience relies on those tools.
3. **Root access on the decryption host:** Userspace memory hardening (such as `vs_harden_process()` setting `PR_SET_DUMPABLE=0` on Linux) raises the bar against casual dumps, but an attacker with `root` or kernel privileges on the same machine can still inspect live RAM.
4. **3D watermark limits:** `trace-3d` survives crops, scaling, and normal JPEG recompression, but heavy blurring, extreme downscaling, or painting over the image will reduce recovery confidence.
5. **Client-side & native kit boundary:** No client-side tool can make JavaScript, native binaries, or local pixels mathematically unreadable to an attacker who owns the device and holds a valid lease key during an authorized session (for example, the native kit's live `PF_X` code hash stops binary patching and breakpoint injection, not offline decryption by someone who already has the unmodified binary and lease key).

For vulnerability reporting and the full list of security invariants, see [SECURITY.md](../SECURITY.md).

## 4. Verifying security tests locally

```bash
# Rust workspace lint and tests (safe Rust, zero unsafe)
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --release

# Built-in vault + watermark self-test
./target/release/vibe-slayer demo

# C99 SDK + cross-language polyglot tests (Rust <-> Go <-> C99)
make -C vibeslayer-native-core all
./vibeslayer-native-core/bin/test_c_sdk
node --test vibeslayer-native-core/tests/test_v2_polyglot.js
(cd vibeslayer-native-core/sdk_go && go test -v ./...)

# Companion Node.js packages and AI agent skill self-test
npm test --prefix vibeslayer-suite
npm test --prefix vibeslayer-policy-kit
VS_REQUIRE_NATIVE=1 node skills/vibe-slayer/scripts/self-test.js
```

For measured throughput, size footprints, and `npm run bench` commands, see [Vision & Benchmarks](./vision-and-benchmarks.md).
