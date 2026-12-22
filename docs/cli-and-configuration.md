# CLI & Configuration

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Websites & Web Components](./web-and-web-components.md) | [3D Streaming](./3d-shield-and-stream.md) | [Native Binaries & SDKs](./native-binaries-and-sdks.md)

`vibe-slayer` (`v2.9.0`) is a standalone Rust binary. Every subcommand rejects invalid flags, refuses to run when required security options are missing, and reads keys from restricted files, standard input, or environment variables.

## Global output and animation options

Interactive terminals display live spinners, truecolor progress bars, and aligned summary cards automatically. Non-TTY pipes and CI suppress animations and ANSI escape codes (`explain` and `audit-ux` remain plain-text reports unless `--json` is passed). Pass `--json` on any one-shot command for guaranteed machine-readable JSON output on stdout; long-running servers (`serve`, `serve-3d`) log plain startup lines to stderr instead.

| Option / Env | Notes |
| :--- | :--- |
| `--json` | Global flag supported on every subcommand. Emits strict JSON to stdout on one-shot commands (and disables animations/cards on `serve` / `serve-3d`). |
| `--no-anim` | Disables live spinners and progress bars while keeping readable summary output. |
| `VIBESLAYER_NO_ANIM=1` | Environment equivalent of `--no-anim`. |
| `NO_COLOR=1` | Disables all ANSI color codes (`LC_ALL=C` switches glyphs to plain ASCII). |

## Key input options

Every command that takes a 32-byte (64-hex-character) key supports the same four inputs:

| Option | Notes |
| :--- | :--- |
| `--key-file <PATH>` | **Recommended.** Reads a 64-hex-char key from a `0600` file on Unix. Refuses group/world-readable files unless `--allow-insecure-key-file` is passed. |
| `--key-stdin` | Reads the 64-hex-char key from standard input (useful in scripts and CI). |
| `VIBESLAYER_KEY` | Environment variable carrying the 64-hex-char key. |
| `--key <HEX>` | Direct CLI argument. Avoid on multi-user machines because command arguments appear in process listings. |

## Subcommand overview

| Command | Purpose |
| :--- | :--- |
| `demo` | Run the built-in vault and watermark self-test |
| `version` | Print version metadata as JSON |
| `explain` / `ask` | Preview or execute a plain-English request offline |
| `scan` | Read-only scan for hardcoded secrets and private keys |
| `audit-ux` | Check a site for verify-human popups, broken URLs, session continuity, and contrast |
| `mcp` | Run the workspace-jailed Rust MCP stdio server (read-only by default; `--allow-write` opt-in) |
| `website` | Pack a static site or SPA directory into a sealed `.vsweb` v2 bundle |
| `serve` | Serve a `.vsweb` v2 bundle over HTTP/1.1 and HTTP/2 |
| `vault` | Streaming `VSPK3 v2` file encryption (`seal`, `unseal`, `inspect`) |
| `token` | Mint or verify signed HMAC-SHA256 session tokens (`mint`, `verify`) |
| `serve-3d` | Serve one `.glb` model or a folder of models via server-rendered pixel streaming |
| `trace-3d` | Extract the 64-bit forensic buyer ID from a leaked 3D screenshot |
| `pack` / `unseal` | Compatibility aliases for legacy `VSPK2` files |
| `pack-v3` / `unseal-v3` | Compatibility aliases for `VSPK3 v1` (or `--v2` streaming) |

## Plain-English helpers, audit, and secret scan

```bash
# Preview the exact command without running it
vibe-slayer explain "stream ./hero.glb on port 8790" [--json]

# Preview or execute from plain English
vibe-slayer ask "scan ./my-repo for leaked keys" [--dry-run] [--json]

# Scan a file or directory for accidental secrets
vibe-slayer scan <PATH>

# Audit a web or shield directory for silent UX, clean URLs, and contrast
vibe-slayer audit-ux [PATH] [--strict] [--json]
```

`audit-ux` checks for blocking cursor prompts on page switches, missing cross-route session persistence, messy `/index.html` links, and tablet/mobile hero contrast issues. With `--strict`, warnings return a non-zero exit code for CI checks.

## Streaming file vaults (`vault`)

`vault` uses 64 KiB streaming chunks with a ~134 KiB streaming buffer (~13 MiB total process RAM) so multi-GB files encrypt and decrypt safely.

### `vault seal`

```bash
vibe-slayer vault seal <INPUT> --out <OUTPUT> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--in <PATH>` or positional | required | Input file to encrypt |
| `-o, --out <PATH>` | required | Output vault path |
| `--domain <DOMAIN>` | `default` | Domain label bound into key derivation |
| `--asset-id <ASSET_ID>` | `asset` | Asset identifier bound into key derivation |
| `--context <CONTEXT>` | `prod` | Environment/context label bound into key derivation |
| `--cipher <CIPHER>` | `aes-gcm` | `aes-gcm` (AES-256-GCM) or `chacha20` (ChaCha20-Poly1305) |
| `--v1` | off | Write legacy `VSPK3 v1` format instead of `VSPK3 v2` STREAM |

### `vault unseal`

```bash
vibe-slayer vault unseal <VAULT> --out <OUTPUT> [OPTIONS]
```

Auto-detects `VSPK3 v2` STREAM or legacy `VSPK3 v1` and stages decrypted output through an atomic `0600` temp file before renaming into place. Pass the same `--domain`, `--asset-id`, `--context`, and (if needed) `--cipher` used during `seal`.

### `vault inspect`

```bash
vibe-slayer vault inspect <VAULT> [OPTIONS]
```

Verifies the header and final chunk integrity tag of a `VSPK3 v2` STREAM file and prints its layout without writing plaintext to disk.

## Sealed websites (`website` and `serve`)

### `website`

```bash
vibe-slayer website <DIR> --out <BUNDLE.vsweb> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `<DIR>` | required | Static site or SPA directory (`HTML`/`JS`/`CSS`/assets) |
| `-o, --out <OUT>` | required | Output `.vsweb` v2 archive path |
| `--key-out <PATH>` | none | Generate a new 32-byte bundle key and write it to a `0600` file |
| `--site-id <ID>` | `vibe-slayer-app` | Site identifier (also bound as the `aud` claim in session tokens) |

### `serve`

```bash
vibe-slayer serve <BUNDLE.vsweb> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `<BUNDLE>` | required | Path to `.vsweb` v2 archive |
| `--bind <HOST:PORT>` | `127.0.0.1:8080` | Listen address |
| `--auth-key-file <PATH>` | none | HMAC key file required for `web:lease` bearer tokens on `/__vibeslayer/lease` |
| `--allow-anonymous-public-site` | off | Explicit opt-in for public sites that do not require bearer tokens |
| `--no-spa-fallback` | off | Return `404` on unknown routes instead of serving the SPA bootstrap shell |
| `--mode <MODE>` | `observe` | Non-blocking guard mode (`off` or `observe`) |
| `--trust-proxy <CIDR>` | none | Repeatable trusted reverse-proxy IP range (CIDR) for `X-Forwarded-For` rate limiting |
| `--require-veilbreak-key <SECRET>` | none | Require valid `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) MAC on sensitive fetch routes (`POST /__vibeslayer/lease` and `GET /assets/*`) while keeping `/`, `/__vibeslayer/loader.js`, `/healthz`, and SPA shell routes reachable for VeilBreak gate injection (>= 32 UTF-8 bytes; prefer `VS_VEILBREAK_KEY` env var over CLI argv) |

You must specify either `--auth-key-file` (for private apps) or `--allow-anonymous-public-site` (for public sites). `serve` refuses to start if neither is set.

## Session grant tokens (`token`)

Signed HMAC-SHA256 tokens bind a subject, origin, optional asset ID, scopes, and expiry time without locking to a client IP address (so mobile networks switching Wi-Fi/cellular stay signed in).

### `token mint`

```bash
vibe-slayer token mint --key-file <AUTH_KEY> --subject <USER_ID> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--subject <SUBJECT>` | required | Buyer or user identifier |
| `--origin <ORIGIN>` | `vibe-slayer-app` | Expected browser origin or site ID |
| `--asset-id <ASSET_ID>` | `""` | Restrict token to a single 3D model or asset (empty = any) |
| `--scope <SCOPE>` | `stream:3d` | Repeatable scope: `stream:3d`, `forensics:trace`, or `web:lease` |
| `--ttl <SECONDS>` | `900` | Token lifetime in seconds |

### `token verify`

```bash
vibe-slayer token verify --key-file <AUTH_KEY> --token <TOKEN> [--origin <ORIGIN>] [--asset-id <ASSET_ID>]
```

## 3D streaming and leak tracing (`serve-3d` and `trace-3d`)

### `serve-3d`

```bash
vibe-slayer serve-3d <GLB_OR_DIR> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `<PATH>` | required | Single `.glb` file or directory containing `.glb` models |
| `--bind <HOST:PORT>` | `127.0.0.1:8090` | Listen address |
| `--key-out <PATH>` | none | Generate a new watermark key and save to a `0600` file |
| `--auth-key-file <PATH>` | none | Require signed bearer tokens (`stream:3d` / `forensics:trace`) |
| `--allow-unauthenticated-trace` | off | Local dev only: allow `/v1/forensics/trace` without a token |
| `--allow-origin <ORIGIN>` | none | Repeatable allowed CORS origin (for example `https://shop.example.com`) |
| `--allow-any-origin` | off | Local dev only: allow wildcard CORS |
| `--frame-ancestors <CSP>` | `'self'` | `Content-Security-Policy` `frame-ancestors` value |
| `--max-sphere-coverage <FLOAT>` | `0.35` | Max fraction of 192 view-sphere bins per session (slows 3D reconstruction) |
| `--disable-perturbation` | off | Turn off subtle camera jitter (used to disrupt 3D reconstruction tools) |
| `--trust-proxy <CIDR>` | none | Repeatable trusted reverse-proxy IP range (CIDR), for example `10.0.0.0/8` |
| `--require-veilbreak-key <SECRET>` | none | Require valid `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) MAC on protected 3D API routes (exempting `/healthz`, `/v1/embed/vs-3d-viewer.js`, `/v1/models/{id}/poster`, and CORS `OPTIONS` preflight; >= 32 UTF-8 bytes; prefer `VS_VEILBREAK_KEY` env var over CLI argv) |
| `--jpeg-quality <60..95>` | `84` | Rendered frame JPEG quality |

### `trace-3d`

```bash
vibe-slayer trace-3d --image <SCREENSHOT> --key-file <WATERMARK_KEY>
```

Accepts PNG, JPEG, or WebP screenshots (or a positional image path) and extracts the verified 64-bit forensic `buyer_id`, surviving crops, scaling, and JPEG recompression.

## MCP server (`mcp`)

```bash
vibe-slayer mcp --root <DIR> [--allow-write] [--allow-env-key] [--allow-probe <HOST:PORT>] [--max-concurrent <1..8>] [--timeout-ms <MS>]
```

Serves deterministic workspace-jailed tools over NDJSON stdio (`MCP 2025-11-25` stateful + `2026-07-28` `server/discover` & `_meta` stateless parity; `--root` also reads `VS_MCP_ROOT`). Strictly read-only by default (6 read tools: `vs_recommend_stack`, `vs_scan_secrets`, `vs_audit_ux`, `vs_doctor`, `vs_vault_inspect`, `vs_trace_3d`); pass `--allow-write` to also expose `vs_keygen`, `vs_vault_seal`, `vs_vault_unseal`, and `vs_seal_website`. Raw cryptographic keys in arguments are rejected without echo; pass `0600` workspace-relative `key_file` paths instead (or explicitly opt in to `VIBESLAYER_KEY` via `--allow-env-key`). Loopback `/healthz` probes in `vs_doctor` require explicit startup pinning via `--allow-probe` (`127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`).

## Compatibility commands (`pack`, `unseal`, `pack-v3`, `unseal-v3`)

Kept for existing scripts and cross-language `VSPK2` / `VSPK3 v1` interoperability:

- `vibe-slayer pack` / `unseal`: seal or unseal legacy `VSPK2` containers.
- `vibe-slayer pack-v3 --asset-id <ID> --in <IN> --out <OUT> [--v2]`: defaults to `VSPK3 v1` for legacy C/Go callers; add `--v2` for `VSPK3 v2` STREAM.
- `vibe-slayer unseal-v3 --asset-id <ID> --in <IN> --out <OUT>`: auto-detects `VSPK3 v1` or `VSPK3 v2`.
