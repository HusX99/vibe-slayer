# Beginner's Guide

[Back to README](../README.md) | [CLI & Configuration](./cli-and-configuration.md) | [Websites & Web Components](./web-and-web-components.md) | [3D Streaming](./3d-shield-and-stream.md) | [Vision & Benchmarks](./vision-and-benchmarks.md)

You do not need a cryptography background to protect a website, AI model file, 3D model, or repository with VibeSlayer.

The CLI includes an offline plain-English helper (`explain` and `ask`). Describe what you want to do, check the command it suggests, and run it when ready.

## 1. Preview commands safely with `explain`

Use `vibe-slayer explain "..."` anytime you want to see the exact command without modifying any files:

```bash
./target/release/vibe-slayer explain "protect website ./dist"
```

Example output:

```text
Intent : website (preview only)
Goal   : Bundle web directory ./dist into authenticated .vsweb v2 archive -> ./dist.vsweb
Command: ./vibe-slayer website ./dist --out ./dist.vsweb
  - Per-asset HKDF AES-256-GCM sealing + HMAC-SHA256 manifest authenticator
Next   : ./vibe-slayer serve ./dist.vsweb --bind 127.0.0.1:8080 --auth-key-file ./auth.key
```

To run the translated command directly, replace `explain` with `ask` (or add `--dry-run` to preview first). Add `--json` to either command if a script or coding agent is reading the output.

## 2. Common recipes

### Run the built-in self-test

```bash
./target/release/vibe-slayer demo
```

This command seals a sample payload, checks tamper rejection, embeds and extracts a 3D watermark, and verifies the result in a few milliseconds without leaving files behind.

### Seal and serve a website or SPA

```bash
VS=./target/release/vibe-slayer

# 1. Check for blocking verify-human popups, broken URLs, and low contrast
"$VS" audit-ux ./dist --strict

# 2. Bundle your static site or SPA into an encrypted .vsweb archive
"$VS" website ./dist --out ./site.vsweb --key-out ./site.key --site-id my-app

# 3. Serve locally (public site)
"$VS" serve ./site.vsweb \
  --bind 127.0.0.1:8080 \
  --key-file ./site.key \
  --allow-anonymous-public-site
```

For a private app where only signed-in users should unlock the bundle, create a separate `0600` signing key once (`(umask 077; set -C; openssl rand -hex 32 > ./auth.key)`), pass `--auth-key-file ./auth.key` instead of `--allow-anonymous-public-site`, mint a token with matching `--origin my-app` (`"$VS" token mint --key-file ./auth.key --subject alice --origin my-app --scope web:lease`), and redirect signed-in browsers to `http://127.0.0.1:8080/#vs_token=<token>`.

### Stream a 3D `.glb` model without sending the mesh

```bash
VS=./target/release/vibe-slayer

# 1. Start the server-rendered 3D pixel streamer (creates a 0600 watermark key)
"$VS" serve-3d ./hero.glb \
  --bind 127.0.0.1:8090 \
  --key-out ./watermark.key

# 2. If a screenshot leaks later, trace the buyer ID from the image
"$VS" trace-3d --image ./leaked.png --key-file ./watermark.key
```

Pass a folder instead of a single `.glb` file to serve multiple 3D models at once under `/v1/models`.

### Encrypt a large AI model, binary, or archive

```bash
VS=./target/release/vibe-slayer

# Generate a 32-byte key with 0600 permissions (fails instead of overwriting an existing key)
(umask 077; set -C; openssl rand -hex 32 > ./vault.key)

# Encrypt (uses a ~134 KiB streaming buffer, ~13 MiB total process RAM)
"$VS" vault seal ./weights.safetensors \
  -o ./weights.vsp3 \
  --key-file ./vault.key \
  --asset-id model-v1

# Quick check of header and final chunk (does not read middle chunks)
"$VS" vault inspect ./weights.vsp3 \
  --key-file ./vault.key \
  --asset-id model-v1

# Decrypt and verify every chunk of the file
"$VS" vault unseal ./weights.vsp3 \
  -o ./weights.restored.safetensors \
  --key-file ./vault.key \
  --asset-id model-v1
# (To verify whole-file integrity without keeping a copy, unseal to a temp file and delete it.)
```

### Scan a repository for leaked secrets

```bash
./target/release/vibe-slayer scan ./my-repo
```

This scan is read-only. It flags hardcoded API keys, private keys, and credentials before you publish or commit.

## 3. Which command should I pick?

| What you want to protect | Start with | Guide |
| :--- | :--- | :--- |
| Static site or SPA (`dist/`) | `audit-ux`, then `website` + `serve` | [Websites & Web Components](./web-and-web-components.md) |
| 3D `.glb` product models | `serve-3d` + `trace-3d` | [3D Streaming](./3d-shield-and-stream.md) |
| AI model weights, binaries, large files | `vault seal` / `inspect` / `unseal` | [Native Binaries & SDKs](./native-binaries-and-sdks.md) |
| Secret pricing rules or backend logic | `vibeslayer-policy-kit` (`server-only`) | [Policy Kit README](../vibeslayer-policy-kit/README.md) |
| Accidental API keys in a repo | `scan` | [CLI & Configuration](./cli-and-configuration.md) |
| Blocking scrapers, replay tools, or headless bots | Pair with [ProxySnare](https://github.com/HusX99/proxysnare) and [VeilBreak](https://github.com/HusX99/veilbreak) | [Deployment & Proxies](./deployment-and-security-proxies.md) |

## 4. Safety checklist

1. **Keep `.key` files private and out of Git:** Always store keys with `chmod 600` permissions outside your served web folder, and add `*.key` to `.gitignore`.
2. **Pass keys safely:** Prefer `--key-file`, `--key-stdin`, or `VIBESLAYER_KEY` over `--key` so secrets do not show up in shell history or process lists.
3. **Keep backups of originals:** VibeSlayer writes outputs to a new path (`--out`) and does not delete your input files.
4. **Point your coding agent at the bundled skill:** Use [`skills/vibe-slayer/SKILL.md`](../skills/vibe-slayer/SKILL.md) for guided setup and verification.
