---
name: vibe-slayer
description: >-
  Deterministic security advisor and operator playbook for the VibeSlayer ecosystem
  (vibe-slayer, proxysnare, veilbreak, and crushgrid). Use when protecting websites,
  SPAs, APIs, AI model weights (.onnx/.safetensors/.gguf), 3D (.glb) showrooms,
  compiled binaries, or large archives against automated AI reverse engineering,
  headless scrapers (Playwright, Puppeteer, Firecrawl), Burp/Caido Repeater replay,
  or asset leaks, or when auditing silent human UX, cross-page session continuity,
  tablet/mobile hero WCAG contrast, and social in-app browser compatibility.
compatibility: Requires Node.js 20+ for deterministic advisor/audit scripts; pairs with vibe-slayer, proxysnare, veilbreak, and crushgrid CLIs.
license: Apache-2.0
---

# VibeSlayer Ecosystem Skill

Choose the smallest right tool stack for the asset you are protecting, configure it for **silent human UX** (zero blocking cursor/tap modals on page loads or route switches), and verify every claim deterministically before shipping.

> **Path convention:** Replace `<skill-dir>` with the directory containing this `SKILL.md` (for example `~/.agents/skills/vibe-slayer`, or `skills/vibe-slayer` inside the `vibe-slayer` repository).

## Pick the Right Tool Stack Deterministically

Never guess which tool or hardness preset fits a repository. Run the deterministic advisor first:

```bash
node <skill-dir>/scripts/recommend.js --dir <project-path> --json
# Or specify targets explicitly without scanning a directory:
node <skill-dir>/scripts/recommend.js --targets web,api --exposure public --json
```

Quick decision matrix (full breakdown in [references/tool-matrix.md](references/tool-matrix.md)):

| Asset / Threat | Primary Tool | Companion Tool | Recommended Posture |
|---|---|---|---|
| Static site / SPA / docs against AI scraping & view-source cloning | `vibe-slayer website` + `serve` (`.vsweb v2` WebCrypto `SubtleCrypto` AES-256-GCM + ECDH P-256; standalone browser WASM vault available in `crates/vs-web-wasm`) | `proxysnare/polymorphic` blind shield (`--hardness hardened`) | **Silent boot** (`requireHumanKinematics: false` + domain-separated cross-route session cookie, e.g. `__Host-vs_s`) |
| HTTP API against Burp/Caido Repeater, MITM replay & header tampering | `proxysnare protect` (`PS_ECDH_V2` + honey-canary) | `veilbreak` via `proxysnare/unified` middleware or `proxysnare bundle --unified` | `--mode strict` (or `balanced` if third-party DevTools/extensions must work) |
| Web app against Playwright, Puppeteer, Firecrawl & anti-detect browsers | `veilbreak protect` (`VB_ATTEST_V2` tickets + progressive IP/subnet bans; `VB_HS_V4` via `proxysnare/unified`) | `proxysnare/unified` for replay-proof API requests & blind server-side telemetry | `--hardness hardened --stealth --no-debug-headers` (hides client globals & debug headers) |
| AI model weights (`.onnx`, `.safetensors`, `.gguf`) or sensitive binaries | `vibe-slayer vault seal` (`VSPK3 v2` 64-bit STREAM AEAD) | Rust / Go / C99 / Node SDKs | Keep 32-byte key in `0600` `--key-file` or `VIBESLAYER_KEY` env (never `--key` argv in prod) |
| 3D `.glb` / `.gltf` product models against mesh ripping & 3DGS sweeps | `vibe-slayer serve-3d` (server-rendered pixel streaming) | `vibe-slayer trace-3d` + `token mint --scope stream:3d` | Pair `--auth-key-file` + `--allow-origin` + `--max-sphere-coverage 0.35` |
| Multi-GB datasets / backups / release archives across 1 to 100+ hosts | `crushgrid pack` (`.sqz v3`, BLAKE3 dedup, 6 bundled codecs) | `crushgrid worker` over AES-256-GCM TCP | `--preset small` (ratio/speed balance) or `--preset max` (cold archival) |

## Verified Exact Commands

Every command below matches the live CLI `--help` contracts:

```bash
# Seal & serve a static website or SPA (.vsweb v2)
vibe-slayer website ./dist --out ./site.vsweb --key-out ./site.key --site-id my-site
vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8780 --key-file ./site.key --allow-anonymous-public-site
# (For private .vsweb sites, swap --allow-anonymous-public-site for --auth-key-file ./auth.key;
#  when fronted by VeilBreak, set VS_VEILBREAK_KEY / --require-veilbreak-key to require X-VeilBreak-Verified)

# Seal, inspect & unseal AI model weights / binaries (VSPK3 v2 STREAM AEAD)
vibe-slayer keygen -o ./vault.key
vibe-slayer vault seal ./model.safetensors --out ./model.vsp3 --key-file ./vault.key --asset-id model-v1
vibe-slayer vault inspect ./model.vsp3 --key-file ./vault.key --asset-id model-v1
vibe-slayer vault unseal ./model.vsp3 --out ./model.restored --key-file ./vault.key --asset-id model-v1

# Stream 3D .glb assets without shipping raw geometry + trace leaked screenshots
vibe-slayer keygen -o ./auth.key
vibe-slayer serve-3d ./models --bind 127.0.0.1:8090 --key-out ./wm.key --auth-key-file ./auth.key --allow-origin https://app.example --audit-log ./3d-audit.jsonl
vibe-slayer trace-3d --image ./leaked.png --key-file ./wm.key --audit-log ./3d-audit.jsonl

# Mint scoped HMAC-SHA256 bearer grants (for serve / serve-3d), run health diagnostics & SARIF scans
vibe-slayer token mint --key-file ./auth.key --subject buyer-42 --origin my-site --scope web:lease --ttl 300
vibe-slayer token mint --key-file ./auth.key --subject buyer-42 --origin https://app.example --asset-id hero --scope stream:3d --ttl 300
vibe-slayer doctor --key-file ./site.key --bundle ./site.vsweb --probe 127.0.0.1:8780
vibe-slayer scan . --format sarif

# Deterministic Silent-UX, Shield, WCAG Contrast & .vsweb SHELL_CSP Audit
vibe-slayer audit-ux ./site --strict --json

# Launch the stdio MCP server (strictly read-only by default; opt in with --allow-write)
vibe-slayer mcp --root ./site

# Protect an HTTP origin against Burp/Caido Repeater & AI scrapers (use separate --ban-file paths per daemon!)
proxysnare protect --target http://127.0.0.1:3000 --port 8080 --hardness hardened --stealth --ban-file /var/lib/shield/proxysnare-bans.json
veilbreak protect  --target http://127.0.0.1:3000 --port 8081 --hardness hardened --stealth --ban-file /var/lib/shield/veilbreak-bans.json
# To combine both into one client bundle:
proxysnare bundle --unified --mode strict --paths /api --sri --out ./shield-bundle.js

# Preview plain-English intent safely without executing
vibe-slayer explain "audit website ux and contrast ./site"
proxysnare explain "block caido and burp repeater on http://localhost:3000 on port 8080"
veilbreak explain  "block stealth browsers on http://localhost:3000 on port 8080"

# High-ratio local or cluster compression (CrushGrid)
crushgrid pack ./dataset --local --preset small -o ./dataset.sqz
crushgrid unpack ./dataset.sqz --local -o ./dataset-out
```

## Non-Negotiable UX & Security Guardrails

Follow [references/ux-security-playbook.md](references/ux-security-playbook.md) before touching any shield or frontend deployment:

- **Silent UX & Instant Route Switches**: Never ship blocking cursor/tap modals or flashing loading cards; default `requireHumanKinematics: false` and issue a domain-separated cross-route verified session cookie (`difficulty = 0` only when clean strike/tier state holds).
- **100% Blind Server-Side Judging**: Keep every pass/fail rule, GPU regex, and ban ledger strictly server-side (`evaluateBlindTelemetry`).
- **Zero Production Dev Bypasses**: Never put `ALLOW_PLAYWRIGHT` or dev bypass tokens in production shields; keep Playwright visual QA strictly on loopback (`127.0.0.1`) dev servers.
- **All-Platform Zero-FP**: Verify Desktop (`1440x900`), Tablet (`768x1024`), Mobile (`390x844`), and Social In-App Browsers (`WKWebView` / Android WebView + OG previews) with clean routes, viewport meta, and WCAG AA (`>= 4.5:1`) hero contrast.

## MCP Servers (IDE & Agent Tooling)

All three security repos ship `#![forbid(unsafe_code)]`, Apache-2.0 Rust stdio MCP servers (`2025-11-25` stateful + `2026-07-28` `server/discover` & `_meta` stateless parity). Use MCP for deterministic audits, triage, ban inspection, and confined asset workflows; keep long-running proxies (`serve`, `serve-3d`, `protect`, `demo`) in CLI workflows:

| MCP Server | Binary / Build | Default Posture | Tools |
|---|---|---|---|
| **VibeSlayer** | `vibe-slayer mcp --root <DIR>` | Read-only (`--allow-write` opt-in for keygen/seal/unseal/website; `--allow-env-key` opt-in for `VIBESLAYER_KEY`) | Read: `vs_recommend_stack`, `vs_scan_secrets`, `vs_audit_ux`, `vs_doctor`, `vs_vault_inspect`, `vs_trace_3d`; Write: `vs_keygen`, `vs_vault_seal`, `vs_vault_unseal`, `vs_seal_website` |
| **ProxySnare** | `proxysnare-mcp --root <DIR>` (`mcp/Cargo.toml`) | 100% read-only (`--allow-ban-file <ABS_PATH>` optional) | `proxysnare_audit_workspace`, `proxysnare_inspect_bans`, `proxysnare_plan_deploy`, `proxysnare_triage_telemetry`, `proxysnare_triage_request` |
| **VeilBreak** | `veilbreak-mcp --root <DIR>` (`mcp/Cargo.toml`) | 100% read-only (`--allow-ban-file <ABS_PATH>` optional) | `veilbreak_audit_workspace`, `veilbreak_inspect_bans`, `veilbreak_plan_config`, `veilbreak_evaluate_signals` |

Never pass raw cryptographic keys, `VIBESLAYER_KEY`, `PROXYSNARE_SECRET`, or `VEILBREAK_UPSTREAM_SIGN_KEY` in MCP tool arguments — use workspace-confined `0600` key files or environment variables instead.

## Deterministic Verification Gate

Run before declaring any protection setup or release complete:

```bash
# Verify installed tools, silent-UX rules, shield guardrails, clean routes, and WCAG hero contrast
node <skill-dir>/scripts/verify-setup.js --dir <project-path> --strict --json

# Run this skill's own deterministic self-tests (advisor + verifier + live CLI flag parity)
node <skill-dir>/scripts/self-test.js
```
