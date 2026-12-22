<div id="top" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/vibeslayer-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/vibeslayer-hero-light.svg" />
  <img src="assets/vibeslayer-hero-light.svg" alt="VibeSlayer" width="280" />
</picture>

<h1>VibeSlayer</h1>

<p><strong>Runtime protection for web apps, AI models, 3D assets, APIs, and binaries.</strong></p>

<p>
  <a href="https://github.com/HusX99/vibe-slayer/releases"><img src="https://img.shields.io/github/v/release/HusX99/vibe-slayer?style=for-the-badge&color=0284c7&label=Release" alt="Release" /></a>
  <a href="https://github.com/HusX99/vibe-slayer/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/HusX99/vibe-slayer/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI" /></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/Rust-Safe-0f766e?style=for-the-badge" alt="Rust Safe" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/HusX99/vibe-slayer?style=for-the-badge&color=334155&label=License" alt="Apache-2.0 License" /></a>
</p>

<p>
  <a href="https://vibeslayer.temperature0.org">Website</a> &nbsp;&bull;&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;&bull;&nbsp;
  <a href="#capabilities">Capabilities</a> &nbsp;&bull;&nbsp;
  <a href="#ecosystem">Ecosystem</a> &nbsp;&bull;&nbsp;
  <a href="#documentation">Docs</a>
</p>

<hr />

</div>

Minified JavaScript and raw `.glb` or `.safetensors` files take an AI coding agent minutes to unpack. VibeSlayer encrypts web bundles and multi-GB model files at rest (~1.8 to 2.1 GiB/s in ~13 MiB RAM), keeps sensitive logic and 3D rendering on your server, and watermarks streamed frames for leak tracing.

## Quickstart

Install a SHA-256-verified prebuilt binary in one command:

```bash
# Linux (x86_64 / arm64)
curl -fsSL https://vibeslayer.temperature0.org/install | bash

# macOS (Apple Silicon)
curl -fsSL https://vibeslayer.temperature0.org/install | zsh
```

```powershell
# Windows (PowerShell)
irm https://vibeslayer.temperature0.org/install.ps1 | iex
```

Or build from source (also available as prebuilt archives on [GitHub Releases](https://github.com/HusX99/vibe-slayer/releases)):

```bash
git clone https://github.com/HusX99/vibe-slayer.git
cd vibe-slayer
cargo build --locked --release --bin vibe-slayer
export PATH="$PWD/target/release:$PATH"
vibe-slayer demo
# On Linux with gcc, run `make -C vibeslayer-native-core all` to also build the C shared library.
```

```bash
# Audit a site for verify-human popups and contrast, then seal and serve it
vibe-slayer audit-ux ./dist --strict --json
vibe-slayer website ./dist --out ./site.vsweb --key-out ./site.key --site-id my-app
vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8080 --key-file ./site.key --allow-anonymous-public-site
# (For private apps, create a 0600 signing key once and swap --allow-anonymous-public-site:)
# vibe-slayer keygen -o ./auth.key
# vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8080 --key-file ./site.key --auth-key-file ./auth.key

# Encrypt a large AI model or binary file (creates 0600 key once; fails if key already exists)
vibe-slayer keygen -o ./vault.key
vibe-slayer vault seal ./weights.safetensors -o ./weights.vsp3 --key-file ./vault.key --asset-id model-v1
```

> [!TIP]
> Prefer plain English? Once installed, run `vibe-slayer explain "protect website ./dist"` or `vibe-slayer explain "stream ./hero.glb on port 8790"` to preview exact commands without changing files. Pass `--json` on any command for machine-readable output (or `--no-anim` / `NO_COLOR=1` to disable terminal animations).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/vibeslayer-flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/vibeslayer-flow-light.svg" />
    <img src="assets/vibeslayer-flow-light.svg" alt="How VibeSlayer works: assets flow through VibeSlayer into encrypted vaults, server-side shielding, and leak watermarks for safe delivery and leak tracing" width="100%" />
  </picture>
</p>

## Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Encrypted web bundles</strong><br />
      Pack HTML, CSS, JS, and fonts into a sealed bundle decrypted per session. Includes <code>audit-ux</code> to catch annoying verify-human popups, broken routes, and low contrast before deploy.
    </td>
    <td width="50%" valign="top">
      <strong>Streaming AI &amp; file vaults</strong><br />
      Encrypt multi-GB <code>.safetensors</code>, <code>.onnx</code>, <code>.gguf</code>, and binary files at 1.8 to 2.1 GiB/s in ~13 MiB RAM, with Rust, Go, C, and Node.js SDKs.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Server-side APIs &amp; 3D models</strong><br />
      Keep proprietary pricing formulas on your server (<code>vibeslayer-policy-kit</code>) and stream rendered 3D views instead of shipping raw <code>.glb</code> meshes, with invisible leak watermarks.
    </td>
    <td width="50%" valign="top">
      <strong>AI agent skill, SARIF &amp; ops</strong><br />
      Scan repos for leaked keys (<code>vibe-slayer scan . --format sarif</code>), probe containers with <code>vibe-slayer doctor --probe 127.0.0.1:8080</code>, and use the bundled skill (<code>skills/vibe-slayer/</code>). Native <code>desktop</code> &amp; <code>mobile</code> exports in <code>vibeslayer-suite</code> are provided as <strong>Reference Kits</strong>.
    </td>
  </tr>
</table>

<details>
  <summary><strong>Architecture overview &amp; Linux benchmarks</strong></summary>
  <br />
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/vibeslayer-arch-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="assets/vibeslayer-arch-light.svg" />
      <img src="assets/vibeslayer-arch-light.svg" alt="VibeSlayer Architecture: Build and Seal, Trusted Server, Trust Boundary, and Client execution" width="100%" />
    </picture>
  </p>

| Benchmark (`v2.0.0`, Linux `x86_64`, `--cipher chacha20`) | Result | Peak RAM |
| :--- | :--- | :--- |
| Seal 256 MiB file | 1,856 to 2,085 MiB/s (~1.8 to 2.0 GiB/s) | ~13 MiB |
| Unseal 256 MiB file | 1,991 to 2,106 MiB/s (~1.9 to 2.1 GiB/s) | ~13 MiB |
| Vault + watermark self-test (`demo`) | ~6 ms | Constant |

Reproduce vault streaming benchmarks locally with `node benchmarks/run-vault-bench.js` (latest measured baseline in [`benchmarks/results.json`](benchmarks/results.json)).

</details>

> [!NOTE]
> Client-side defenses cannot stop an attacker who owns the entire browser or device. Keep real secrets on your server, and read [SECURITY.md](SECURITY.md) for known limits.

## Ecosystem

Use VibeSlayer on its own, or pair it with ProxySnare and VeilBreak for full web, API, and anti-bot coverage:

| Tool | Role | Runtime |
| :--- | :--- | :--- |
| **VibeSlayer** *(this repo)* | Encrypt web apps, AI models, 3D assets, APIs, and binaries | Rust + C / Go / Node SDKs |
| [ProxySnare](https://github.com/HusX99/proxysnare) | Block Burp Suite, Caido Repeater, `curl`, and API tampering | Node.js 20+ (0 deps) |
| [VeilBreak](https://github.com/HusX99/veilbreak) | Block Playwright, Puppeteer, Firecrawl, and stealth browsers | Node.js 20+ (0 deps) |

## AI Agent Skill

Install the VibeSlayer ecosystem skill (`vibe-slayer`, `proxysnare`, `veilbreak`, and `crushgrid`) for Claude Code, Cursor, Codex, Copilot, or Antigravity:

```bash
npx skills add HusX99/vibe-slayer
```

[View on skills.sh](https://skills.sh/husx99/vibe-slayer/vibe-slayer) &nbsp;&bull;&nbsp; [Skill Source](skills/vibe-slayer/SKILL.md)

### MCP Server

Run the built-in Rust stdio MCP server (`vibe-slayer mcp`, read-only by default; add `--allow-write` to opt in to sealing/packing) in any MCP-compatible IDE or agent:

```json
{
  "mcpServers": {
    "vibe-slayer": {
      "command": "vibe-slayer",
      "args": ["mcp", "--root", "/absolute/path/to/project"]
    }
  }
}
```

## Documentation

Guides, CLI flags, SDK references, benchmarks, and security limits live in `docs/`:

- [Beginner's Guide](docs/getting-started-beginners.md) | [CLI & Configuration](docs/cli-and-configuration.md) | [AI Agent Skill](skills/vibe-slayer/SKILL.md)
- [Websites & Web Components](docs/web-and-web-components.md) | [Browser WASM Vault (`vs-web-wasm`)](crates/vs-web-wasm/README.md) | [Native Binaries & SDKs](docs/native-binaries-and-sdks.md) | [3D Streaming](docs/3d-shield-and-stream.md)
- [Vision & Benchmarks](docs/vision-and-benchmarks.md) | [Threat Model](docs/threat-model-and-benchmarks.md) | [Deployment & Proxies](docs/deployment-and-security-proxies.md) | [Packaging](docs/PACKAGING.md) | [Security Policy](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).

<p align="right"><a href="#top">Back to top</a></p>
