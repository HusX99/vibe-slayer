# Websites & Web Components

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [CLI & Configuration](./cli-and-configuration.md) | [3D Streaming](./3d-shield-and-stream.md) | [Threat Model](./threat-model-and-benchmarks.md)

VibeSlayer bundles static websites, Single-Page Applications (React, Vue, Svelte, Vite, Lit), and Web Components into an encrypted `.vsweb` v2 archive so scrapers cannot download plaintext HTML, CSS, or JavaScript straight from disk or a CDN.

> **Bundling note:** The loader rewrites relative `./` and `../` ES imports into in-memory `blob:` URLs automatically, but pre-bundling your app (for example with Vite or esbuild) is recommended if you use bare package imports or complex module graphs.

## 1. How `.vsweb` delivery works

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as vibe-slayer serve
    B->>S: GET /
    S-->>B: Minimal bootstrap shell + /__vibeslayer/loader.js
    B->>S: POST /__vibeslayer/lease (ephemeral session key + optional bearer token)
    S-->>B: 200 OK (wrapped session key + sealed manifest)
    B->>S: GET /assets/... (encrypted immutable chunks)
    S-->>B: Ciphertext blobs
    Note over B: Decrypt in memory via WebCrypto -> mount page
```

- `GET /` returns only a small bootstrap page without your site's HTML, CSS, or JS.
- Assets on disk and over the wire stay encrypted inside the `.vsweb` archive (`AES-256-GCM` per asset, with an authenticated manifest).
- Each browser session requests a temporary key from `POST /__vibeslayer/lease` and decrypts assets in memory with WebCrypto (or inside private WASM memory with the independent [`vs-web-wasm`](../crates/vs-web-wasm/README.md) browser vault crate).
- Deep links in SPAs fall back to the loader page automatically (pass `--no-spa-fallback` to return `404` for unknown routes instead).

## 2. Quickstart

### Public website

```bash
VS=./target/release/vibe-slayer

# 1. Check UX hygiene before sealing
"$VS" audit-ux ./dist --strict --json

# 2. Bundle your site into a sealed .vsweb archive
"$VS" website ./dist --out ./site.vsweb --key-out ./site.key --site-id my-site

# 3. Serve locally (add Nginx/Caddy + ProxySnare/VeilBreak in front for production)
"$VS" serve ./site.vsweb \
  --bind 127.0.0.1:8080 \
  --key-file ./site.key \
  --allow-anonymous-public-site
```

### Private app with per-user session tokens

For paid apps or private portals, require a signed bearer token on `/__vibeslayer/lease`:

```bash
VS=./target/release/vibe-slayer

# 1. Create a separate 32-byte signing key once (0600, fails if it already exists)
(umask 077; set -C; openssl rand -hex 32 > ./auth.key)

# 2. Start serve with auth enforcement (fails closed without a valid token)
"$VS" serve ./site.vsweb \
  --bind 127.0.0.1:8080 \
  --key-file ./site.key \
  --auth-key-file ./auth.key

# 3. Mint a short-lived token from your login backend
"$VS" token mint \
  --key-file ./auth.key \
  --subject "alice@acme" \
  --origin "my-site" \
  --scope web:lease \
  --ttl 900
```

Minting a token alone does not authenticate a fresh browser tab. After login, redirect the browser to your app with the token in the URL fragment (`https://app.example.com/#vs_token=<token>`). The loader reads and strips `#vs_token`, uses it to obtain a session lease, and stores a short-lived resume token for subsequent loads.

## 3. Silent human UX auditing (`audit-ux`)

Security wrappers fail if real visitors get stuck on annoying "move your cursor to verify" screens every time they click a link, see broken `/index.html` URLs, or cannot read text on a tablet.

Run `vibe-slayer audit-ux <PATH> --strict` before deploying to check four rules automatically:

1. **Silent verification:** Flags blocking human-challenge prompts or forced cursor rituals on page navigation.
2. **Cross-page session continuity:** Warns when multi-page sites do not keep an authenticated session across route transitions.
3. **Clean URLs:** Flags exposed `/index.html` links instead of clean `/` routes.
4. **Tablet and mobile contrast:** Checks hero text contrast so copy stays readable on smaller viewports.

## 4. Blocking scrapers, replay tools, and stealth browsers

`vibe-slayer serve` handles encryption and lease delivery (`--mode observe` logs checks without blocking visitors by default). To actively block automated browsers, API replay tools, and scrapers in front of your site:

- Put **[VeilBreak](https://github.com/HusX99/veilbreak)** in front to block Playwright, Puppeteer, Firecrawl, Selenium, and anti-detect browsers (such as CloakBrowser) while staying silent for normal humans and social in-app browsers. Pair `VEILBREAK_UPSTREAM_SIGN_KEY` on `veilbreak protect --mode balanced --paths /__vibeslayer/lease,/assets` with `VS_VEILBREAK_KEY` on `vibe-slayer serve` (see [`docker-compose.yml`](../docker-compose.yml)): initial HTML shell routes (`/`, `/__vibeslayer/loader.js`, `/healthz`, and SPA fallback) stay reachable so VeilBreak can inject its gate script, while `POST /__vibeslayer/lease` and `GET /assets/*` fail closed (`403`) without a valid `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) MAC.
- Put **[ProxySnare](https://github.com/HusX99/proxysnare)** in front to block Burp Suite, Caido Repeater, `curl`, and API tampering.
- Need help picking the right combination? Use the bundled AI agent skill at [`skills/vibe-slayer/SKILL.md`](../skills/vibe-slayer/SKILL.md).

## 5. Programmatic Web Component and API protection (Node.js SDKs)

Both companion Node.js (`>= 20`) packages support `antiStealth` checks for custom gateways and client harnesses (`"off" | "observe" | "balanced" | "strict"` in `vibeslayer-policy-kit`, and `"off" | "balanced" | "strict"` in `vibeslayer-suite`).

### Keeping secret business logic on the server (`vibeslayer-policy-kit`)

Never ship secret pricing formulas or private keys into browser JavaScript. Put them behind a `server-only` action:

```js
const { definePolicy, createGateway, createClient } = require("./vibeslayer-policy-kit/src/index.js");

const policy = definePolicy({
  enabled: true,
  antiStealth: "strict",
  signingSecret: process.env.VS_SIGNING_SECRET,
  actions: {
    "pricing.quote": {
      mode: "server-only",
      allowedOrigins: ["https://app.example.com"],
      redactFields: ["costBasisUsd"],
      params: { plan: { type: "enum", values: ["starter", "pro", "enterprise"] } },
      handler: async ({ params }) => computeQuote(params.plan),
    },
  },
});

const gateway = createGateway(policy);
await gateway.listen(8090);

const client = createClient({
  baseUrl: "http://127.0.0.1:8090",
  origin: "https://app.example.com",
  leaseToken,
  antiStealth: "strict",
  telemetry: collectedBrowserTelemetry,
});
const quote = await client.invoke("pricing.quote", { plan: "enterprise" });
```

### Sealing client assets programmatically (`vibeslayer-suite`)

```js
const { webProduct } = require("./vibeslayer-suite/src/index.js");

const session = await webProduct.createBrowserEphemeralSession({
  antiStealth: "strict", // "off" | "balanced" | "strict"
  ticket: serverTicket,
});

await webProduct.verifyStealthAttestation({
  mode: "strict",
  headers: req.headers,
  attest: req.body.attest,
  ticket: serverTicket,
  publicKey: req.body.clientPublicKeySpkiB64,
});

const componentBytes = await webProduct.unsealWebAssetWithSession({
  vspkBytes,
  grant,
  session,
  expectedOrigin: "https://app.example.com",
  // Pin this public key in your app/build config; never read it from an untrusted grant.
  authorityPublicKeySpkiB64: PINNED_AUTHORITY_PUBLIC_KEY_SPKI_B64,
  antiStealth: "strict",
});
```

### Picking an `antiStealth` mode in the Node.js SDKs

| Mode | Best for | Trade-off |
| :--- | :--- | :--- |
| `off` | Local development and CI tests | No browser fingerprinting checks |
| `observe` | First rollout (`vibeslayer-policy-kit`) | Logs checks without blocking |
| `balanced` | Public consumer sites | Tolerates single-API privacy tweaks; blocks multi-signal anti-detect browsers |
| `strict` | Paid SaaS and high-value dashboards | Blocks headless UAs and requires a signed browser check; may block Tor Browser, Brave Aggressive Shields, or open DevTools |
