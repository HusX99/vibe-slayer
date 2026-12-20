# `vibeslayer-policy-kit` (`v2.8.0`)

[Back to README](../README.md) | [Web & Web Components Guide](../docs/web-and-web-components.md)

`vibeslayer-policy-kit` is a zero-dependency Node.js (`>= 20`) policy gateway that keeps sensitive business logic, pricing rules, and data on your server while validating every call's inputs, origin, and session grant. Supports cryptographic [VeilBreak](https://github.com/HusX99/veilbreak) upstream handoff verification (`veilbreakKey` / `verifyVeilBreakHandoff`), plus legacy standalone `antiStealth` checks (`off`, `observe`, `balanced`, `strict`).

## Protection modes

You declare each action directly in code using `definePolicy(...)`. Actions stay disabled until you set `enabled: true`.

| Mode | What runs where | Best for |
| :--- | :--- | :--- |
| **`server-only`** | Runs entirely on your server; validates typed params, origin, token scope, replay count, and rate limits, then strips private fields (`redactFields`) before sending JSON | Pricing engines, secret formulas, admin or billing APIs |
| **`public-preview`** | Serves only a coarse placeholder (such as a tiny 800-byte bounding-box `.glb` via `buildBoundingBoxPreviewGlb`) instead of the full asset | Public previews before login or purchase |
| **`client-sealed`** | Encrypts full asset bytes (`AES-256-GCM`) under an ephemeral P-256 ECDH + HKDF-SHA256 session key bound to the client's public key, action, `jti`, and origin (never returning a raw plaintext key in JSON) | Static bundles and assets that must run locally without leaking keys in HTTP logs or proxy captures |

Every action validates parameters against a strict schema (`int`, `number`, `string`, `boolean`, `enum`, `optional`). Unknown fields are rejected with `UNKNOWN_PARAM`.

## Example

```js
const { definePolicy, createGateway } = require("vibeslayer-policy-kit");

const policy = definePolicy({
  enabled: true,
  signingSecret: process.env.POLICY_SECRET,
  actions: {
    "pricing.quote": {
      mode: "server-only",
      requiredScopes: ["pricing:quote"],
      redactFields: ["costBasisUsd"],
      params: { seats: { type: "int", min: 1, max: 5000 } },
      handler: async ({ params }) => ({
        quoteUsd: params.seats * 49,
        costBasisUsd: params.seats * 12,
      }),
    },
  },
});

const gateway = createGateway(policy); // Mount with createNodeMiddleware or createFetchHandler
```

## VeilBreak upstream handoff (`veilbreakKey` / `verifyVeilBreakHandoff`)

When fronting the gateway with [VeilBreak](https://github.com/HusX99/veilbreak), configure `veilbreakKey` on `definePolicy` (matching VeilBreak's `>= 32`-byte `VEILBREAK_UPSTREAM_SIGN_KEY`) or call `verifyVeilBreakHandoff(key, headerValue, method, urlPath)` directly:

- Every `POST` action request is verified in constant time against `X-VeilBreak-Verified` (`VB_VERIFIED_V1`: `v1.<ts>.<hmac_sha256_hex>`, `+-30s` skew window) **before** action lookup, origin checks, or body buffering — unauthenticated calls fail closed with `403 VEILBREAK_HANDOFF_DENIED`.
- Pure browser CORS `OPTIONS` preflights remain exempt (they validate `allowedOrigins` and return `204` without executing any action handler).
- Standalone `antiStealth` header/attestation heuristics are legacy/deprecated when fronted by VeilBreak + `veilbreakKey` (a valid `X-VeilBreak-Verified` handoff short-circuits them automatically).

```js
const { definePolicy, verifyVeilBreakHandoff } = require("vibeslayer-policy-kit");

const policy = definePolicy({
  enabled: true,
  signingSecret: process.env.POLICY_SECRET,
  veilbreakKey: process.env.VS_VEILBREAK_KEY, // >= 32 UTF-8 bytes
  actions: { /* ... */ },
});
```

## Client-sealed ECDH unsealing

`client-sealed` actions fail closed (`400 CLIENT_PUBKEY_REQUIRED`) unless the caller supplies an uncompressed 65-byte NIST P-256 ephemeral public key (`0x04 || X || Y`, canonical base64 or base64url) via either the JSON body field `clientPubKeyB64` or the `x-vs-client-pub` header (supplying conflicting values fails closed with `400 INVALID_CLIENT_PUBKEY`).

- **Wire envelope (`keyExchange: "ecdh-p256-hkdf-sha256-v1"`):** Returns `{ ok, mode, keyExchange, aad, serverPubKeyB64, hkdfSalt, iv, tag, ciphertext }` — raw content keys are never transmitted in JSON.
- **HKDF-SHA256 transcript (`SubtleCrypto` / Node parity):** `info = "VS_PK_SEALED_V1|" || uint32be(utf8Len(aad)) || utf8(aad) || clientPub65 || serverPub65`, with percent-encoded AAD `v=<ver>;act=<action>;jti=<jti>;org=<origin>` bound to AES-256-GCM.
- **Helpers:** Use `createClient(...).invokeSealed(action, params)` for automatic ephemeral ECDH + AAD verification, `unsealClientSealedEnvelope(envelope, nodeEcdh)` in Node, or `import { unsealClientSealedEnvelopeWebCrypto } from "vibeslayer-policy-kit/browser"` in browsers (zero Node shims, zero `Buffer`, returns `Uint8Array`; Node 20+ callers may also import `unsealClientSealedEnvelopeWebCrypto` from `"vibeslayer-policy-kit"`).

## Security comparison

| Approach | Offline file theft | Attacker controlling live browser | Latency |
| :--- | :--- | :--- | :--- |
| **Unprotected client code** | Everything exposed | Everything exposed | None |
| **`client-sealed`** | Blocked (encrypted) | Readable once decrypted in memory | ~4.5 ms one-time unseal |
| **`server-only` + `public-preview`** | Blocked (only 800 B preview) | Blocked (secrets never reach client) | ~0.55 ms local HTTP call |

Why this matters: ephemeral P-256 ECDH key wrapping in `client-sealed` defeats passive proxy/HAR/log capture and offline replay, but once plaintext enters a browser that an attacker controls, hooks on `fetch`, `WebAssembly`, or WebGL can dump it regardless of code obfuscation. Put secrets you cannot afford to lose in `server-only`.

## Commands

```bash
npm test --prefix vibeslayer-policy-kit
npm run coverage --prefix vibeslayer-policy-kit
npm run bench --prefix vibeslayer-policy-kit
node vibeslayer-policy-kit/example.policy.js
```

## License

Apache License 2.0. See [LICENSE](./LICENSE).
