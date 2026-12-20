"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const {
  definePolicy,
  createGateway,
  createFetchHandler,
  createClient,
  buildBoundingBoxPreviewGlb,
  sealAssetAes256Gcm,
  unsealAssetAes256Gcm,
  unsealClientSealedEnvelope,
  unsealClientSealedEnvelopeWebCrypto,
} = require("../src/index.js");

const SAMPLE_GLB = path.resolve(
  __dirname,
  "../../vibeslayer-native-core/tests/fixtures/sample_mesh.glb"
);

function makeTestPolicy() {
  const masterSecret = crypto.randomBytes(32);
  const fullModelBytes = fs.readFileSync(SAMPLE_GLB);
  const previewGlb = buildBoundingBoxPreviewGlb(fullModelBytes, {
    generator: "vibeslayer-policy-kit/preview-0.6.0-beta.1",
    nodeName: "Releasable_Bounds_Preview",
  });

  return {
    masterSecret,
    fullModelBytes,
    previewGlb,
    policy: definePolicy({
      version: "0.6.0-beta.1",
      enabled: true,
      signingSecret: masterSecret,
      defaultLeaseTtlMs: 30_000,
      actions: {
        "model.preview": {
          mode: "public-preview",
          allowedOrigins: ["https://app.example.test"],
          params: {
            modelId: { type: "enum", values: ["white-exarch"] },
            lod: { type: "int", min: 0, max: 2 },
          },
          rateLimit: { max: 5, windowMs: 60_000 },
          handler: async () => ({
            contentType: "model/gltf-binary",
            body: previewGlb,
          }),
        },
        "quote.compute": {
          mode: "server-only",
          requiredScopes: ["quote:run"],
          allowedOrigins: ["https://app.example.test"],
          replayWindowMs: 15_000,
          maxUses: 1,
          rateLimit: { max: 2, windowMs: 60_000 },
          redactFields: ["internalMargin", "supplierKey"],
          params: {
            units: { type: "int", min: 1, max: 1000 },
            tier: { type: "enum", values: ["std", "pro"] },
            express: { type: "boolean", optional: true },
          },
          handler: async ({ params, subject }) => {
            const unitPrice = params.tier === "pro" ? 19 : 11;
            const rush = params.express ? 25 : 0;
            return {
              subject,
              totalUsd: params.units * unitPrice + rush,
              internalMargin: 0.67,
              supplierKey: "SERVER_PRIVATE_SUPPLIER_SECRET",
            };
          },
        },
        "model.sealed": {
          mode: "client-sealed",
          requiredScopes: ["asset:sealed"],
          allowedOrigins: ["https://app.example.test"],
          replayWindowMs: 15_000,
          maxUses: 1,
          rateLimit: { max: 3, windowMs: 60_000 },
          params: {
            assetId: { type: "enum", values: ["white-exarch-sealed"] },
          },
          handler: async () => ({
            assetBytes: Buffer.from("BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER"),
          }),
        },
      },
    }),
  };
}

test("disabled policy emits nothing until explicitly enabled", async () => {
  const { masterSecret } = makeTestPolicy();
  const policy = definePolicy({
    version: "0.6.0-beta.1",
    signingSecret: masterSecret,
    actions: {
      "ping.check": {
        mode: "server-only",
        params: {},
        handler: async () => ({ ok: true }),
      },
    },
  });
  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const res = await fetch(`${gateway.url}/v1/action/ping.check`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.code, "POLICY_DISABLED");
  } finally {
    await gateway.close();
  }
});

test("definePolicy rejects invalid action mode and malformed parameter schema", () => {
  assert.throws(
    () =>
      definePolicy({
        enabled: true,
        signingSecret: crypto.randomBytes(32),
        actions: {
          bad: { mode: "magic-unbreakable", params: {}, handler: async () => ({}) },
        },
      }),
    /Unsupported action mode/
  );
  assert.throws(
    () =>
      definePolicy({
        enabled: true,
        signingSecret: crypto.randomBytes(32),
        actions: {
          badParam: {
            mode: "server-only",
            params: { count: { type: "int", min: 10, max: 2 } },
            handler: async () => ({}),
          },
        },
      }),
    /Invalid min\/max/
  );
});

test("public-preview serves a valid coarse GLB that omits original meshopt geometry", async () => {
  const { policy, fullModelBytes, previewGlb } = makeTestPolicy();
  assert.equal(previewGlb.subarray(0, 4).toString("ascii"), "glTF");
  assert.equal(previewGlb.readUInt32LE(4), 2);
  assert.equal(previewGlb.readUInt32LE(8), previewGlb.length);
  assert.ok(previewGlb.length < 4096);
  assert.notEqual(
    crypto.createHash("sha256").update(previewGlb).digest("hex"),
    crypto.createHash("sha256").update(fullModelBytes).digest("hex")
  );
  assert.equal(previewGlb.includes(fullModelBytes.subarray(512, 1024)), false);

  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const client = createClient({
      baseUrl: gateway.url,
      origin: "https://app.example.test",
    });
    const out = await client.invokeBinary("model.preview", {
      modelId: "white-exarch",
      lod: 0,
    });
    assert.equal(Buffer.compare(out, previewGlb), 0);
  } finally {
    await gateway.close();
  }
});

test("server-only enforces per-action parameter rules, scope, origin, replay, rate limit, and field redaction", async () => {
  const { policy } = makeTestPolicy();
  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const lease = gateway.issueLease({
      subject: "acct_42",
      scopes: ["quote:run"],
      origin: "https://app.example.test",
      action: "quote.compute",
    });
    const client = createClient({
      baseUrl: gateway.url,
      origin: "https://app.example.test",
      leaseToken: lease,
    });

    await assert.rejects(
      () => client.invoke("quote.compute", { units: 0, tier: "pro" }),
      /PARAM_OUT_OF_RANGE/
    );
    await assert.rejects(
      () => client.invoke("quote.compute", { units: 2, tier: "pro", injected: 1 }),
      /UNKNOWN_PARAM/
    );

    const wrongOriginClient = createClient({
      baseUrl: gateway.url,
      origin: "https://evil.example.test",
      leaseToken: lease,
    });
    await assert.rejects(
      () => wrongOriginClient.invoke("quote.compute", { units: 2, tier: "pro" }),
      /ORIGIN_DENIED/
    );

    const ok = await client.invoke("quote.compute", {
      units: 3,
      tier: "pro",
      express: true,
    });
    assert.deepEqual(ok, { subject: "acct_42", totalUsd: 82 });
    assert.equal("internalMargin" in ok, false);
    assert.equal("supplierKey" in ok, false);

    await assert.rejects(
      () => client.invoke("quote.compute", { units: 3, tier: "pro" }),
      /LEASE_REPLAYED/
    );

    const lease2 = gateway.issueLease({
      subject: "acct_42",
      scopes: ["quote:run"],
      origin: "https://app.example.test",
      action: "quote.compute",
    });
    const ok2 = await createClient({
      baseUrl: gateway.url,
      origin: "https://app.example.test",
      leaseToken: lease2,
    }).invoke("quote.compute", { units: 1, tier: "std" });
    assert.deepEqual(ok2, { subject: "acct_42", totalUsd: 11 });

    const lease3 = gateway.issueLease({
      subject: "acct_42",
      scopes: ["quote:run"],
      origin: "https://app.example.test",
      action: "quote.compute",
    });
    await assert.rejects(
      () =>
        createClient({
          baseUrl: gateway.url,
          origin: "https://app.example.test",
          leaseToken: lease3,
        }).invoke("quote.compute", { units: 1, tier: "std" }),
      /RATE_LIMITED/
    );
  } finally {
    await gateway.close();
  }
});

test("forged, expired, and wrong-scope leases are rejected", async () => {
  const { policy } = makeTestPolicy();
  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const expired = gateway.issueLease({
      subject: "acct_42",
      scopes: ["quote:run"],
      origin: "https://app.example.test",
      action: "quote.compute",
      ttlMs: -50,
    });
    await assert.rejects(
      () =>
        createClient({
          baseUrl: gateway.url,
          origin: "https://app.example.test",
          leaseToken: expired,
        }).invoke("quote.compute", { units: 1, tier: "std" }),
      /LEASE_EXPIRED/
    );

    const wrongScope = gateway.issueLease({
      subject: "acct_42",
      scopes: ["other:scope"],
      origin: "https://app.example.test",
      action: "quote.compute",
    });
    await assert.rejects(
      () =>
        createClient({
          baseUrl: gateway.url,
          origin: "https://app.example.test",
          leaseToken: wrongScope,
        }).invoke("quote.compute", { units: 1, tier: "std" }),
      /SCOPE_DENIED/
    );

    const tampered = wrongScope.slice(0, -4) + "AAAA";
    await assert.rejects(
      () =>
        createClient({
          baseUrl: gateway.url,
          origin: "https://app.example.test",
          leaseToken: tampered,
        }).invoke("quote.compute", { units: 1, tier: "std" }),
      /BAD_SIGNATURE/
    );
  } finally {
    await gateway.close();
  }
});

test("client-sealed uses AES-256-GCM with AAD; offline ciphertext fails without key and unseals once authorized", async () => {
  const { policy } = makeTestPolicy();
  const plain = Buffer.from("TEST_PAYLOAD_ONLY_FOR_AUTHORIZED_SESSION");
  const key = crypto.randomBytes(32);
  const aad = "action=model.sealed;asset=white-exarch-sealed";
  const envelope = sealAssetAes256Gcm(plain, key, aad);

  assert.equal(envelope.ciphertext.includes(plain), false);
  assert.throws(
    () => unsealAssetAes256Gcm(envelope, crypto.randomBytes(32), aad),
    /Unsupported state or unable to authenticate data/
  );
  assert.throws(
    () => unsealAssetAes256Gcm(envelope, key, "wrong-aad"),
    /Unsupported state or unable to authenticate data/
  );
  assert.deepEqual(unsealAssetAes256Gcm(envelope, key, aad), plain);

  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const lease = gateway.issueLease({
      subject: "acct_99",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
    });
    const client = createClient({
      baseUrl: gateway.url,
      origin: "https://app.example.test",
      leaseToken: lease,
    });
    const unsealed = await client.invokeSealed("model.sealed", {
      assetId: "white-exarch-sealed",
    });
    assert.equal(
      unsealed.toString("utf8"),
      "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER"
    );

    // Regression: createClient with origin passed via extraHeaders['x-vs-origin'] validates AAD cleanly
    const extraOriginLease = gateway.issueLease({
      subject: "acct_extra_org",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
    });
    const extraOriginClient = createClient({
      baseUrl: gateway.url,
      leaseToken: extraOriginLease,
      extraHeaders: { "x-vs-origin": "https://app.example.test" },
    });
    const extraOrgUnsealed = await extraOriginClient.invokeSealed("model.sealed", {
      assetId: "white-exarch-sealed",
    });
    assert.equal(
      extraOrgUnsealed.toString("utf8"),
      "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER"
    );

    // Regression: client-sealed MUST fail closed without clientPubKeyB64 / invalid curve point
    // BEFORE lease auth (no auth-state oracle, no rate/jti burn), and MUST NEVER return plaintext leaseKey.
    const singleUseLease = gateway.issueLease({
      subject: "acct_ecdh",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
      maxUses: 1,
    });
    const missingKeyNoAuthRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: "Bearer forged.token",
      },
      body: JSON.stringify({ params: { assetId: "white-exarch-sealed" } }),
    });
    assert.equal(missingKeyNoAuthRes.status, 400);
    assert.equal((await missingKeyNoAuthRes.json()).code, "CLIENT_PUBKEY_REQUIRED");

    const badPointB64 = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0)]).toString("base64url");
    const badPointRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${singleUseLease}`,
      },
      body: JSON.stringify({ params: { assetId: "white-exarch-sealed" }, clientPubKeyB64: badPointB64 }),
    });
    assert.equal(badPointRes.status, 400);
    assert.equal((await badPointRes.json()).code, "INVALID_CLIENT_PUBKEY");

    // Non-string clientPubKeyB64 and conflicting body + header MUST fail closed with INVALID_CLIENT_PUBKEY
    const clientEcdh = crypto.createECDH("prime256v1");
    clientEcdh.generateKeys();
    const otherEcdh = crypto.createECDH("prime256v1");
    otherEcdh.generateKeys();
    const nonStrRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${singleUseLease}`,
        "x-vs-client-pub": clientEcdh.getPublicKey().toString("base64url"),
      },
      body: JSON.stringify({ params: { assetId: "white-exarch-sealed" }, clientPubKeyB64: 12345 }),
    });
    assert.equal(nonStrRes.status, 400);
    assert.equal((await nonStrRes.json()).code, "INVALID_CLIENT_PUBKEY");

    const conflictRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${singleUseLease}`,
        "x-vs-client-pub": otherEcdh.getPublicKey().toString("base64url"),
      },
      body: JSON.stringify({
        params: { assetId: "white-exarch-sealed" },
        clientPubKeyB64: clientEcdh.getPublicKey().toString("base64url"),
      }),
    });
    assert.equal(conflictRes.status, 400);
    assert.equal((await conflictRes.json()).code, "INVALID_CLIENT_PUBKEY");

    // Non-canonical trailing bits in 87th base64url char MUST be rejected
    const canonPub = clientEcdh.getPublicKey().toString("base64url");
    const lastCh = canonPub[canonPub.length - 1];
    const b64u = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const nonCanonPub = canonPub.slice(0, -1) + b64u[(b64u.indexOf(lastCh) ^ 1) & 63];
    const nonCanonRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${singleUseLease}`,
      },
      body: JSON.stringify({ params: { assetId: "white-exarch-sealed" }, clientPubKeyB64: nonCanonPub }),
    });
    assert.equal(nonCanonRes.status, 400);
    assert.equal((await nonCanonRes.json()).code, "INVALID_CLIENT_PUBKEY");

    // Same single-use lease MUST still succeed via x-vs-client-pub header & flat body params!
    const okRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${singleUseLease}`,
        "x-vs-client-pub": clientEcdh.getPublicKey().toString("base64url"),
      },
      body: JSON.stringify({ assetId: "white-exarch-sealed" }),
    });
    assert.equal(okRes.status, 200);
    const wire = await okRes.json();
    assert.equal("leaseKey" in wire, false, "client-sealed wire response must NEVER include plaintext leaseKey");
    assert.equal(wire.keyExchange, "ecdh-p256-hkdf-sha256-v1");
    assert.ok(typeof wire.serverPubKeyB64 === "string" && wire.serverPubKeyB64.length === 87);
    assert.ok(typeof wire.hkdfSalt === "string" && wire.hkdfSalt.length === 43);

    // Standard padded base64 clientPubKeyB64 + flat-body stripping on client-sealed
    const stdLease = gateway.issueLease({
      subject: "acct_std_b64",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
      maxUses: 1,
    });
    const stdRes = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${stdLease}`,
      },
      body: JSON.stringify({
        assetId: "white-exarch-sealed",
        clientPubKeyB64: clientEcdh.getPublicKey().toString("base64"),
      }),
    });
    assert.equal(stdRes.status, 200);
    const stdWire = await stdRes.json();
    assert.equal(
      unsealClientSealedEnvelope(stdWire, clientEcdh, stdWire.aad).toString("utf8"),
      "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER"
    );

    // server-only MUST still reject clientPubKeyB64 in flat bodies with UNKNOWN_PARAM
    const srvLease = gateway.issueLease({
      subject: "acct_srv",
      scopes: ["quote:run"],
      origin: "https://app.example.test",
      action: "quote.compute",
    });
    const srvBadRes = await fetch(`${gateway.url}/v1/action/quote.compute`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example.test",
        authorization: `Bearer ${srvLease}`,
      },
      body: JSON.stringify({ units: 1, tier: "std", clientPubKeyB64: canonPub }),
    });
    assert.equal(srvBadRes.status, 400);
    assert.equal((await srvBadRes.json()).code, "UNKNOWN_PARAM");

    // Envelope unseal negative cases (wrong key, wrong expectedAad, unsupported keyExchange, garbage salt, off-curve server key, uninit ECDH)
    assert.throws(() => unsealClientSealedEnvelope(wire, otherEcdh), /unable to authenticate/i);
    assert.throws(() => unsealClientSealedEnvelope(wire, clientEcdh, wire.aad + ";x"), /AAD_MISMATCH/);
    assert.throws(() => unsealClientSealedEnvelope({ ...wire, keyExchange: "legacy" }, clientEcdh), /UNSUPPORTED_KEY_EXCHANGE/);
    assert.throws(() => unsealClientSealedEnvelope({ ...wire, aad: "" }, clientEcdh), /INVALID_SEALED_ENVELOPE/);
    assert.throws(() => unsealClientSealedEnvelope({ ...wire, hkdfSalt: "!!!" + wire.hkdfSalt }, clientEcdh), /INVALID_SEALED_ENVELOPE/);
    assert.throws(() => unsealClientSealedEnvelope({ ...wire, serverPubKeyB64: badPointB64 }, clientEcdh), /INVALID_SEALED_ENVELOPE/);
    assert.throws(() => unsealClientSealedEnvelope(wire, crypto.createECDH("prime256v1")), /INVALID_CLIENT_ECDH/);
    assert.throws(
      () => unsealClientSealedEnvelope({ ...wire, hkdfSalt: crypto.randomBytes(32).toString("base64url") }, clientEcdh),
      /unable to authenticate/i
    );
    const decrypted = unsealClientSealedEnvelope(wire, clientEcdh, wire.aad);
    assert.equal(decrypted.toString("utf8"), "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER");

    // Browser WebCrypto (SubtleCrypto) interop + createFetchHandler client-sealed round-trip
    const webKp = await globalThis.crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"]
    );
    const webPubRaw = Buffer.from(await globalThis.crypto.subtle.exportKey("raw", webKp.publicKey));
    const webLease = gateway.issueLease({
      subject: "acct_webcrypto",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
      maxUses: 1,
    });
    const fetchHandler = createFetchHandler(gateway);
    const fetchResp = await fetchHandler(
      new Request("http://127.0.0.1/v1/action/model.sealed", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://app.example.test",
          authorization: `Bearer ${webLease}`,
          "x-vs-client-pub": webPubRaw.toString("base64url"),
        },
        body: JSON.stringify({ params: { assetId: "white-exarch-sealed" } }),
      })
    );
    assert.equal(fetchResp.status, 200);
    const webWire = await fetchResp.json();
    assert.equal("leaseKey" in webWire, false);
    const webPlain = await unsealClientSealedEnvelopeWebCrypto(webWire, webKp, webWire.aad);
    assert.equal(webPlain.toString("utf8"), "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER");

    // Browser-only pure ESM entrypoint (`vibeslayer-policy-kit/browser`) has zero Node builtins/Buffer and returns Uint8Array
    const browserSrc = fs.readFileSync(path.resolve(__dirname, "../src/browser.mjs"), "utf8");
    const browserCodeOnly = browserSrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
    assert.equal(browserCodeOnly.includes("node:"), false, "browser.mjs must not import Node builtins");
    assert.equal(/\bBuffer\b/.test(browserCodeOnly), false, "browser.mjs must not reference Node Buffer");
    const browserMod = await import("../src/browser.mjs");
    const browserPlain = await browserMod.unsealClientSealedEnvelopeWebCrypto(webWire, webKp, webWire.aad);
    assert.ok(browserPlain instanceof Uint8Array && !Buffer.isBuffer(browserPlain));
    assert.equal(new TextDecoder().decode(browserPlain), "BOUNDED_CLIENT_ASSET_BYTES_FOR_AUTHORIZED_VIEWER");

    // Oversized AAD producing > 1024-byte HKDF info MUST be rejected cleanly in both unsealers
    const hugeAad = `v=2.8.0;act=${"a".repeat(950)};jti=1;org=https://app.example.test`;
    assert.throws(
      () => unsealClientSealedEnvelope({ ...wire, aad: hugeAad }, clientEcdh, hugeAad),
      /INVALID_SEALED_ENVELOPE/
    );
    await assert.rejects(
      () => browserMod.unsealClientSealedEnvelopeWebCrypto({ ...webWire, aad: hugeAad }, webKp, hugeAad),
      /INVALID_SEALED_ENVELOPE/
    );

    // Oversized action name (> 1024-byte HKDF info) MUST reject with 400 SEALED_METADATA_TOO_LARGE
    // BEFORE handler execution and BEFORE burning single-use lease jti
    const longActName = "资".repeat(100);
    let longHandlerCalled = false;
    const longPolicy = definePolicy({
      version: "2.8.0",
      enabled: true,
      signingSecret: crypto.randomBytes(32),
      actions: {
        [longActName]: {
          mode: "client-sealed",
          maxUses: 1,
          params: {},
          handler: async () => {
            longHandlerCalled = true;
            return { assetBytes: Buffer.from("NEVER_REACHED") };
          },
        },
      },
    });
    const longGw = createGateway(longPolicy);
    const longFetch = createFetchHandler(longGw);
    try {
      const longLease = longGw.issueLease({ subject: "u_long", action: longActName, maxUses: 1 });
      const callLong = () =>
        longFetch(
          new Request(`http://127.0.0.1/v1/action/${encodeURIComponent(longActName)}`, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${longLease}`,
              "x-vs-client-pub": clientEcdh.getPublicKey().toString("base64url"),
            },
            body: "{}",
          })
        );
      const longRes1 = await callLong();
      assert.equal(longRes1.status, 400);
      assert.equal((await longRes1.json()).code, "SEALED_METADATA_TOO_LARGE");
      assert.equal(longHandlerCalled, false, "handler must not execute when HKDF info exceeds 1024B");
      // Second call with same single-use lease still gets 400 (NOT 409 LEASE_REPLAYED)
      const longRes2 = await callLong();
      assert.equal(longRes2.status, 400);
      assert.equal((await longRes2.json()).code, "SEALED_METADATA_TOO_LARGE");
    } finally {
      await longGw.close();
    }

    // AAD delimiter injection / cross-action / cross-jti substitution MUST be rejected by invokeSealed
    const victimLease = gateway.issueLease({
      subject: "victim",
      scopes: ["asset:sealed"],
      origin: "https://app.example.test",
      action: "model.sealed",
    });
    const spoofedFetch = async () =>
      new Response(
        JSON.stringify({
          ...wire,
          aad: `v=2.8.0;act=other.action;jti=attacker_jti;org=${encodeURIComponent("https://x;act=model.sealed;x=1")}`,
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    await assert.rejects(
      () =>
        createClient({
          baseUrl: gateway.url,
          origin: "https://app.example.test",
          leaseToken: victimLease,
          fetchImpl: spoofedFetch,
        }).invokeSealed("model.sealed", { assetId: "white-exarch-sealed" }),
      /AAD_MISMATCH/
    );

    // CORS preflight allows x-vs-client-pub
    const preflight = await fetch(`${gateway.url}/v1/action/model.sealed`, {
      method: "OPTIONS",
      headers: { origin: "https://app.example.test" },
    });
    assert.equal(preflight.status, 204);
    assert.match(preflight.headers.get("access-control-allow-headers") || "", /x-vs-client-pub/);
  } finally {
    await gateway.close();
  }
});

test("parameter validation, HTTP error paths, GLB edge cases, and body limits behave deterministically", async () => {
  assert.throws(() => definePolicy(null), /INVALID_POLICY/);
  assert.throws(
    () => definePolicy({ signingSecret: "short", actions: { a: { mode: "server-only", handler: async () => ({}) } } }),
    /signingSecret/
  );
  assert.throws(
    () => definePolicy({ signingSecret: "x".repeat(32), actions: {} }),
    /At least one action/
  );
  assert.throws(
    () =>
      definePolicy({
        signingSecret: "x".repeat(32),
        actions: { a: { mode: "server-only", handler: null } },
      }),
    /requires handler/
  );
  assert.throws(
    () =>
      definePolicy({
        signingSecret: "x".repeat(32),
        actions: {
          a: {
            mode: "server-only",
            params: { s: { type: "string", minLength: 5, maxLength: 2 } },
            handler: async () => ({}),
          },
        },
      }),
    /Invalid minLength\/maxLength/
  );
  assert.throws(
    () =>
      definePolicy({
        signingSecret: "x".repeat(32),
        actions: {
          a: {
            mode: "server-only",
            params: { e: { type: "enum", values: [] } },
            handler: async () => ({}),
          },
        },
      }),
    /non-empty values/
  );
  assert.throws(
    () =>
      definePolicy({
        signingSecret: "x".repeat(32),
        actions: {
          a: {
            mode: "server-only",
            params: { u: { type: "bogus" } },
            handler: async () => ({}),
          },
        },
      }),
    /Unsupported param type/
  );
  assert.throws(() => buildBoundingBoxPreviewGlb(Buffer.from("not-a-glb")), /INVALID_GLB/);
  assert.throws(() => sealAssetAes256Gcm(Buffer.from("a"), Buffer.alloc(16)), /32-byte key/);

  const minimalJson = Buffer.from(JSON.stringify({ asset: { version: "2.0" } }), "utf8");
  const padJson = Buffer.concat([minimalJson, Buffer.alloc((4 - (minimalJson.length % 4)) % 4, 0x20)]);
  const minimalGlb = Buffer.alloc(20 + padJson.length);
  minimalGlb.write("glTF", 0, "ascii");
  minimalGlb.writeUInt32LE(2, 4);
  minimalGlb.writeUInt32LE(minimalGlb.length, 8);
  minimalGlb.writeUInt32LE(padJson.length, 12);
  minimalGlb.writeUInt32LE(0x4e4f534a, 16);
  padJson.copy(minimalGlb, 20);
  const fallbackPreview = buildBoundingBoxPreviewGlb(minimalGlb);
  assert.equal(fallbackPreview.subarray(0, 4).toString("ascii"), "glTF");

  const policy = definePolicy({
    enabled: true,
    signingSecret: "s".repeat(32),
    maxBodyBytes: 128,
    actions: {
      "check.types": {
        mode: "server-only",
        params: {
          ratio: { type: "number", min: 0.1, max: 1.5 },
          tag: { type: "string", minLength: 2, maxLength: 8, pattern: /^[a-z0-9_-]+$/ },
          flag: { type: "boolean" },
          count: { type: "int", min: 1, max: 5 },
        },
        handler: async ({ params }) => params,
      },
      "sealed.json": {
        mode: "client-sealed",
        redactFields: ["secretField"],
        params: {},
        handler: async () => ({ visible: 1, secretField: "HIDDEN" }),
      },
    },
  });

  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const r404 = await fetch(`${gateway.url}/unknown`, { method: "GET" });
    assert.equal(r404.status, 404);

    const rUnknownAct = await fetch(`${gateway.url}/v1/action/nope`, {
      method: "POST",
      body: "{}",
    });
    assert.equal(rUnknownAct.status, 404);

    const rBadJson = await fetch(`${gateway.url}/v1/action/check.types`, {
      method: "POST",
      body: "{bad",
    });
    assert.equal(rBadJson.status, 400);

    const rTooBig = await fetch(`${gateway.url}/v1/action/check.types`, {
      method: "POST",
      body: JSON.stringify({ pad: "x".repeat(300) }),
    });
    assert.equal(rTooBig.status, 413);

    const rNoLease = await fetch(`${gateway.url}/v1/action/check.types`, {
      method: "POST",
      body: JSON.stringify({ params: { ratio: 0.5, tag: "ab", flag: true, count: 1 } }),
    });
    assert.equal(rNoLease.status, 401);

    const wrongActionLease = gateway.issueLease({
      subject: "u1",
      action: "sealed.json",
    });
    const cWrongAct = createClient({ baseUrl: gateway.url, leaseToken: wrongActionLease });
    await assert.rejects(
      () => cWrongAct.invoke("check.types", { ratio: 0.5, tag: "ab", flag: true, count: 1 }),
      /ACTION_MISMATCH/
    );

    const cJsonSealed = createClient({ baseUrl: gateway.url, leaseToken: wrongActionLease });
    const unsealedJson = JSON.parse((await cJsonSealed.invokeSealed("sealed.json", {})).toString("utf8"));
    assert.deepEqual(unsealedJson, { visible: 1 });

    const makeClient = () =>
      createClient({
        baseUrl: gateway.url,
        leaseToken: gateway.issueLease({ subject: "u1", action: "check.types", maxUses: 10 }),
      });
    const client = makeClient();
    await assert.rejects(() => client.invoke("check.types", []), /BAD_PARAMS/);
    await assert.rejects(() => client.invoke("check.types", { ratio: 0.5, tag: "ab", flag: true }), /MISSING_PARAM/);
    await assert.rejects(
      () => client.invoke("check.types", { ratio: "bad", tag: "ab", flag: true, count: 1 }),
      /BAD_PARAM_TYPE/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 9.9, tag: "ab", flag: true, count: 1 }),
      /PARAM_OUT_OF_RANGE/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 0.5, tag: 123, flag: true, count: 1 }),
      /BAD_PARAM_TYPE/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 0.5, tag: "a", flag: true, count: 1 }),
      /PARAM_OUT_OF_RANGE/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 0.5, tag: "BAD!", flag: true, count: 1 }),
      /PARAM_PATTERN_MISMATCH/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 0.5, tag: "ab", flag: "no", count: 1 }),
      /BAD_PARAM_TYPE/
    );
    await assert.rejects(
      () => client.invoke("check.types", { ratio: 0.5, tag: "ab", flag: true, count: 1.5 }),
      /BAD_PARAM_TYPE/
    );
  } finally {
    await gateway.close();
  }
});

test("antiStealth strict/balanced denies CloakBrowser invariants and headless headers on Web Component actions", async () => {
  const policy = definePolicy({
    enabled: true,
    antiStealth: "strict",
    signingSecret: crypto.randomBytes(32),
    actions: {
      "wc.render": {
        mode: "server-only",
        allowedOrigins: ["https://wc.example.test"],
        params: { widget: { type: "string", minLength: 1, maxLength: 64 } },
        handler: async ({ params }) => ({ html: `<vs-card>${params.widget}</vs-card>` }),
      },
    },
  });
  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const mkLease = () =>
      gateway.issueLease({
        subject: "wc_user",
        origin: "https://wc.example.test",
        action: "wc.render",
        maxUses: 5,
      });

    // 1. CloakBrowser telemetry rejected client-side before even touching server
    const cloakClient = createClient({
      baseUrl: gateway.url,
      origin: "https://wc.example.test",
      leaseToken: mkLease(),
      antiStealth: "strict",
      telemetry: {
        canvas2dUniqueColors: 5,
        webglClearUniqueColors: 5,
        silentAudioNonZeroSamples: 512,
        domRectSubpixelDrift: true,
        osFontLie: true,
        platform: "Win32",
      },
    });
    await assert.rejects(() => cloakClient.invoke("wc.render", { widget: "pro" }), /STEALTH_BROWSER_DENIED/);

    // 2. Client skipping attestation rejected server-side with 403 STEALTH_ATTEST_REQUIRED
    const noAttestClient = createClient({
      baseUrl: gateway.url,
      origin: "https://wc.example.test",
      leaseToken: mkLease(),
      antiStealth: "off",
    });
    await assert.rejects(() => noAttestClient.invoke("wc.render", { widget: "pro" }), /STEALTH_ATTEST_REQUIRED/);

    // 3. HeadlessChrome User-Agent rejected server-side with 403 AUTOMATION_DENIED
    const headlessClient = createClient({
      baseUrl: gateway.url,
      origin: "https://wc.example.test",
      leaseToken: mkLease(),
      antiStealth: "strict",
      telemetry: { platform: "Linux x86_64" },
      extraHeaders: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/158.0.0.0" },
    });
    await assert.rejects(() => headlessClient.invoke("wc.render", { widget: "pro" }), /AUTOMATION_DENIED/);

    // 4. Clean real Chrome telemetry + consistent UA succeeds cleanly
    const cleanClient = createClient({
      baseUrl: gateway.url,
      origin: "https://wc.example.test",
      leaseToken: mkLease(),
      antiStealth: "strict",
      telemetry: {
        canvas2dUniqueColors: 1,
        webglClearUniqueColors: 1,
        silentAudioNonZeroSamples: 0,
        domRectSubpixelDrift: false,
        osFontLie: false,
        platform: "Linux x86_64",
      },
      extraHeaders: {
        "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
        "sec-ch-ua-platform": '"Linux"',
      },
    });
    const out = await cleanClient.invoke("wc.render", { widget: "pro" });
    assert.deepEqual(out, { html: "<vs-card>pro</vs-card>" });
  } finally {
    await gateway.close();
  }
});


test("v2 observe mode, onDecision audit hook, and reusable Node/Fetch middleware adapters", async () => {
  const {
    createNodeMiddleware,
    createFetchHandler,
    verifyStealthRequest,
  } = require("../src/index.js");

  const decisions = [];
  const secret = crypto.randomBytes(32);
  const policy = definePolicy({
    version: "2.8.0",
    enabled: true,
    antiStealth: "observe",
    signingSecret: secret,
    onDecision: (ev) => decisions.push(ev),
    actions: {
      "catalog.read": {
        mode: "server-only",
        requiredScopes: ["catalog:read"],
        allowedOrigins: ["https://shop.example.test"],
        maxUses: 5,
        params: { sku: { type: "string", minLength: 1, maxLength: 32 } },
        handler: async ({ params }) => ({ sku: params.sku, priceUsd: 49 }),
      },
    },
  });

  // observe mode MUST score suspicious headers without blocking privacy/edge browsers
  const obs = verifyStealthRequest({
    mode: "observe",
    headers: { "user-agent": "Mozilla/5.0 HeadlessChrome/130.0" },
    actionName: "catalog.read",
    origin: "https://shop.example.test",
  });
  assert.equal(obs.blocked, false);
  assert.ok(obs.riskScore >= 4);
  assert.ok(obs.signals.includes("AUTOMATION_HEADER_MARKER"));

  const gateway = createGateway(policy);
  const lease = gateway.issueLease({
    subject: "buyer-9",
    scopes: ["catalog:read"],
    origin: "https://shop.example.test",
    action: "catalog.read",
    maxUses: 5,
  });

  // Web Fetch API adapter (Cloudflare Workers / Deno / Next.js Route Handler)
  const fetchHandler = createFetchHandler(gateway);
  const req = new Request("https://edge.example.test/v1/action/catalog.read", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "https://shop.example.test",
      authorization: `Bearer ${lease}`,
      "user-agent": "Mozilla/5.0 HeadlessChrome/130.0",
    },
    body: JSON.stringify({ params: { sku: "watch-pro" } }),
  });
  const res = await fetchHandler(req);
  assert.equal(res.status, 200);
  // Loop 3 HIGH-5: POST responses MUST emit Access-Control-Allow-Origin & Vary: Origin for allowed origins!
  assert.equal(res.headers.get("access-control-allow-origin"), "https://shop.example.test");
  assert.equal(res.headers.get("vary"), "Origin");
  // Loop 3 MED-10: non-12-byte GCM IV must be rejected cleanly
  assert.throws(
    () => unsealAssetAes256Gcm({ iv: Buffer.from([1]), tag: Buffer.alloc(16), ciphertext: Buffer.alloc(1) }, Buffer.alloc(32)),
    /12-byte IV/
  );
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.data.sku, "watch-pro");
  assert.ok(decisions.some((d) => d.action === "catalog.read" && d.riskScore >= 4 && d.blocked === false));

  // Express/Node middleware adapter delegates unrelated routes to next()
  const mw = createNodeMiddleware(gateway);
  let nextCalled = false;
  mw({ url: "/healthz" }, {}, () => { nextCalled = true; });
  assert.equal(nextCalled, true);

  // Loop 2 regression: OPTIONS CORS preflight through createFetchHandler -> 204
  const optRes = await fetchHandler(
    new Request("https://edge.example.test/v1/action/catalog.read", {
      method: "OPTIONS",
      headers: {
        origin: "https://shop.example.test",
        "access-control-request-method": "POST",
      },
    })
  );
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get("access-control-allow-origin"), "https://shop.example.test");

  // Loop 2 regression: prototype property action names must return 404, never crash
  for (const protoName of ["__proto__", "toString", "constructor"]) {
    const pRes = await fetchHandler(
      new Request(`https://edge.example.test/v1/action/${protoName}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      })
    );
    assert.equal(pRes.status, 404);
  }

  // Loop 2 regression: streaming Web Fetch body > maxBodyBytes -> 413 without OOM
  const tinyPolicy = definePolicy({
    enabled: true,
    signingSecret: secret,
    maxBodyBytes: 64,
    actions: {
      "catalog.read": {
        mode: "public-preview",
        params: {},
        handler: async () => ({ ok: true }),
      },
    },
  });
  const tinyGw = createGateway(tinyPolicy);
  const tinyFetch = createFetchHandler(tinyGw);
  const bigRes = await tinyFetch(
    new Request("https://edge.example.test/v1/action/catalog.read", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pad: "A".repeat(256) }),
    })
  );
  assert.equal(bigRes.status, 413);
  await tinyGw.close();

  await gateway.close();
});

test("VB_VERIFIED_V1 handoff verification: wire parity, skew, key bounds, verifyStealthRequest, and gateway", async () => {
  const {
    verifyVeilBreakHandoff,
    verifyStealthRequest,
    createFetchHandler,
  } = require("../src/index.js");

  const signVb = (key, ts, method, rawPath) => {
    const mac = crypto
      .createHmac("sha256", Buffer.isBuffer(key) ? key : Buffer.from(key, "utf8"))
      .update(`VB_VERIFIED_V1|${ts}|${method.toUpperCase()}|${rawPath}`, "utf8")
      .digest("hex");
    return `v1.${ts}.${mac}`;
  };

  // 1. Exact cross-language deterministic vector (matches Rust crates/vs-server)
  const vecKey = ["01234567", "89abcdef"].join("").repeat(2);
  const vecTs = 1700000000;
  const vecHdr = "v1.1700000000.11ee1bdaa5181578384aa1289e9339bf354f84f0339f341c517c38295cf83bde";
  assert.equal(signVb(vecKey, vecTs, "POST", "/__vibeslayer/lease"), vecHdr);
  assert.equal(
    verifyVeilBreakHandoff(vecKey, vecHdr, "post", "/__vibeslayer/lease?foo=bar", { nowSec: vecTs }),
    true
  );
  // Accept Buffer & Uint8Array keys and +-30s skew boundary
  assert.equal(
    verifyVeilBreakHandoff(Buffer.from(vecKey, "utf8"), vecHdr, "POST", "/__vibeslayer/lease", { nowSec: vecTs + 30 }),
    true
  );
  assert.equal(
    verifyVeilBreakHandoff(new Uint8Array(Buffer.from(vecKey, "utf8")), vecHdr, "POST", "/__vibeslayer/lease", { nowSec: vecTs - 30 }),
    true
  );

  // 2. Reject expired/future skew (> 30s), tampered MAC, uppercase MAC, wrong path/method, malformed, < 32B key
  assert.equal(verifyVeilBreakHandoff(vecKey, vecHdr, "POST", "/__vibeslayer/lease", { nowSec: vecTs + 31 }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, vecHdr, "POST", "/__vibeslayer/lease", { nowSec: vecTs - 31 }), false);
  const tampered = vecHdr.slice(0, -1) + (vecHdr.endsWith("0") ? "1" : "0");
  assert.equal(verifyVeilBreakHandoff(vecKey, tampered, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  const upperMac = `v1.${vecTs}.${vecHdr.split(".")[2].toUpperCase()}`;
  assert.equal(verifyVeilBreakHandoff(vecKey, upperMac, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, vecHdr, "GET", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, vecHdr, "POST", "/other", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, vecHdr.replace("v1.", "v2."), "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, [vecHdr], "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, null, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(
    verifyVeilBreakHandoff(vecKey, `v1.12345678901234567.${"a".repeat(64)}`, "POST", "/__vibeslayer/lease", { nowSec: vecTs }),
    false
  );
  const shortKey = "short-key-under-32-bytes";
  const shortHdr = signVb(shortKey, vecTs, "POST", "/__vibeslayer/lease");
  assert.equal(verifyVeilBreakHandoff(shortKey, shortHdr, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  // UTF-8 byte-length boundary: 16 x 2-byte chars == 32 bytes (accepted), 15 x 2-byte chars == 30 bytes (rejected)
  const utf8Key32 = "é".repeat(16);
  const utf8Hdr = signVb(utf8Key32, vecTs, "GET", "/");
  assert.equal(verifyVeilBreakHandoff(utf8Key32, utf8Hdr, "GET", "/", { nowSec: vecTs }), true);
  assert.equal(verifyVeilBreakHandoff("é".repeat(15), signVb("é".repeat(15), vecTs, "GET", "/"), "GET", "/", { nowSec: vecTs }), false);

  // Leading-zero timestamps and surrounding whitespace MUST be rejected (strict canonical wire format)
  const leadZeroTs = `0${vecTs}`;
  const leadZeroMac = crypto
    .createHmac("sha256", Buffer.from(vecKey, "utf8"))
    .update(`VB_VERIFIED_V1|${leadZeroTs}|POST|/__vibeslayer/lease`, "utf8")
    .digest("hex");
  assert.equal(
    verifyVeilBreakHandoff(vecKey, `v1.${leadZeroTs}.${leadZeroMac}`, "POST", "/__vibeslayer/lease", { nowSec: vecTs }),
    false
  );
  const dblZeroMac = crypto
    .createHmac("sha256", Buffer.from(vecKey, "utf8"))
    .update("VB_VERIFIED_V1|00|POST|/__vibeslayer/lease", "utf8")
    .digest("hex");
  assert.equal(
    verifyVeilBreakHandoff(vecKey, `v1.00.${dblZeroMac}`, "POST", "/__vibeslayer/lease", { nowSec: 0 }),
    false
  );
  assert.equal(
    verifyVeilBreakHandoff(vecKey, signVb(vecKey, 0, "POST", "/__vibeslayer/lease"), "POST", "/__vibeslayer/lease", { nowSec: 0 }),
    true
  );
  assert.equal(verifyVeilBreakHandoff(vecKey, ` ${vecHdr}`, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);
  assert.equal(verifyVeilBreakHandoff(vecKey, `${vecHdr} `, "POST", "/__vibeslayer/lease", { nowSec: vecTs }), false);

  // 3. verifyStealthRequest with optional veilbreakKey (including duplicate case-variant header fail-closed)
  assert.throws(
    () =>
      verifyStealthRequest({
        mode: "off",
        headers: {},
        veilbreakKey: "too-short",
        method: "POST",
        urlPath: "/v1/action/quote",
      }),
    (err) => err && err.status === 500 && err.code === "INVALID_POLICY"
  );
  assert.throws(
    () =>
      verifyStealthRequest({
        mode: "off",
        headers: {},
        veilbreakKey: vecKey,
        method: "POST",
        urlPath: "/v1/action/quote",
        nowSec: vecTs,
      }),
    (err) => err && err.status === 403 && err.code === "VEILBREAK_HANDOFF_DENIED"
  );
  assert.throws(
    () =>
      verifyStealthRequest({
        mode: "strict",
        headers: {
          "X-VeilBreak-Verified": vecHdr,
          "x-veilbreak-verified": vecHdr,
        },
        attest: null,
        veilbreakKey: vecKey,
        method: "POST",
        urlPath: "/__vibeslayer/lease",
        nowSec: vecTs,
      }),
    (err) => err && err.status === 403 && err.code === "VEILBREAK_HANDOFF_DENIED"
  );
  const okStealth = verifyStealthRequest({
    mode: "strict",
    headers: { "X-VeilBreak-Verified": vecHdr },
    attest: null,
    veilbreakKey: vecKey,
    method: "POST",
    urlPath: "/__vibeslayer/lease",
    nowSec: vecTs,
  });
  assert.equal(okStealth.blocked, false);
  assert.equal(okStealth.veilbreakVerified, true);
  assert.ok(okStealth.signals.includes("VEILBREAK_VERIFIED"));

  // 4. definePolicy({ veilbreakKey }) fails closed on < 32B key and enforces X-VeilBreak-Verified end-to-end
  assert.throws(
    () =>
      definePolicy({
        enabled: true,
        signingSecret: crypto.randomBytes(32),
        veilbreakKey: "under-32-bytes",
        actions: { ping: { mode: "public-preview", handler: () => ({ ok: true }) } },
      }),
    /veilbreakKey must be at least 32 bytes/
  );
  const vbSecret = "policy-kit-gateway-vb-key-32byte";
  const vbPolicy = definePolicy({
    enabled: true,
    signingSecret: crypto.randomBytes(32),
    veilbreakKey: vbSecret,
    actions: {
      ping: {
        mode: "public-preview",
        allowedOrigins: ["https://app.example"],
        params: {},
        handler: async () => ({ pong: true }),
      },
    },
  });
  const vbGw = createGateway(vbPolicy);
  const vbFetch = createFetchHandler(vbGw);
  try {
    // 4a. Pure CORS OPTIONS preflight is allowed under veilbreakKey for allowlisted origins (204)
    //     and rejected with 403 ORIGIN_DENIED for unallowlisted origins
    const optAllowed = await vbFetch(
      new Request("https://edge.example/v1/action/ping", {
        method: "OPTIONS",
        headers: {
          origin: "https://app.example",
          "access-control-request-method": "POST",
        },
      })
    );
    assert.equal(optAllowed.status, 204);
    assert.equal(optAllowed.headers.get("access-control-allow-origin"), "https://app.example");

    const optDenied = await vbFetch(
      new Request("https://edge.example/v1/action/ping", {
        method: "OPTIONS",
        headers: {
          origin: "https://evil.example",
          "access-control-request-method": "POST",
        },
      })
    );
    assert.equal(optDenied.status, 403);
    assert.equal((await optDenied.json()).code, "ORIGIN_DENIED");

    // 4b. Unauthenticated POST to UNKNOWN action returns 403 VEILBREAK_HANDOFF_DENIED (NOT 404!)
    //     AND does NOT buffer or read the request body stream!
    let bodyPulled = false;
    const spyStream = new ReadableStream(
      {
        pull(controller) {
          bodyPulled = true;
          controller.enqueue(new TextEncoder().encode('{"huge":"payload"}'));
          controller.close();
        },
      },
      { highWaterMark: 0 }
    );
    const spyReq = new Request("https://edge.example/v1/action/does.not.exist", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: spyStream,
      duplex: "half",
    });
    const resUnknownUnauth = await vbFetch(spyReq);
    assert.equal(resUnknownUnauth.status, 403);
    assert.equal((await resUnknownUnauth.json()).code, "VEILBREAK_HANDOFF_DENIED");
    assert.equal(bodyPulled, false, "unauthenticated POST must not buffer or read request body");
    assert.equal(spyReq.bodyUsed, false, "unauthenticated POST must leave Request.bodyUsed false");

    // 4c. Same top-of-dispatch check directly via handleNodeRequest (including duplicate case-variant headers)
    const nowSec = Math.floor(Date.now() / 1000);
    const goodGwHdr = signVb(vbSecret, nowSec, "POST", "/v1/action/ping");
    let nodeBodyRead = false;
    const mockNodeReq = {
      method: "POST",
      url: "/v1/action/ping",
      headers: {
        "X-VeilBreak-Verified": goodGwHdr,
        "x-veilbreak-verified": goodGwHdr,
      },
      on(ev) {
        if (ev === "data") nodeBodyRead = true;
      },
    };
    const nodeResp = await new Promise((resolve) => {
      let status = 0;
      let out = "";
      const mockNodeRes = {
        headersSent: false,
        writeHead(code) {
          status = code;
          this.headersSent = true;
        },
        end(data) {
          out += data ? String(data) : "";
          resolve({ status, body: JSON.parse(out) });
        },
      };
      vbGw.handleNodeRequest(mockNodeReq, mockNodeRes);
    });
    assert.equal(nodeResp.status, 403);
    assert.equal(nodeResp.body.code, "VEILBREAK_HANDOFF_DENIED");
    assert.equal(nodeBodyRead, false);

    const resMissing = await vbFetch(
      new Request("https://edge.example/v1/action/ping", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://app.example" },
        body: "{}",
      })
    );
    assert.equal(resMissing.status, 403);

    const resOk = await vbFetch(
      new Request("https://edge.example/v1/action/ping?trace=1", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://app.example",
          "X-VeilBreak-Verified": goodGwHdr,
        },
        body: "{}",
      })
    );
    assert.equal(resOk.status, 200);
    const data = await resOk.json();
    assert.deepEqual(data, { ok: true, data: { pong: true } });

    // 4d. Verified VeilBreak handoff skips legacy x-vs-attest JSON parsing (malformed legacy header ignored)
    const resLegacyIgnored = await vbFetch(
      new Request("https://edge.example/v1/action/ping", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://app.example",
          "X-VeilBreak-Verified": goodGwHdr,
          "x-vs-attest": "{not-valid-json",
        },
        body: "{}",
      })
    );
    assert.equal(resLegacyIgnored.status, 200);
    assert.deepEqual(await resLegacyIgnored.json(), { ok: true, data: { pong: true } });

    // 4e. Single arrival timestamp across pre-read and dispatch checks: 30s-skewed handoff survives slow body read
    //     Use a deterministic stubbed clock so advancing past the 30s skew window mid-body-read never flakes.
    const realDateNow = Date.now;
    let fakeNowMs = 1_700_000_000_000;
    Date.now = () => fakeNowMs;
    try {
      const edgeSkewTs = Math.floor(fakeNowMs / 1000) - 30;
      const edgeSkewHdr = signVb(vbSecret, edgeSkewTs, "POST", "/v1/action/ping");
      let slowChunkSent = false;
      const slowBody = new ReadableStream({
        pull(controller) {
          if (!slowChunkSent) {
            slowChunkSent = true;
            fakeNowMs += 5_000; // Advance 5s past the 30s skew boundary while reading the body
            controller.enqueue(new TextEncoder().encode("{}"));
          } else {
            controller.close();
          }
        },
      });
      const resSlowSkew = await vbFetch(
        new Request("https://edge.example/v1/action/ping", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://app.example",
            "X-VeilBreak-Verified": edgeSkewHdr,
          },
          body: slowBody,
          duplex: "half",
        })
      );
      assert.equal(resSlowSkew.status, 200, "handoff verified before body read must not expire mid-body-read");
    } finally {
      Date.now = realDateNow;
    }
  } finally {
    await vbGw.close();
  }
});
