"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const kit = require("../src/index.js");

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("1. Runtime exports match src/index.d.ts declarations 1:1", () => {
  const dts = fs.readFileSync(path.join(__dirname, "../src/index.d.ts"), "utf8");
  const declared = new Set();
  for (const m of dts.matchAll(/^export\s+declare\s+(?:const|function)\s+([A-Za-z0-9_$]+)/gm)) {
    declared.add(m[1]);
  }
  const runtime = new Set(Object.keys(kit));
  for (const name of runtime) {
    assert.ok(declared.has(name), `Runtime export '${name}' missing from src/index.d.ts`);
  }
  for (const name of declared) {
    assert.ok(runtime.has(name), `Declared export '${name}' missing from src/index.js`);
  }
});

test("2. Deterministic fuzzing of definePolicy & validateActionParams invariants", () => {
  const secret = crypto.randomBytes(32);
  // definePolicy must reject stateful regexes, NaN bounds, and array actions
  assert.throws(
    () =>
      kit.definePolicy({
        signingSecret: secret,
        actions: {
          badRe: {
            mode: "server-only",
            params: { s: { type: "string", pattern: /abc/g } },
            handler: () => ({ ok: true }),
          },
        },
      }),
    /regex|flag|pattern/i
  );
  assert.throws(
    () =>
      kit.definePolicy({
        signingSecret: secret,
        actions: {
          badMin: {
            mode: "server-only",
            params: { n: { type: "number", min: Number.NaN } },
            handler: () => ({ ok: true }),
          },
        },
      }),
    /finite|number|min/i
  );
  assert.throws(
    () =>
      kit.definePolicy({
        signingSecret: secret,
        actions: [],
      }),
    /action|policy/i
  );

  const rules = {
    count: { type: "int", min: 0, max: 100 },
    ratio: { type: "number", min: -1, max: 1 },
    label: { type: "string", minLength: 1, maxLength: 32, pattern: /^[a-z0-9_-]+$/i },
    flag: { type: "boolean", optional: true },
    tier: { type: "enum", values: ["free", "pro", 3] },
  };
  const rand = mulberry32(0x51a7e001);
  const badSamples = [
    null,
    undefined,
    [],
    "str",
    42,
    { count: Number.NaN, ratio: 0, label: "ok", tier: "free" },
    { count: 1.5, ratio: 0, label: "ok", tier: "free" },
    { count: 101, ratio: 0, label: "ok", tier: "free" },
    { count: 1, ratio: Number.POSITIVE_INFINITY, label: "ok", tier: "free" },
    { count: 1, ratio: 0, label: "", tier: "free" },
    { count: 1, ratio: 0, label: "bad space!", tier: "free" },
    { count: 1, ratio: 0, label: "ok", tier: "admin" },
    { count: 1, ratio: 0, label: "ok", tier: "free", extra: 1 },
    JSON.parse('{"count":1,"ratio":0,"label":"ok","tier":"free","__proto__":{"polluted":1}}'),
  ];
  for (const sample of badSamples) {
    assert.throws(() => kit.validateActionParams(rules, sample));
  }
  for (let i = 0; i < 300; i++) {
    const count = Math.floor(rand() * 140) - 20;
    const ratio = (rand() - 0.5) * 3;
    const labelLen = Math.floor(rand() * 40);
    const label = "a".repeat(labelLen) + (rand() < 0.2 ? "!" : "");
    const tierPool = ["free", "pro", 3, "invalid", null];
    const tier = tierPool[Math.floor(rand() * tierPool.length)];
    const candidate = { count, ratio, label, tier };
    const shouldPass =
      Number.isInteger(count) &&
      count >= 0 &&
      count <= 100 &&
      Number.isFinite(ratio) &&
      ratio >= -1 &&
      ratio <= 1 &&
      label.length >= 1 &&
      label.length <= 32 &&
      /^[a-z0-9_-]+$/i.test(label) &&
      (tier === "free" || tier === "pro" || tier === 3);
    if (shouldPass) {
      const out = kit.validateActionParams(rules, candidate);
      assert.equal(out.count, count);
      assert.equal(out.label, label);
    } else {
      assert.throws(() => kit.validateActionParams(rules, candidate));
    }
  }
});

test("3. Deterministic fuzzing of verifyStealthRequest coherence & pipe-injection guards", () => {
  const rand = mulberry32(0x51a7e002);
  const chromeUa =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  const mobileIosUa =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83 Instagram 358.0.0.21.90";

  // Clean desktop strict attestation passes
  const goodAtt = kit.buildStealthAttestation({
    mode: "strict",
    actionName: "quote",
    origin: "https://app.example",
    telemetry: { platform: "Linux x86_64" },
  });
  const goodRes = kit.verifyStealthRequest({
    mode: "strict",
    headers: { "User-Agent": chromeUa, "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors" },
    attest: goodAtt,
    actionName: "quote",
    origin: "https://app.example",
  });
  assert.equal(goodRes.blocked, false);

  // Clean iOS Social In-App Browser passes balanced/strict
  const iosAtt = kit.buildStealthAttestation({
    mode: "strict",
    actionName: "quote",
    origin: "https://app.example",
    telemetry: { platform: "iPhone" },
  });
  const iosRes = kit.verifyStealthRequest({
    mode: "strict",
    headers: { "user-agent": mobileIosUa, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" },
    attest: iosAtt,
    actionName: "quote",
    origin: "https://app.example",
  });
  assert.equal(iosRes.blocked, false);

  // Flag/score incoherence (s=0 with webdriver bit f=64) MUST throw 403 even with matching digest
  const forgedBadCoherence = {
    s: 0,
    f: 64,
    p: "Linux x86_64",
    d: crypto
      .createHash("sha256")
      .update("VS_ATTEST_V1|quote|https://app.example|0|64|Linux x86_64")
      .digest("hex"),
  };
  assert.throws(
    () =>
      kit.verifyStealthRequest({
        mode: "strict",
        headers: { "user-agent": chromeUa, "sec-fetch-site": "same-origin" },
        attest: forgedBadCoherence,
        actionName: "quote",
        origin: "https://app.example",
      }),
    (err) => err && err.status === 403 && err.code === "STEALTH_ATTEST_INVALID"
  );

  // 32-bit flag wraparound (2**32) and unrecognized desktop platform ("x") MUST fail closed
  const wrapAtt = {
    s: 0,
    f: 4294967296,
    p: "Linux x86_64",
    d: crypto.createHash("sha256").update("VS_ATTEST_V1|quote|https://app.example|0|4294967296|Linux x86_64").digest("hex"),
  };
  assert.throws(
    () =>
      kit.verifyStealthRequest({
        mode: "strict",
        headers: { "user-agent": chromeUa, "sec-fetch-site": "same-origin" },
        attest: wrapAtt,
        actionName: "quote",
        origin: "https://app.example",
      }),
    (err) => err && err.status === 403 && err.code === "STEALTH_ATTEST_INVALID"
  );
  const bogusPlatAtt = kit.buildStealthAttestation({
    mode: "strict",
    actionName: "quote",
    origin: "https://app.example",
    telemetry: { platform: "x" },
  });
  assert.throws(
    () =>
      kit.verifyStealthRequest({
        mode: "strict",
        headers: { "user-agent": chromeUa, "sec-fetch-site": "same-origin" },
        attest: bogusPlatAtt,
        actionName: "quote",
        origin: "https://app.example",
      }),
    (err) => err && err.status === 403 && err.code === "STEALTH_BROWSER_DENIED"
  );

  // Pipe injection in platform field MUST throw 403
  assert.throws(
    () =>
      kit.verifyStealthRequest({
        mode: "strict",
        headers: { "user-agent": chromeUa, "sec-fetch-site": "same-origin" },
        attest: { s: 0, f: 0, p: "Linux|injected", d: "a".repeat(64) },
        actionName: "quote",
        origin: "https://app.example",
      }),
    (err) => err && err.status === 403 && err.code === "STEALTH_ATTEST_INVALID"
  );

  // Balanced mode blocks explicit headless automation UA
  assert.throws(
    () =>
      kit.verifyStealthRequest({
        mode: "balanced",
        headers: { "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0 Safari/537.36" },
        attest: null,
        actionName: "quote",
        origin: "https://app.example",
      }),
    (err) => err && err.status === 403 && err.code === "AUTOMATION_DENIED"
  );

  // 200 seeded fuzzed attestations never crash with unexpected errors (only structured 403 or verdict)
  for (let i = 0; i < 200; i++) {
    const mode = ["off", "observe", "balanced", "strict"][Math.floor(rand() * 4)];
    const f = Math.floor(rand() * 1024);
    const s = Math.floor(rand() * 20) - 2;
    const p = rand() < 0.2 ? "Win|32" : rand() < 0.3 ? "" : "Linux x86_64";
    const d = rand() < 0.5 ? "deadbeef".repeat(8) : "not-hex";
    try {
      const verdict = kit.verifyStealthRequest({
        mode,
        headers: { "User-Agent": rand() < 0.5 ? chromeUa : "curl/8.5" },
        attest: rand() < 0.15 ? null : { s, f, p, d },
        actionName: "quote",
        origin: "https://app.example",
      });
      assert.equal(typeof verdict.blocked, "boolean");
      assert.ok(Array.isArray(verdict.signals));
    } catch (err) {
      assert.equal(err.status, 403);
      assert.equal(typeof err.code, "string");
    }
  }
});

test("4. Fuzzing GLB preview parser + cyclic redactResult + fail-closed CORS", async () => {
  const rand = mulberry32(0x51a7e003);
  for (let i = 0; i < 150; i++) {
    const len = Math.floor(rand() * 96);
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = Math.floor(rand() * 256);
    if (i % 5 === 0 && len >= 12) {
      buf.write("glTF", 0, "ascii");
      buf.writeUInt32LE(2, 4);
      buf.writeUInt32LE(len, 8);
    }
    try {
      const out = kit.buildBoundingBoxPreviewGlb(buf);
      assert.ok(Buffer.isBuffer(out) && out.length >= 12);
    } catch (err) {
      assert.ok(err instanceof Error);
    }
  }

  // unsealAssetAes256Gcm MUST accept plain Uint8Array fields matching index.d.ts
  const gcmKey = crypto.randomBytes(32);
  const gcmEnv = kit.sealAssetAes256Gcm(Buffer.from("hello-u8"), gcmKey, "aad-u8");
  const unsealedU8 = kit.unsealAssetAes256Gcm(
    {
      iv: new Uint8Array(gcmEnv.iv),
      tag: new Uint8Array(gcmEnv.tag),
      ciphertext: new Uint8Array(gcmEnv.ciphertext),
    },
    new Uint8Array(gcmKey),
    "aad-u8"
  );
  assert.equal(unsealedU8.toString("utf8"), "hello-u8");

  // Cyclic object redaction & fail-closed CORS when allowedOrigins is empty
  const secret = crypto.randomBytes(32);
  const policy = kit.definePolicy({
    enabled: true,
    signingSecret: secret,
    actions: {
      cyclic: {
        mode: "server-only",
        allowedOrigins: [],
        redactFields: ["internalSecret"],
        handler: () => {
          const obj = { publicField: "visible", internalSecret: "leaked" };
          obj.self = obj;
          return obj;
        },
      },
    },
  });
  const gw = kit.createGateway(policy);
  const handler = kit.createFetchHandler(gw);
  // OPTIONS preflight with allowedOrigins: [] MUST fail closed with 403 and no ACAO
  const optResp = await handler(
    new Request("http://127.0.0.1/v1/action/cyclic", {
      method: "OPTIONS",
      headers: { origin: "https://evil.example" },
    })
  );
  assert.equal(optResp.status, 403);
  assert.equal(optResp.headers.get("access-control-allow-origin"), null);

  // POST with allowedOrigins: [] MUST NOT reflect ACAO, and cyclic handler result must redact cleanly without hanging
  const lease = gw.issueLease({ subject: "u1", action: "cyclic", origin: "https://evil.example" });
  const resp = await handler(
    new Request("http://127.0.0.1/v1/action/cyclic", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example",
        authorization: `Bearer ${lease}`,
      },
      body: JSON.stringify({ params: {} }),
    })
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("access-control-allow-origin"), null);
  const json1 = await resp.json();
  assert.equal(json1.data.publicField, "visible");
  assert.equal(json1.data.internalSecret, undefined);
  assert.equal(json1.data.self, "[Circular]");

  // Valid origin still works, sets ACAO, and redacts nested response cleanly
  const policy2 = kit.definePolicy({
    enabled: true,
    signingSecret: secret,
    actions: {
      cyclic: {
        mode: "server-only",
        allowedOrigins: ["https://app.example"],
        redactFields: ["internalSecret"],
        handler: () => {
          const nested = { keep: 1, internalSecret: "hidden" };
          return { publicField: "visible", internalSecret: "leaked", nested };
        },
      },
    },
  });
  const gw2 = kit.createGateway(policy2);
  const handler2 = kit.createFetchHandler(gw2);
  const lease2 = gw2.issueLease({ subject: "u1", action: "cyclic", origin: "https://app.example" });
  const resp2 = await handler2(
    new Request("http://127.0.0.1/v1/action/cyclic", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://app.example",
        authorization: `Bearer ${lease2}`,
      },
      body: JSON.stringify({ params: {} }),
    })
  );
  assert.equal(resp2.status, 200);
  assert.equal(resp2.headers.get("access-control-allow-origin"), "https://app.example");
  const json2 = await resp2.json();
  assert.equal(json2.data.publicField, "visible");
  assert.equal(json2.data.internalSecret, undefined);
  assert.equal(json2.data.nested.internalSecret, undefined);
});

test("5. Deterministic fuzzing of client-sealed ECDH, base64url canonicality, AAD escaping & zero leaseKey leakage", async () => {
  const secret = crypto.randomBytes(32);
  const policy = kit.definePolicy({
    enabled: true,
    signingSecret: secret,
    actions: {
      "vault.item": {
        mode: "client-sealed",
        allowedOrigins: [],
        maxUses: 100,
        rateLimit: { max: 200, windowMs: 60_000 },
        handler: async ({ origin }) => ({ assetBytes: Buffer.from(`SEALED:${origin}`, "utf8") }),
      },
    },
  });
  const gw = kit.createGateway(policy);
  const handler = kit.createFetchHandler(gw);
  const singleUseLease = gw.issueLease({ subject: "fuzz_u", action: "vault.item", maxUses: 1 });
  const rand = mulberry32(0xecdf2026);

  // 1. Fuzz 51 malformed/off-curve clientPubKeyB64 values against a single-use lease ->
  //    all MUST fail closed 400 WITHOUT consuming the single-use lease!
  const malformedPubs = [
    "",
    "   ",
    null,
    42,
    {},
    "short",
    "A".repeat(87),
    "!".repeat(87),
    Buffer.alloc(65, 0x02).toString("base64url"),
    Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0xff)]).toString("base64url"),
    Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x00)]).toString("base64url"),
  ];
  for (let i = 0; i < 40; i++) {
    const raw = Buffer.alloc(65);
    raw[0] = 0x04;
    for (let j = 1; j < 65; j++) raw[j] = Math.floor(rand() * 256);
    malformedPubs.push(raw.toString("base64url"));
  }
  for (const badPub of malformedPubs) {
    const resp = await handler(
      new Request("http://127.0.0.1/v1/action/vault.item", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${singleUseLease}`,
          "x-vs-origin": "https://app.example",
        },
        body: JSON.stringify({ params: {}, clientPubKeyB64: badPub }),
      })
    );
    assert.equal(resp.status, 400);
    const errJson = await resp.json();
    assert.ok(
      errJson.code === "CLIENT_PUBKEY_REQUIRED" || errJson.code === "INVALID_CLIENT_PUBKEY",
      `Unexpected error code ${errJson.code} for bad pubkey`
    );
  }

  // 2. Valid ECDH calls with delimiter-heavy origins MUST escape AAD cleanly, omit leaseKey, and unseal identically.
  //    First valid call reuses `singleUseLease` (proving none of the 51 rejected requests consumed it).
  const trickyOrigins = [
    "https://app.example",
    "https://x.example;act=other;jti=fake",
    "https://a=b;c=d",
  ];
  for (let idx = 0; idx < trickyOrigins.length; idx++) {
    const org = trickyOrigins[idx];
    const activeLease =
      idx === 0
        ? singleUseLease
        : gw.issueLease({ subject: "fuzz_u", action: "vault.item", maxUses: 1 });
    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();
    const pubB64 = ecdh.getPublicKey().toString("base64url");
    const resp = await handler(
      new Request("http://127.0.0.1/v1/action/vault.item", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${activeLease}`,
          "x-vs-origin": org,
        },
        body: JSON.stringify({ params: {}, clientPubKeyB64: pubB64 }),
      })
    );
    assert.equal(resp.status, 200);
    const wire = await resp.json();
    assert.equal("leaseKey" in wire, false);
    assert.equal(wire.aad.split(";").length, 4, "Percent-encoded AAD must always have exactly 4 segments");
    const plain = kit.unsealClientSealedEnvelope(wire, ecdh, wire.aad);
    assert.equal(plain.toString("utf8"), `SEALED:${org}`);

    // Fuzz corrupted envelope fields -> must fail closed
    assert.throws(() => kit.unsealClientSealedEnvelope({ ...wire, iv: `${wire.iv}!!` }, ecdh));
    assert.throws(() => kit.unsealClientSealedEnvelope({ ...wire, tag: `${wire.tag} ` }, ecdh));
    assert.throws(() => kit.unsealClientSealedEnvelope({ ...wire, ciphertext: `${wire.ciphertext}*` }, ecdh));
    assert.throws(() => kit.unsealClientSealedEnvelope({ ...wire, hkdfSalt: `${wire.hkdfSalt}=` }, ecdh));
  }
});
