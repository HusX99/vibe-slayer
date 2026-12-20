"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const suite = require("../src/index.js");
const dataAiClient = require("../src/client/data-ai-client.js");

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("1. Runtime exports & package.json subpaths match .d.ts files 1:1", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    if (subpath === "./package.json") continue;
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.default)), `Missing JS subpath ${entry.default}`);
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.types)), `Missing .d.ts subpath ${entry.types}`);
  }
  const dts = fs.readFileSync(path.join(__dirname, "../src/index.d.ts"), "utf8");
  const declared = new Set();
  for (const m of dts.matchAll(/^export\s+declare\s+(?:const|function)\s+([A-Za-z0-9_$]+)/gm)) {
    declared.add(m[1]);
  }
  for (const name of Object.keys(suite)) {
    assert.ok(declared.has(name), `Runtime export '${name}' missing from src/index.d.ts`);
  }
});

test("2. Deterministic fuzzing of VSPK header & VSRA pre-auth JSON / trailing-byte guards", () => {
  const rand = mulberry32(0x5017e001);
  for (let i = 0; i < 300; i++) {
    const len = Math.floor(rand() * 128);
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = Math.floor(rand() * 256);
    if (i % 4 === 0 && len >= 4) buf.write("VSPK", 0, "ascii");
    try {
      suite.parseVspkHeader(buf);
    } catch (err) {
      assert.ok(err instanceof Error);
    }
  }

  // VSRA deferred pre-auth JSON parsing + trailing bytes + non-zero pad rejection
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const masterKey = crypto.randomBytes(32);
  const policy = suite.defineSuitePolicy({
    enabled: true,
    masterKey,
    signingPrivateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    signingPublicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    actions: {
      infer: { product: "data-ai", allowedOrigins: [], ttlMs: 60_000, watermark: false },
    },
  });
  const auth = suite.createLeaseAuthority(policy);
  // Pack minimal valid .safetensors so VSR2 header carries non-empty JSON metadata authenticated in AAD
  const weights = new Float32Array(256);
  for (let i = 0; i < weights.length; i++) weights[i] = (i - 128) * 0.01;
  const rawTensor = Buffer.from(weights.buffer, weights.byteOffset, weights.byteLength);
  const stHeader = Buffer.from(
    JSON.stringify({ w0: { dtype: "F32", shape: [256], data_offsets: [0, rawTensor.length] } }),
    "utf8"
  );
  const stLenBuf = Buffer.alloc(8);
  stLenBuf.writeBigUInt64LE(BigInt(stHeader.length), 0);
  const plainBytes = Buffer.concat([stLenBuf, stHeader, rawTensor]);
  const sealed = suite.dataAiProduct.packRandomAccessWeights({
    authority: auth,
    tensorId: "layer.0.weight",
    plainBytes,
    chunkBytes: 512,
    dtype: "RAW",
  });
  const grant = suite.dataAiProduct.issueChunkLease({
    authority: auth,
    action: "infer",
    params: {},
    subject: "buyer-1",
    scopes: [],
    tensorId: "layer.0.weight",
    chunkIndex: 0,
    dtype: "RAW",
    safetensorsLayout: sealed.safetensorsLayout,
  });

  const sealedForGrant = suite.dataAiProduct.sealWatermarkedChunkForGrant({
    authority: auth,
    vspkRaBytes: sealed.vspkRaBytes,
    grant,
  });

  // Clean unseal succeeds
  const clean = dataAiClient.unsealWeightChunkClient({ vspkRaBytes: sealedForGrant, grant });
  assert.equal(clean.length, 512);

  // Trailing garbage bytes MUST fail
  const withTrailing = Buffer.concat([sealedForGrant, Buffer.from([0x41])]);
  assert.throws(() => dataAiClient.unsealWeightChunkClient({ vspkRaBytes: withTrailing, grant }));

  // Tampered VSR2 metadata bytes (invalid JSON in AAD at offset 22 + idLen) MUST fail AEAD before JSON.parse
  const tamperedMeta = Buffer.from(sealedForGrant);
  const idLen = tamperedMeta.readUInt32LE(12);
  const metaLen = tamperedMeta.readUInt32LE(18);
  const metaStart = 22 + idLen;
  assert.ok(metaLen >= 10, `Expected non-empty safetensors VSR2 metadata, got ${metaLen}`);
  tamperedMeta[metaStart] = 0xff; // corrupt metadata JSON syntax inside AAD region
  assert.throws(
    () => dataAiClient.unsealWeightChunkClient({ vspkRaBytes: tamperedMeta, grant }),
    (err) => !/JSON/i.test(String(err.message))
  );
});

test("3. Deterministic fuzzing of VSPK/spatial3d & zero false accusation on unwatermarked/noisy 3D meshes", () => {
  const rand = mulberry32(0x5017e002);
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const policy = suite.defineSuitePolicy({
    enabled: true,
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    signingPublicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    actions: {
      view3d: { product: "spatial-3d", allowedOrigins: ["https://app.example"], ttlMs: 60_000, watermark: true },
    },
  });
  const auth = suite.createLeaseAuthority(policy);
  for (let i = 0; i < 150; i++) {
    const len = Math.floor(rand() * 128);
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = Math.floor(rand() * 256);
    if (i % 3 === 0 && len >= 12) {
      buf.write("glTF", 0, "ascii");
      buf.writeUInt32LE(2, 4);
      buf.writeUInt32LE(len, 8);
    }
    try {
      suite.spatial3dProduct.cookGlbToProtectedStream({
        authority: auth,
        modelId: "fuzz-m",
        origin: "https://app.example",
        glbBytes: buf,
      });
    } catch (err) {
      assert.ok(err instanceof Error && !(err instanceof TypeError), `Unexpected TypeError: ${err}`);
    }
  }

  // Unwatermarked identical AND unrelated/noisy 3D positions MUST NOT falsely accuse any buyer
  const basePos = new Int16Array(4096);
  const noisyPos = new Int16Array(4096);
  for (let i = 0; i < basePos.length; i++) {
    basePos[i] = Math.round(Math.sin(i * 0.17) * 10_000);
    noisyPos[i] = Math.round((rand() - 0.5) * 20_000);
  }
  const traceSame = suite.spatial3dProduct.decodeLeaseWatermark64O1({
    authority: auth,
    modelId: "mesh-zero-fp",
    basePositionsInt16: basePos,
    capturedPositionsInt16: new Int16Array(basePos),
  });
  assert.equal(traceSame.detected, false);
  const traceNoisy = suite.spatial3dProduct.decodeLeaseWatermark64O1({
    authority: auth,
    modelId: "mesh-zero-fp",
    basePositionsInt16: basePos,
    capturedPositionsInt16: noisyPos,
  });
  assert.equal(traceNoisy.detected, false, `Unrelated noisy mesh falsely detected (conf=${traceNoisy.meanChipConfidence})`);
  assert.equal(traceNoisy.leakerRecord, null);
});

test("4. Auto unseal containment rejects symlink/traversal & web/loader.rs loader.js import scanner is syntax-aware and ReDoS-free", () => {
  // Extract scanRelativeImportSpans from crates/vs-server/src/web/loader.rs and verify O(N) runtime + syntax safety
  const loaderRsPath = path.resolve(__dirname, "../../crates/vs-server/src/web/loader.rs");
  if (fs.existsSync(loaderRsPath)) {
    const src = fs.readFileSync(loaderRsPath, "utf8");
    const startIdx = src.indexOf("const scanRelativeImportSpans = (code) => {");
    const endIdx = src.indexOf("const rewriteRelativeImports = async", startIdx);
    assert.ok(startIdx > 0 && endIdx > startIdx, "Expected scanRelativeImportSpans in crates/vs-server/src/web/loader.rs");
    const fnSrc = src.slice(startIdx, endIdx).trim();
    const scanRelativeImportSpans = new Function(`${fnSrc}\nreturn scanRelativeImportSpans;`)();

    const evilInputs = [
      "import" + " ".repeat(20_000) + "x",
      "export " + "a ".repeat(8_000) + "from" + " ".repeat(8_000) + "y",
      "import" + " ".repeat(10_000) + "(" + " ".repeat(10_000) + "'./a.js'",
    ];
    const t0 = performance.now();
    for (const inp of evilInputs) {
      assert.deepEqual(scanRelativeImportSpans(inp), []);
    }
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 100, `loader.js import scanner took ${elapsedMs.toFixed(1)}ms (possible slowdown)`);

    // Verify minified ESM forms and very large (>5KB) named import lists match cleanly
    assert.deepEqual(scanRelativeImportSpans('import{a,b}from"./chunk.js"').map((s) => s.spec), ["./chunk.js"]);
    assert.deepEqual(scanRelativeImportSpans('export*from"./re.js"').map((s) => s.spec), ["./re.js"]);
    assert.deepEqual(scanRelativeImportSpans('import"./polyfill.js"').map((s) => s.spec), ["./polyfill.js"]);
    assert.deepEqual(scanRelativeImportSpans('const p = import("./dyn.js");').map((s) => s.spec), ["./dyn.js"]);
    const hugeNamed = `import { ${Array.from({ length: 600 }, (_, i) => `sym_${i}`).join(", ")} } from "./big.js";`;
    assert.ok(hugeNamed.length > 5000);
    assert.deepEqual(scanRelativeImportSpans(hugeNamed).map((s) => s.spec), ["./big.js"]);

    // Strings, template literals, comments, and property accesses MUST NEVER be rewritten
    const nonImports = [
      'export const label = "from \'./theme.js\'";',
      "const msg = `import './fake.js'; export * from './fake2.js'; \\${import('./escaped.js')}`;",
      "// import './commented.js'\n/* export { a } from './block.js' */\nobj.import('./method.js');",
    ].join("\n");
    assert.deepEqual(scanRelativeImportSpans(nonImports), []);

    // Dynamic imports inside template literal `${...}` expressions (including nested templates, object literals, regexes & division) MUST be handled cleanly
    const tmplWithImports = [
      "const a = `prefix ${(await import('./tpl-dep.js')).x} suffix`;",
      "const b = `${({ k: (await import('./obj-dep.js')).v }).k} ${`inner ${(await import('./nested-dep.js')).z} import './fake-inner.js'`}`;",
      'const label = `${/[{]/.test("x")} import("./fake-after-regex.js")`;',
      'const reBt = /[`]/g; const ratio = (a / b) / 2;',
      'const of = 4; const ofDiv = of / 2; import "./after-of-div.js";',
      'for (const ch of /[`]/.source) {} import "./after-for-of-regex.js";',
      'for (let of = 0; of / 2 < 1; of++) {} import "./after-for-of-ident.js";',
      'label: {} /[`]/.test("x"); import "./after-labeled-block.js";',
      'switch (k) { case 1: {} /[`]/.test("x"); break; default: {} /[`]/.test("y"); } import "./after-case-block.js";',
      'const objDiv = {} / 2; const ternDiv = ok ? 1 : {} / 2; const propDiv = { k: {} / 2 }; import "./after-obj-div.js";',
      'const ternPropDiv = ok ? { k: 1 } : {} / 2; import "./after-tern-prop-div.js";',
      'const ternDecDiv = ok?.5:{} / 2; const optChain = obj?.field / 2; import "./after-tern-dec-div.js";',
      'const tmplObjDiv = `${{} / 2 + (await import("./tmpl-obj-div.js")).x}`;',
      'if (ok) { run(); } /[`]/.test("x"); import "./after-block-regex.js";',
      'const divExpr = `${ratio / 2 + (await import("./div-dep.js")).n}`;',
      'import "./real.js";',
    ].join("\n");
    assert.deepEqual(
      scanRelativeImportSpans(tmplWithImports).map((s) => s.spec),
      [
        "./tpl-dep.js",
        "./obj-dep.js",
        "./nested-dep.js",
        "./after-of-div.js",
        "./after-for-of-regex.js",
        "./after-for-of-ident.js",
        "./after-labeled-block.js",
        "./after-case-block.js",
        "./after-obj-div.js",
        "./after-tern-prop-div.js",
        "./after-tern-dec-div.js",
        "./tmpl-obj-div.js",
        "./after-block-regex.js",
        "./div-dep.js",
        "./real.js",
      ]
    );

    // Ensure loader preserves classic script order (async = false) and keeps non-JS data script blocks intact
    assert.match(src, /if \(!oldScript\.hasAttribute\('async'\)\)\s*\{\s*nextScript\.async = false;/);
    assert.match(src, /if \(!isExecutableScript\(bodyScript\)\) continue;/);
    assert.match(src, /if \(!isExecutableScript\(headScript\)\)\s*\{\s*document\.head\.appendChild\(headScript\.cloneNode\(true\)\);/);

    // Verify multi-page HTML entry resolver (resolveEntryHtmlPath) handles nested static pages, .html paths, traversal & SPA fallback
    const resStart = src.indexOf("function resolveEntryHtmlPath(keys) {");
    const resEnd = src.indexOf("function copySafeElementAttrs(", resStart);
    assert.ok(resStart > 0 && resEnd > resStart, "Expected resolveEntryHtmlPath in loader.rs");
    const resolveEntryHtmlPath = new Function(
      "location",
      `${src.slice(resStart, resEnd)}\nreturn resolveEntryHtmlPath;`
    );
    const keyMap = new Map([
      ["index.html", {}],
      ["about/index.html", {}],
      ["pricing.html", {}],
      ["docs/guide/index.html", {}],
    ]);
    assert.equal(resolveEntryHtmlPath({ pathname: "/" })(keyMap), "index.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/about" })(keyMap), "about/index.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/about/" })(keyMap), "about/index.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/pricing" })(keyMap), "pricing.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/pricing.html" })(keyMap), "pricing.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/docs/guide/" })(keyMap), "docs/guide/index.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/spa/unknown-route" })(keyMap), "index.html");
    assert.equal(resolveEntryHtmlPath({ pathname: "/../about" })(keyMap), "about/index.html");

    // Verify normalizeBundlePath percent-decodes URL segments cleanly while blocking encoded traversal
    // and preserving canonical keys when decodeSegments=false (no double-decoding a%20b.png)
    const normStart = src.indexOf("function normalizeBundlePath(rawPath, baseDir = '', decodeSegments = true) {");
    const normEnd = src.indexOf("function dirnameOf(", normStart);
    assert.ok(normStart > 0 && normEnd > normStart, "Expected normalizeBundlePath in loader.rs");
    const normalizeBundlePath = new Function(`${src.slice(normStart, normEnd)}\nreturn normalizeBundlePath;`)();
    assert.equal(normalizeBundlePath("./hero%20banner.png", "docs/guide"), "docs/guide/hero banner.png");
    assert.equal(normalizeBundlePath("../caf%C3%A9.woff2", "docs/guide"), "docs/café.woff2");
    assert.equal(normalizeBundlePath("/assets/foo%2Fbar.js", ""), null);
    assert.equal(normalizeBundlePath("%2e%2e/secret.txt", ""), null);
    assert.equal(normalizeBundlePath("./sub.png", "dir%20literal"), "dir%20literal/sub.png");
    assert.equal(normalizeBundlePath("a%2520b.png", "", true), "a%20b.png");
    assert.equal(normalizeBundlePath("a%20b.png", "", false), "a%20b.png");
  }

  // Verify autoProtect.unsealTarget rejects unsigned manifests, path-traversal, AND dangling symlink manifest entries
  const { signManifestEd25519 } = require("../src/auto/registry.js");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-fuzz-containment-"));
  try {
    const masterKeyHex = crypto.randomBytes(32).toString("hex");
    const kp = crypto.generateKeyPairSync("ed25519");
    const signingPrivateKeyPem = kp.privateKey.export({ type: "pkcs8", format: "pem" });
    const signingPublicKeyPem = kp.publicKey.export({ type: "spki", format: "pem" });
    const keysDir = path.join(tmpDir, ".vibeslayer");
    fs.mkdirSync(keysDir, { recursive: true });
    const keysFile = path.join(keysDir, "keys.json");
    fs.writeFileSync(
      keysFile,
      JSON.stringify({ masterKeyHex, signingPrivateKeyPem, signingPublicKeyPem, artifacts: {} }),
      "utf8"
    );
    const vaultDir = path.join(tmpDir, "bad-protected");
    fs.mkdirSync(vaultDir, { recursive: true });
    const sealedBlob = suite.autoProtect.sealVspk3V2Buffer(
      masterKeyHex,
      "asset",
      "../escape.txt",
      "vs-auto",
      Buffer.from("pwned")
    );
    fs.writeFileSync(path.join(vaultDir, "entry0.vspk"), sealedBlob);
    const traversalManifest = {
      files: [
        {
          relPath: "../escape.txt",
          outRelPath: "entry0.vspk",
          engine: "vspk3-v2",
          domain: "asset",
          assetId: "../escape.txt",
          context: "vs-auto",
        },
      ],
    };
    // Unsigned manifest MUST fail closed immediately
    fs.writeFileSync(path.join(vaultDir, "vibeslayer.manifest.json"), JSON.stringify(traversalManifest));
    const outDir = path.join(tmpDir, "out");
    assert.throws(
      () => suite.autoProtect.unsealTarget(vaultDir, { keysFile, outPath: outDir }),
      /MANIFEST_SIGNATURE_INVALID/
    );
    // Even a validly signed manifest with path traversal MUST be rejected by containment
    fs.writeFileSync(
      path.join(vaultDir, "vibeslayer.manifest.json"),
      JSON.stringify(signManifestEd25519(traversalManifest, signingPrivateKeyPem))
    );
    assert.throws(
      () => suite.autoProtect.unsealTarget(vaultDir, { keysFile, outPath: outDir }),
      /traversal|outside|escape|invalid/i
    );
    assert.equal(fs.existsSync(path.join(tmpDir, "escape.txt")), false);

    // Dangling symlink inside outDir MUST also be rejected even on a validly signed manifest (lstatSync!)
    if (process.platform !== "win32") {
      const symOut = path.join(tmpDir, "sym-out");
      fs.mkdirSync(symOut, { recursive: true });
      const outsideNew = path.join(tmpDir, "created-outside.txt");
      fs.symlinkSync(outsideNew, path.join(symOut, "innocent.txt"));
      const pubBytes = Buffer.from("hello", "utf8");
      fs.writeFileSync(path.join(vaultDir, "pub.txt"), pubBytes);
      fs.writeFileSync(
        path.join(vaultDir, "vibeslayer.manifest.json"),
        JSON.stringify(
          signManifestEd25519(
            {
              files: [
                {
                  relPath: "innocent.txt",
                  outRelPath: "pub.txt",
                  engine: "copy-public",
                  outputSha256: crypto.createHash("sha256").update(pubBytes).digest("hex"),
                },
              ],
            },
            signingPrivateKeyPem
          )
        )
      );
      assert.throws(
        () => suite.autoProtect.unsealTarget(vaultDir, { keysFile, outPath: symOut }),
        /SYMLINK_ESCAPE_BLOCKED/i
      );
      assert.equal(fs.existsSync(outsideNew), false);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
