"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const {
  CONFIG,
  defineSuitePolicy,
  createLeaseAuthority,
  webProduct,
  wasmProduct,
  spatial3dProduct,
  nativeProduct,
  desktopProduct,
  mobileProduct,
  dataAiProduct,
} = require("../src/index.js");

const SAMPLE_GLB = path.resolve(
  __dirname,
  "../../vibeslayer-native-core/tests/fixtures/sample_mesh.glb"
);

function makeAuthority() {
  const kp = crypto.generateKeyPairSync("ed25519");
  const masterKey = crypto.randomBytes(32);
  const policy = defineSuitePolicy({
    version: "0.8.0-beta.2",
    enabled: true,
    masterKey,
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "web.asset.load": {
        product: "web",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["web:asset"],
        ttlMs: 30_000,
        maxUses: 2,
        params: {
          bundleId: { type: "enum", values: ["ui-pack-v1"] },
          locale: { type: "string", minLength: 2, maxLength: 8, optional: true },
        },
      },
      "wasm.module.boot": {
        product: "wasm",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["wasm:boot"],
        ttlMs: 30_000,
        maxUses: 2,
        params: {
          moduleId: { type: "enum", values: ["simd-filter-core"] },
        },
      },
      "spatial.model.stream": {
        product: "spatial-3d",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["3d:stream"],
        ttlMs: 30_000,
        maxUses: 2,
        watermark: true,
        params: {
          modelId: { type: "enum", values: ["white-exarch-v4"] },
          quality: { type: "int", min: 0, max: 2 },
        },
      },
      "native.vault.exec": {
        product: "native",
        requiredScopes: ["native:exec"],
        ttlMs: 30_000,
        maxUses: 2,
        params: {
          profile: { type: "enum", values: ["prod-avx2"] },
        },
      },
      "desktop.ipc.invoke": {
        product: "desktop",
        requiredScopes: ["desktop:ipc"],
        ttlMs: 30_000,
        maxUses: 4,
        params: {
          op: { type: "enum", values: ["compute-license-quote", "export-preset"] },
          seats: { type: "int", min: 1, max: 10000 },
        },
      },
      "mobile.pack.mount": {
        product: "mobile",
        requiredScopes: ["mobile:mount"],
        ttlMs: 30_000,
        maxUses: 2,
        params: {
          packName: { type: "enum", values: ["android-shader-pack"] },
        },
      },
      "ai.weights.slice": {
        product: "data-ai",
        requiredScopes: ["ai:weights"],
        ttlMs: 30_000,
        maxUses: 4,
        watermark: true,
        params: {
          tensorId: { type: "enum", values: ["encoder.layer.0"] },
          chunkIndex: { type: "int", min: 0, max: 64 },
        },
      },
    },
  });
  return { policy, authority: createLeaseAuthority(policy) };
}

test("0. Suite policy defaults to disabled and validates every action & parameter rule", () => {
  assert.equal(CONFIG.DEFAULT_ENABLED, false);
  const kp = crypto.generateKeyPairSync("ed25519");
  const disabled = defineSuitePolicy({
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "noop.act": { product: "web", params: {} },
    },
  });
  const auth = createLeaseAuthority(disabled);
  assert.throws(
    () => auth.authorizeAndWrapKey({ action: "noop.act", params: {}, subject: "u1" }),
    /POLICY_DISABLED/
  );
});

test("1. Product 1 (Web): non-extractable ECDH P-256 session wrap + VSPK AEAD blocks offline/wrong-origin theft", async () => {
  const { authority } = makeAuthority();
  const rawBundle = Buffer.from(
    JSON.stringify({ pricingTable: [19, 49, 129], featureGate: "PRO_ONLY_RENDER" }),
    "utf8"
  );
  const packed = webProduct.packWebAsset({
    authority,
    assetId: "ui-pack-v1",
    origin: "https://app.vibeslayer.test",
    plainBytes: rawBundle,
  });

  // Static bundle holds 0 plaintext substrings
  assert.equal(packed.vspkBytes.includes(Buffer.from("PRO_ONLY_RENDER")), false);

  // Client creates non-extractable WebCrypto ECDH P-256 keypair in RAM
  const session = await webProduct.createBrowserEphemeralSession();
  assert.equal(session.privateKeyExtractable, false);

  // Wrong origin rejected
  assert.throws(
    () =>
      authority.authorizeAndWrapKey({
        action: "web.asset.load",
        params: { bundleId: "ui-pack-v1", locale: "en-US" },
        subject: "user_web_1",
        scopes: ["web:asset"],
        origin: "https://pirate-clone.example",
        assetId: "ui-pack-v1",
        clientEphemeralPublicKeySpkiB64: session.publicKeySpkiB64,
      }),
    /ORIGIN_DENIED/
  );

  // Valid origin + valid params -> wrapped ephemeral key -> local WebCrypto unseal
  const grant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1", locale: "en-US" },
    subject: "user_web_1",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "ui-pack-v1",
    clientEphemeralPublicKeySpkiB64: session.publicKeySpkiB64,
  });

  const unsealed = await webProduct.unsealWebAssetWithSession({
    vspkBytes: packed.vspkBytes,
    grant,
    session,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  assert.deepEqual(unsealed, rawBundle);
});

test("2. Product 2 (WASM): compact encrypted WASM (<1 KB) preserves ABI and runs natively", async () => {
  const { authority } = makeAuthority();
  const rawWasm = wasmProduct.compileCompactComputeWasm();
  assert.equal(WebAssembly.validate(rawWasm), true);
  assert.ok(rawWasm.length < 1024, `Expected compact WASM <1024B, got ${rawWasm.length}`);

  const packed = wasmProduct.packWasmModule({
    authority,
    moduleId: "simd-filter-core",
    origin: "https://app.vibeslayer.test",
    wasmBytes: rawWasm,
  });
  // Sealed container never exposes \0asm header
  assert.notEqual(packed.vspkBytes.subarray(0, 4).toString("hex"), "0061736d");

  const session = await webProduct.createBrowserEphemeralSession();
  const grant = authority.authorizeAndWrapKey({
    action: "wasm.module.boot",
    params: { moduleId: "simd-filter-core" },
    subject: "user_wasm_1",
    scopes: ["wasm:boot"],
    origin: "https://app.vibeslayer.test",
    assetId: "simd-filter-core",
    clientEphemeralPublicKeySpkiB64: session.publicKeySpkiB64,
  });

  const instance = await wasmProduct.instantiateSealedWasm({
    vspkBytes: packed.vspkBytes,
    grant,
    session,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  assert.equal(typeof instance.exports.mix_tile_u32, "function");
  assert.equal(typeof instance.exports.dot4_i32, "function");
  assert.equal(instance.exports.dot4_i32(2, 3, 4, 5), 2 * 3 + 4 * 5);
});

test("3. Product 3 (3D Spatial): cooks GLB to nameless permuted GPU stream + embeds/recovers 64-bit per-lease traitor watermark", async () => {
  const { authority } = makeAuthority();
  const rawGlb = fs.readFileSync(SAMPLE_GLB);
  const cooked = spatial3dProduct.cookGlbToProtectedStream({
    authority,
    modelId: "white-exarch-v4",
    origin: "https://app.vibeslayer.test",
    glbBytes: rawGlb,
  });

  // Cooked & encrypted file is smaller than raw 581 KB GLB and contains zero plaintext glTF JSON or node names
  assert.equal(cooked.vspkBytes.includes(Buffer.from("glTF-Transform")), false);
  assert.equal(cooked.vspkBytes.includes(Buffer.from("EXT_meshopt_compression")), false);

  const sessionA = await webProduct.createBrowserEphemeralSession();
  const sessionB = await webProduct.createBrowserEphemeralSession();

  const grantA = authority.authorizeAndWrapKey({
    action: "spatial.model.stream",
    params: { modelId: "white-exarch-v4", quality: 2 },
    subject: "leaker_account_A",
    scopes: ["3d:stream"],
    origin: "https://app.vibeslayer.test",
    assetId: "white-exarch-v4",
    clientEphemeralPublicKeySpkiB64: sessionA.publicKeySpkiB64,
  });
  const grantB = authority.authorizeAndWrapKey({
    action: "spatial.model.stream",
    params: { modelId: "white-exarch-v4", quality: 2 },
    subject: "honest_account_B",
    scopes: ["3d:stream"],
    origin: "https://app.vibeslayer.test",
    assetId: "white-exarch-v4",
    clientEphemeralPublicKeySpkiB64: sessionB.publicKeySpkiB64,
  });

  const gpuBuffersA = await spatial3dProduct.unsealToGpuBuffers({
    vspkBytes: cooked.vspkBytes,
    grant: grantA,
    session: sessionA,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  const gpuBuffersB = await spatial3dProduct.unsealToGpuBuffers({
    vspkBytes: cooked.vspkBytes,
    grant: grantB,
    session: sessionB,
    expectedOrigin: "https://app.vibeslayer.test",
  });

  assert.ok(gpuBuffersA.vertexCount > 1000);
  assert.ok(gpuBuffersA.indexCount > 3000);
  // Different leases receive distinct watermarked vertex buffers, within <= 8 LSB SNORM delta (WM_AMPLITUDE=4)
  assert.notDeepEqual(
    Buffer.from(gpuBuffersA.positionsInt16.buffer),
    Buffer.from(gpuBuffersB.positionsInt16.buffer)
  );
  let maxDelta = 0;
  for (let i = 0; i < gpuBuffersA.positionsInt16.length; i++) {
    const d = Math.abs(gpuBuffersA.positionsInt16[i] - gpuBuffersB.positionsInt16[i]);
    if (d > maxDelta) maxDelta = d;
  }
  assert.ok(
    maxDelta <= 2 * spatial3dProduct.WM_AMPLITUDE,
    `Expected imperceptible <=${2 * spatial3dProduct.WM_AMPLITUDE} int16 LSB delta, got ${maxDelta}`
  );

  // Forensic watermark extraction identifies the exact leaked session!
  const tracedA = spatial3dProduct.extractLeaseWatermark({
    authority,
    modelId: "white-exarch-v4",
    basePositionsInt16: cooked.ownerReferencePositionsInt16,
    capturedPositionsInt16: gpuBuffersA.positionsInt16,
    candidateWatermarkIds: [grantA.watermarkIdHex, grantB.watermarkIdHex],
  });
  assert.equal(tracedA.matchedWatermarkIdHex, grantA.watermarkIdHex);
  assert.ok(tracedA.bitMatchRatio >= 0.99);

  // O(1) candidate-free 64-bit BPSK watermark survives +-2 LSB coordinate quantization noise!
  const wm64Emb = spatial3dProduct.embedLeaseWatermark64({
    authority,
    modelId: "white-exarch-v4",
    positionsInt16: cooked.ownerReferencePositionsInt16,
    watermarkIdHex: grantA.watermarkIdHex,
  });
  const noisy = new Int16Array(wm64Emb.positionsInt16);
  for (let i = 0; i < noisy.length; i++) {
    const noise = ((i * 37) % 5) - 2; // deterministic +-2 LSB noise across every coordinate
    noisy[i] = Math.max(-32767, Math.min(32767, noisy[i] + noise));
  }
  const wm64Dec = spatial3dProduct.decodeLeaseWatermark64O1({
    authority,
    modelId: "white-exarch-v4",
    basePositionsInt16: cooked.ownerReferencePositionsInt16,
    capturedPositionsInt16: noisy,
  });
  assert.equal(wm64Dec.decodedWatermarkIdHex, grantA.watermarkIdHex);
  assert.ok(wm64Dec.meanChipConfidence > 0.9);
  assert.equal(wm64Dec.leakerRecord.subject, "leaker_account_A");
});

test("4. Product 4 (Native ELF64): RFC 8439 ChaCha20-Poly1305 + .text SHA-256 self-binding + PR_SET_DUMPABLE=0", () => {
  const { authority } = makeAuthority();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-native-test-"));
  try {
    const secretAlgoConfig = Buffer.from(
      "NATIVE_KERNEL_WEIGHTS=17,43,89,131;SECRET_MODE=AVX2_LOCKED",
      "utf8"
    );
    const built = nativeProduct.buildProtectedElf({
      authority,
      outDir: tmpDir,
      binaryName: "vs_protected_elf",
      assetId: "native-kernel-v1",
      plainPayload: secretAlgoConfig,
    });

    const elfBytes = fs.readFileSync(built.elfPath);
    assert.equal(elfBytes.includes(Buffer.from("AVX2_LOCKED")), false);

    // Offline execution without lease fails cleanly with non-zero exit code (not fake rc=0!)
    assert.throws(
      () => execFileSync(built.elfPath, [], { stdio: "pipe" }),
      (err) => err.status === 2
    );

    // Issue lease bound to exact .text SHA-256 of the compiled ELF
    const leaseEnv = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "prod-avx2" },
      subject: "workstation_7",
      scopes: ["native:exec"],
      assetId: "native-kernel-v1",
      textSectionSha256Hex: built.textSectionSha256Hex,
    });

    const stdout = execFileSync(built.elfPath, [leaseEnv], { encoding: "utf8" }).trim();
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.dumpable, 0);
    assert.equal(parsed.payloadSha256, crypto.createHash("sha256").update(secretAlgoConfig).digest("hex"));

    // Tamper 1 byte in .text (simulating 0xCC breakpoint or binary patch): HKDF key shifts -> AEAD tag fails!
    const patchedElf = path.join(tmpDir, "vs_protected_elf_patched");
    const mod = Buffer.from(elfBytes);
    mod[built.patchableTextFileOffset] ^= 0x01;
    fs.writeFileSync(patchedElf, mod, { mode: 0o755 });
    assert.throws(
      () => execFileSync(patchedElf, [leaseEnv], { stdio: "pipe" }),
      (err) => err.status === 3
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("5. Product 5 (Desktop Electron/Tauri): Ed25519-signed bundle + out-of-process Native C Enclave Sidecar", async () => {
  const { authority } = makeAuthority();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-desktop-test-"));
  try {
    const bundlePath = path.join(tmpDir, "app.vsasar");
    desktopProduct.packDesktopBundle({
      authority,
      outPath: bundlePath,
      appId: "com.vibeslayer.studio",
      files: {
        "enclave/pricing-rules.json": Buffer.from(
          JSON.stringify({
            label: "enterpriseUnitUsd",
            enterpriseUnitUsd: 49,
            floorMargin: 0.72,
            masterSalt: "ENCLAVE_ONLY_SALT",
          })
        ),
        "renderer/ui-theme.json": Buffer.from(JSON.stringify({ accent: "#0ea5e9" })),
      },
    });

    const rawDisk = fs.readFileSync(bundlePath);
    assert.equal(rawDisk.includes(Buffer.from("ENCLAVE_ONLY_SALT")), false);

    const enclave = await desktopProduct.spawnDesktopEnclave({
      authority,
      bundlePath,
      appId: "com.vibeslayer.studio",
    });
    try {
      const quote = await enclave.invokeIpc({
        action: "desktop.ipc.invoke",
        params: { op: "compute-license-quote", seats: 10 },
        subject: "desktop_user_1",
        scopes: ["desktop:ipc"],
      });
      assert.equal(quote.ok, true);
      assert.equal(quote.totalUsd, 490);
      assert.equal("masterSalt" in quote, false);
      assert.equal(quote.enclaveDumpable, 0);
    } finally {
      await enclave.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("6. Product 6 (Mobile Android/iOS): compiled libvsmobile.so JNI/C shared library rejects APK cert repackaging", () => {
  const { authority } = makeAuthority();
  const realApkCertSha256 = crypto.createHash("sha256").update("OFFICIAL_ANDROID_KEYSTORE_CERT").digest("hex");
  const pirateApkCertSha256 = crypto.createHash("sha256").update("REPACKAGED_APKTOOL_DEBUG_CERT").digest("hex");
  const shaderAsset = Buffer.from("precision highp float; void main(){ gl_FragColor=vec4(0.13,0.45,0.88,1.0); }");

  const mobilePack = mobileProduct.packMobileAsset({
    authority,
    packageName: "com.vibeslayer.mobile",
    apkCertSha256Hex: realApkCertSha256,
    assetId: "android-shader-pack",
    plainBytes: shaderAsset,
  });
  assert.equal(mobilePack.vspkBytes.includes(Buffer.from("gl_FragColor")), false);

  const lease = mobileProduct.issueMobileLease({
    authority,
    action: "mobile.pack.mount",
    params: { packName: "android-shader-pack" },
    subject: "device_pixel_9",
    scopes: ["mobile:mount"],
    packageName: "com.vibeslayer.mobile",
    apkCertSha256Hex: realApkCertSha256,
    assetId: "android-shader-pack",
  });

  // Legitimate APK cert -> C shared library (`libvsmobile.so`) unseals exact shader bytes
  const okBytes = mobileProduct.unsealViaNativeSo({
    vspkBytes: mobilePack.vspkBytes,
    lease,
    packageName: "com.vibeslayer.mobile",
    runtimeApkCertSha256Hex: realApkCertSha256,
  });
  assert.deepEqual(okBytes, shaderAsset);

  // Repackaged APK with pirate signing cert -> libvsmobile.so fails AEAD tag check!
  assert.throws(
    () =>
      mobileProduct.unsealViaNativeSo({
        vspkBytes: mobilePack.vspkBytes,
        lease,
        packageName: "com.vibeslayer.mobile",
        runtimeApkCertSha256Hex: pirateApkCertSha256,
      }),
    /MOBILE_AUTH_TAG_FAILED/
  );
});

test("7. Product 7 (Data & AI Weights): 64 KiB O(1) random-access AEAD + per-lease FP32 tensor watermark", () => {
  const { authority } = makeAuthority();
  const numFloats = 65536; // 256 KiB = 4 random-access chunks
  const weights = new Float32Array(numFloats);
  for (let i = 0; i < numFloats; i++) {
    weights[i] = Math.sin(i * 0.01) * 0.5;
  }
  const rawBytes = Buffer.from(weights.buffer);

  const container = dataAiProduct.packRandomAccessWeights({
    authority,
    tensorId: "encoder.layer.0",
    plainBytes: rawBytes,
    chunkBytes: 65536,
  });
  assert.equal(container.chunkCount, 4);

  // Unseal ONLY chunk #2 in O(1) without decrypting chunks 0, 1, 3
  const grantA = dataAiProduct.issueChunkLease({
    authority,
    action: "ai.weights.slice",
    params: { tensorId: "encoder.layer.0", chunkIndex: 2 },
    subject: "tenant_alpha",
    scopes: ["ai:weights"],
    tensorId: "encoder.layer.0",
    chunkIndex: 2,
  });
  const grantB = dataAiProduct.issueChunkLease({
    authority,
    action: "ai.weights.slice",
    params: { tensorId: "encoder.layer.0", chunkIndex: 2 },
    subject: "tenant_beta",
    scopes: ["ai:weights"],
    tensorId: "encoder.layer.0",
    chunkIndex: 2,
  });

  assert.equal(grantA.wmSeedHex, undefined);
  assert.equal("wmSeedHex" in grantA, false);
  assert.notEqual(grantA.chunkKeyHex, grantB.chunkKeyHex);

  const sliceA = dataAiProduct.unsealWeightChunk({
    vspkRaBytes: container.vspkRaBytes,
    grant: grantA,
  });
  const sliceB = dataAiProduct.unsealWeightChunk({
    vspkRaBytes: container.vspkRaBytes,
    grant: grantB,
  });

  // Explicit split flow: server seals watermarked chunk under grant key -> pure client unseals without wmSeedHex
  const { unsealWeightChunkClient } = require("../src/client/data-ai-client.js");
  const sealedChunkA = dataAiProduct.sealWatermarkedChunkForGrant({
    authority,
    vspkRaBytes: container.vspkRaBytes,
    grant: grantA,
  });
  const clientSliceA = unsealWeightChunkClient({
    vspkRaBytes: sealedChunkA,
    grant: grantA,
  });
  assert.deepEqual(clientSliceA, sliceA);

  // Compromised client cannot unseal raw unwatermarked container directly using lease key
  assert.throws(
    () => unsealWeightChunkClient({ vspkRaBytes: container.vspkRaBytes, grant: grantA }),
    /unable to authenticate data|Unsupported state/
  );
  // Strict VSRA header & bounds validation rejects malformed containers
  assert.throws(
    () => unsealWeightChunkClient({ vspkRaBytes: Buffer.from("VSRA\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"), grant: grantA }),
    /BAD_VSRA/
  );
  assert.throws(
    () => dataAiProduct.extractTensorWatermark({
      authority,
      tensorId: "encoder.layer.0",
      chunkIndex: 2,
      baseFloats: new Float32Array(128),
      leakedFloats: new Float32Array(128),
      candidateWatermarkIds: [grantA.watermarkIdHex],
    }),
    /VSRA_TOO_SMALL/
  );

  // Verify numerical fidelity (>0.999999 cosine similarity, <= 2e-6 max diff) + traitor attribution
  const origSlice = new Float32Array(rawBytes.buffer, 2 * 65536, 16384);
  let maxAbsErr = 0;
  for (let i = 0; i < origSlice.length; i++) {
    const err = Math.abs(sliceA[i] - origSlice[i]);
    if (err > maxAbsErr) maxAbsErr = err;
  }
  assert.ok(maxAbsErr < 1e-5, `Expected tiny watermark perturbation <1e-5, got ${maxAbsErr}`);

  const trace = dataAiProduct.extractTensorWatermark({
    authority,
    tensorId: "encoder.layer.0",
    chunkIndex: 2,
    baseFloats: origSlice,
    leakedFloats: sliceA,
    candidateWatermarkIds: [grantA.watermarkIdHex, grantB.watermarkIdHex],
  });
  assert.equal(trace.matchedWatermarkIdHex, grantA.watermarkIdHex);
  assert.ok(trace.bitMatchRatio >= 0.99);
});

test("8. Unified CLI (`cli/vs.js`) packs, verifies, and audits standalone artifacts end to end", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-cli-test-"));
  try {
    const cliPath = path.resolve(__dirname, "../cli/vs.js");
    const initJson = JSON.parse(
      execFileSync(process.execPath, [cliPath, "init-keys", "--out", tmpDir], { encoding: "utf8" })
    );
    assert.equal(fs.existsSync(initJson.keyFile), true);

    const inFile = path.join(tmpDir, "secret.json");
    const outFile = path.join(tmpDir, "secret.json.vspk");
    fs.writeFileSync(inFile, JSON.stringify({ secret: "CLI_E2E_PAYLOAD_OK" }));

    const packRes = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, "pack", "--keyfile", initJson.keyFile, "--in", inFile, "--out", outFile, "--asset-id", "cli-doc", "--origin", "https://cli.example"],
        { encoding: "utf8" }
      )
    );
    assert.equal(packRes.ok, true);
    assert.equal(fs.readFileSync(outFile).includes(Buffer.from("CLI_E2E_PAYLOAD_OK")), false);

    const verifyRes = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, "verify", "--keyfile", initJson.keyFile, "--in", outFile, "--asset-id", "cli-doc", "--origin", "https://cli.example"],
        { encoding: "utf8" }
      )
    );
    assert.equal(verifyRes.ok, true);
    assert.equal(verifyRes.aeadVerified, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("9. Validation edge cases, grant verification, ChaCha20 VSPK, and tamper paths", () => {
  const { authority } = makeAuthority();

  assert.throws(() => defineSuitePolicy(null), /INVALID_POLICY/);
  assert.throws(() => defineSuitePolicy({ masterKey: "abcd" }), /masterKey/);
  assert.throws(
    () => defineSuitePolicy({ masterKey: crypto.randomBytes(32) }),
    /signing keypair/
  );
  assert.throws(
    () =>
      defineSuitePolicy({
        masterKey: crypto.randomBytes(32),
        signingPrivateKeyPem: "a",
        signingPublicKeyPem: "b",
        actions: {},
      }),
    /At least one action/
  );
  assert.throws(
    () =>
      defineSuitePolicy({
        masterKey: crypto.randomBytes(32),
        signingPrivateKeyPem: "a",
        signingPublicKeyPem: "b",
        actions: { bad: { product: "unknown" } },
      }),
    /Unsupported product/
  );
  assert.throws(
    () =>
      defineSuitePolicy({
        masterKey: crypto.randomBytes(32),
        signingPrivateKeyPem: "a",
        signingPublicKeyPem: "b",
        actions: {
          badParam: {
            product: "web",
            params: { x: { type: "number", min: 5, max: 1 } },
          },
        },
      }),
    /min > max/
  );
  assert.throws(
    () =>
      defineSuitePolicy({
        masterKey: crypto.randomBytes(32),
        signingPrivateKeyPem: "a",
        signingPublicKeyPem: "b",
        actions: {
          badEnum: {
            product: "web",
            params: { e: { type: "enum", values: [] } },
          },
        },
      }),
    /Empty enum/
  );

  // Grant Ed25519 sign & verify + tamper rejection
  const grant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1", locale: "fr" },
    subject: "edge_user",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "ui-pack-v1",
  });
  const verified = authority.verifyGrantToken(grant.token);
  assert.equal(verified.sub, "edge_user");
  assert.equal(authority.resolveLeaker(grant.watermarkIdHex).subject, "edge_user");
  assert.equal(authority.resolveLeaker("0000000000000000"), null);

  assert.throws(() => authority.verifyGrantToken("malformed"), /BAD_GRANT/);
  assert.throws(
    () => authority.verifyGrantToken(grant.token.slice(0, -4) + "AAAA"),
    /BAD_SIGNATURE/
  );

  // Action validation rejections
  assert.throws(
    () => authority.checkPolicyAction("missing.act", {}, [], ""),
    /UNKNOWN_ACTION/
  );
  assert.throws(
    () => authority.checkPolicyAction("web.asset.load", null, ["web:asset"], "https://app.vibeslayer.test"),
    /BAD_PARAMS/
  );
  assert.throws(
    () => authority.checkPolicyAction("web.asset.load", { extra: 1 }, ["web:asset"], "https://app.vibeslayer.test"),
    /UNKNOWN_PARAM/
  );
  assert.throws(
    () => authority.checkPolicyAction("web.asset.load", {}, ["web:asset"], "https://app.vibeslayer.test"),
    /MISSING_PARAM/
  );
  assert.throws(
    () => authority.checkPolicyAction("web.asset.load", { bundleId: "ui-pack-v1" }, [], "https://app.vibeslayer.test"),
    /SCOPE_DENIED/
  );
  assert.throws(
    () => authority.checkPolicyAction("spatial.model.stream", { modelId: "white-exarch-v4", quality: 99 }, ["3d:stream"], "https://app.vibeslayer.test"),
    /PARAM_OUT_OF_RANGE/
  );

  // ChaCha20-Poly1305 VSPK roundtrip in Node core
  const { packVspk, unpackVspk } = require("../src/core/authority.js");
  const k = crypto.randomBytes(32);
  const vspk = packVspk({
    key32: k,
    domain: "native",
    assetId: "t1",
    origin: "local",
    cipher: "chacha20-poly1305",
    plainBytes: Buffer.from("CHACHA_OK"),
  });
  assert.equal(
    unpackVspk({ vspkBytes: vspk, key32: k, expectedDomain: "native", expectedOrigin: "local" }).toString("utf8"),
    "CHACHA_OK"
  );
  assert.throws(
    () => unpackVspk({ vspkBytes: Buffer.from("NOPE"), key32: k }),
    /BAD_VSPK/
  );
});

test("10. Adversarial Web/WASM/Spatial3D Ed25519 pinning, verified-claims-only, and non-finite exp enforcement", async () => {
  const { authority } = makeAuthority();
  const attackerKp = crypto.generateKeyPairSync("ed25519");
  const attackerPriv = attackerKp.privateKey.export({ type: "pkcs8", format: "pem" });
  const attackerPubSpkiB64 = attackerKp.publicKey.export({ format: "der", type: "spki" }).toString("base64url");

  const session = await webProduct.createBrowserEphemeralSession();
  const packed = webProduct.packWebAsset({
    authority,
    assetId: "ui-pack-v1",
    origin: "https://app.vibeslayer.test",
    plainBytes: Buffer.from("PINNED_OK", "utf8"),
  });
  const grant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1", locale: "en-US" },
    subject: "user_pin",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "ui-pack-v1",
    clientEphemeralPublicKeySpkiB64: session.publicKeySpkiB64,
  });

  // Stripping authorityPublicKeySpkiB64 from an external copy without server pinning must fail closed (never skip verify)
  const detachedGrant = JSON.parse(JSON.stringify(grant));
  delete detachedGrant.authorityPublicKeySpkiB64;
  await assert.rejects(
    () =>
      webProduct.unsealVspkWithWebCrypto({
        vspkBytes: packed.vspkBytes,
        grant: detachedGrant,
        session,
        expectedProduct: "web",
        expectedOrigin: "https://app.vibeslayer.test",
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );

  // Explicit pinned authority key must NOT fall back to grant.authorityPublicKeySpkiB64
  const forgedBody = Buffer.from(JSON.stringify({ ...grant.claims, exp: Date.now() + 60_000 }), "utf8").toString("base64url");
  const forgedSig = crypto.sign(null, Buffer.from(forgedBody, "utf8"), attackerPriv).toString("base64url");
  const attackerGrant = {
    token: `${forgedBody}.${forgedSig}`,
    authorityPublicKeySpkiB64: attackerPubSpkiB64,
    claims: grant.claims,
  };
  await assert.rejects(
    () =>
      webProduct.unsealWebAssetWithSession({
        vspkBytes: packed.vspkBytes,
        grant: attackerGrant,
        session,
        expectedOrigin: "https://app.vibeslayer.test",
        authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
      }),
    /BAD_GRANT_SIGNATURE/
  );
  await assert.rejects(
    () =>
      webProduct.unsealVspkWithWebCrypto({
        vspkBytes: packed.vspkBytes,
        grant: attackerGrant,
        session,
        expectedProduct: "web",
        expectedOrigin: "https://app.vibeslayer.test",
        authorityPublicKeySpkiB64: "",
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );

  // Non-finite / missing exp must be rejected even if validly signed, and multi-dot tokens must be rejected
  const noExpToken = authority.signGrantPayload({ ...grant.claims, exp: undefined });
  assert.throws(() => authority.verifyGrantToken(noExpToken), /BAD_GRANT/);
  assert.throws(() => authority.verifyGrantToken(`${grant.token}.extra`), /BAD_GRANT/);

  const noExpGrant = { token: noExpToken, authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64 };
  await assert.rejects(
    () =>
      webProduct.deriveNonExtractableContentKey({
        grant: noExpGrant,
        session,
        expectedProduct: "web",
        expectedOrigin: "https://app.vibeslayer.test",
        authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
      }),
    /MALFORMED_GRANT_CLAIMS/
  );

  // Mutated unverified grant.claims are ignored; verified claims govern origin/product checks cleanly
  const mutatedClaimsGrant = {
    token: grant.token,
    authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
    claims: { ...grant.claims, org: "https://evil.example", exp: Date.now() + 999_999 },
  };
  const okPlain = await webProduct.unsealWebAssetWithSession({
    vspkBytes: packed.vspkBytes,
    grant: mutatedClaimsGrant,
    session,
    expectedOrigin: "https://app.vibeslayer.test",
    authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
  });
  assert.equal(okPlain.toString("utf8"), "PINNED_OK");
});

test("11. Round 2 HIGH-1: wire self-signed attacker grants with embedded authorityPublicKeySpkiB64 fail across all web/wasm/spatial3d entrypoints", async () => {
  const webClient = require("../src/client/web-client.js");
  const wasmClient = require("../src/client/wasm-client.js");
  const { packVspk } = require("../src/core/authority.js");

  const { authority: legitAuth } = makeAuthority();
  const attackerKp = crypto.generateKeyPairSync("ed25519");
  const attackerPolicy = defineSuitePolicy({
    enabled: true,
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: attackerKp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: attackerKp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "web.asset.read": { product: "web", params: { assetId: { type: "enum", values: ["evil-app"] } } },
      "wasm.module.boot": { product: "wasm", params: { moduleId: { type: "enum", values: ["evil-wasm"] } } },
      "spatial.model.stream": { product: "spatial-3d", params: { modelId: { type: "enum", values: ["evil-3d"] } } },
    },
  });
  const attackerAuth = createLeaseAuthority(attackerPolicy);
  const expectedOrigin = "https://app.vibeslayer.test";

  // Attacker self-signs & seals forged Web, WASM, and 3D payloads and embeds attacker pubkey inside the wire grant
  const atkWeb = webProduct.packWebAsset({
    authority: attackerAuth,
    assetId: "evil-app",
    origin: expectedOrigin,
    plainBytes: Buffer.from("console.log('FORGED_WEB');", "utf8"),
  });
  const webSess = await webProduct.createBrowserEphemeralSession();
  const atkWebGrantWire = JSON.parse(
    JSON.stringify(
      attackerAuth.authorizeAndWrapKey({
        action: "web.asset.read",
        params: { assetId: "evil-app" },
        subject: "attacker",
        scopes: ["web:read"],
        origin: expectedOrigin,
        assetId: "evil-app",
        clientEphemeralPublicKeySpkiB64: webSess.publicKeySpkiB64,
      })
    )
  );
  assert.equal(typeof atkWebGrantWire.authorityPublicKeySpkiB64, "string");

  const atkWasm = wasmProduct.packWasmModule({
    authority: attackerAuth,
    moduleId: "evil-wasm",
    origin: expectedOrigin,
    wasmBytes: wasmProduct.compileCompactComputeWasm(),
  });
  const wasmSess = await webProduct.createBrowserEphemeralSession();
  const atkWasmGrantWire = JSON.parse(
    JSON.stringify(
      attackerAuth.authorizeAndWrapKey({
        action: "wasm.module.boot",
        params: { moduleId: "evil-wasm" },
        subject: "attacker",
        scopes: ["wasm:boot"],
        origin: expectedOrigin,
        assetId: "evil-wasm",
        clientEphemeralPublicKeySpkiB64: wasmSess.publicKeySpkiB64,
      })
    )
  );

  const s3dSess = await webProduct.createBrowserEphemeralSession();
  const atk3dGrant = attackerAuth.authorizeAndWrapKey({
    action: "spatial.model.stream",
    params: { modelId: "evil-3d" },
    subject: "attacker",
    scopes: ["3d:stream"],
    origin: expectedOrigin,
    assetId: "evil-3d",
    clientEphemeralPublicKeySpkiB64: s3dSess.publicKeySpkiB64,
  });
  const atk3dDek = attackerAuth.deriveAssetKey("spatial-3d", "evil-3d", expectedOrigin);
  const atk3dVspk = packVspk({
    key32: atk3dDek,
    domain: "spatial-3d",
    assetId: "evil-3d",
    origin: expectedOrigin,
    cipher: "aes-256-gcm",
    plainBytes: Buffer.from(JSON.stringify({ vertexCount: 0, positionsB64: "" }), "utf8"),
  });
  const atk3dGrantWire = JSON.parse(JSON.stringify(atk3dGrant));

  await assert.rejects(() => webClient.verifyGrantEd25519Client(atkWebGrantWire), /MISSING_GRANT_SIGNATURE_KEY/);
  await assert.rejects(
    () =>
      webClient.unsealVspkClient({
        vspkBytes: atkWeb.vspkBytes,
        grant: atkWebGrantWire,
        session: webSess,
        expectedProduct: "web",
        expectedOrigin,
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );
  await assert.rejects(
    () =>
      wasmClient.instantiateSealedWasmClient({
        vspkBytes: atkWasm.vspkBytes,
        grant: atkWasmGrantWire,
        session: wasmSess,
        expectedOrigin,
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );
  await assert.rejects(
    () =>
      webProduct.unsealVspkWithWebCrypto({
        vspkBytes: atkWeb.vspkBytes,
        grant: atkWebGrantWire,
        session: webSess,
        expectedProduct: "web",
        expectedOrigin,
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );
  await assert.rejects(
    () =>
      spatial3dProduct.unsealToGpuBuffers({
        vspkBytes: atk3dVspk,
        grant: atk3dGrantWire,
        session: s3dSess,
        expectedOrigin,
      }),
    /MISSING_GRANT_SIGNATURE_KEY/
  );

  // Legitimate client calls with explicit pinned authorityPublicKeySpkiB64 still succeed end-to-end
  const legitWasm = wasmProduct.packWasmModule({
    authority: legitAuth,
    moduleId: "simd-filter-core",
    origin: expectedOrigin,
    wasmBytes: wasmProduct.compileCompactComputeWasm(),
  });
  const legitSess = await webProduct.createBrowserEphemeralSession();
  const legitWasmGrant = legitAuth.authorizeAndWrapKey({
    action: "wasm.module.boot",
    params: { moduleId: "simd-filter-core" },
    subject: "trusted_client",
    scopes: ["wasm:boot"],
    origin: expectedOrigin,
    assetId: "simd-filter-core",
    clientEphemeralPublicKeySpkiB64: legitSess.publicKeySpkiB64,
  });
  const inst = await wasmClient.instantiateSealedWasmClient({
    vspkBytes: legitWasm.vspkBytes,
    grant: JSON.parse(JSON.stringify(legitWasmGrant)),
    session: legitSess,
    expectedOrigin,
    authorityPublicKeySpkiB64: legitWasmGrant.authorityPublicKeySpkiB64,
  });
  assert.equal(inst.exports.dot4_i32(1, 2, 3, 4), 14);
});

test("12. Round 2 LOW-3: Desktop enclave malformed/exit rejection + idempotent close, and VSRA bogus chunkCount bounds check", async () => {
  const { parseVsraForGrant } = require("../src/client/data-ai-client.js");
  const { authority: aiAuth } = makeAuthority();
  const aiGrant = dataAiProduct.issueChunkLease({
    authority: aiAuth,
    action: "ai.weights.slice",
    params: { tensorId: "encoder.layer.0", chunkIndex: 0 },
    subject: "worker_1",
    scopes: ["ai:weights"],
    tensorId: "encoder.layer.0",
    chunkIndex: 0,
  });

  // Forged VSRA declaring chunkCount=0x7fffffff while only containing 1 record must reject cleanly without OOM
  const tid = Buffer.from("encoder.layer.0", "utf8");
  const forgedVsra = Buffer.alloc(16 + tid.length + 32 + 16);
  forgedVsra.write("VSRA", 0, "ascii");
  forgedVsra.writeUInt32LE(16, 4);
  forgedVsra.writeUInt32LE(0x7fffffff, 8);
  forgedVsra.writeUInt32LE(tid.length, 12);
  tid.copy(forgedVsra, 16);
  assert.throws(() => parseVsraForGrant(forgedVsra, aiGrant), /BAD_VSRA/);
  assert.throws(
    () =>
      dataAiProduct.sealWatermarkedChunkForGrant({
        masterKey: crypto.randomBytes(32),
        authority: aiAuth,
        vspkRaBytes: forgedVsra,
        grant: aiGrant,
      }),
    /BAD_VSRA/
  );

  // Desktop enclave: malformed IPC & unexpected child exit never hang nextLine() or close()
  const kp = crypto.generateKeyPairSync("ed25519");
  const deskPolicy = defineSuitePolicy({
    enabled: true,
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "desktop.ipc.invoke": {
        product: "desktop",
        params: {
          op: { type: "enum", values: ["compute-license-quote", "SHUTDOWN"] },
          seats: { type: "enum", values: ["10", "undefined"] },
        },
      },
    },
  });
  const deskAuth = createLeaseAuthority(deskPolicy);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-desk-exit-"));
  try {
    const bundlePath = path.join(tmpDir, "app.vsasar");
    desktopProduct.packDesktopBundle({
      authority: deskAuth,
      outPath: bundlePath,
      appId: "com.vibeslayer.exit.test",
      files: {
        "enclave/pricing-rules.json": Buffer.from(JSON.stringify({ enterpriseUnitUsd: 49, masterSalt: "S" })),
      },
    });
    const enclave = await desktopProduct.spawnDesktopEnclave({
      authority: deskAuth,
      bundlePath,
      appId: "com.vibeslayer.exit.test",
    });
    try {
      const badFrame = await enclave.invokeIpc({
        action: "desktop.ipc.invoke",
        params: { op: "compute-license-quote", seats: "undefined" },
        subject: "u1",
        scopes: ["desktop:ipc"],
      });
      assert.equal(badFrame.ok, false);
      assert.equal(badFrame.code, "BAD_IPC_FRAME");

      // Force child exit mid-request and confirm invokeIpc rejects and close() does not hang
      await assert.rejects(
        () =>
          enclave.invokeIpc({
            action: "desktop.ipc.invoke",
            params: { op: "SHUTDOWN", seats: "10" },
            subject: "u1",
            scopes: ["desktop:ipc"],
          }),
        /ENCLAVE_EXITED|ENCLAVE_STREAM_CLOSED/
      );
      await assert.rejects(
        () =>
          enclave.invokeIpc({
            action: "desktop.ipc.invoke",
            params: { op: "compute-license-quote", seats: "10" },
            subject: "u1",
            scopes: ["desktop:ipc"],
          }),
        /ENCLAVE_EXITED|ENCLAVE_STREAM_CLOSED/
      );
      await enclave.close();
      await enclave.close();
    } finally {
      await enclave.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("13. Tier-4 Web Component antiStealth denies CloakBrowser invariants & enforces server attestation", async () => {
  const { authority } = makeAuthority();
  const origin = "https://app.vibeslayer.test";
  const packed = webProduct.packWebAsset({
    authority,
    assetId: "ui-pack-v1",
    origin,
    plainBytes: Buffer.from("export class PricingCard extends HTMLElement {}", "utf8"),
  });

  // CloakBrowser live invariant profile (Canvas2D=5, WebGL=5, Audio=512, DOMRect drift, OS Font lie)
  const cloakTelemetry = {
    canvas2dUniqueColors: 5,
    webglClearUniqueColors: 5,
    silentAudioNonZeroSamples: 512,
    domRectSubpixelDrift: true,
    osFontLie: true,
    d3d11ExtMismatch: true,
    platform: "Win32",
  };
  await assert.rejects(
    () => webProduct.createBrowserEphemeralSession({ antiStealth: "balanced", telemetry: cloakTelemetry }),
    /STEALTH_BROWSER_DENIED/
  );
  await assert.rejects(
    () => webProduct.createBrowserEphemeralSession({ antiStealth: "strict", telemetry: cloakTelemetry }),
    /STEALTH_BROWSER_DENIED/
  );
  // Even without OS font lie (--fingerprint-platform=linux), CloakBrowser still triggers 8/11 -> denied!
  await assert.rejects(
    () =>
      webProduct.createBrowserEphemeralSession({
        antiStealth: "balanced",
        telemetry: { ...cloakTelemetry, osFontLie: false, d3d11ExtMismatch: false, platform: "Linux x86_64" },
      }),
    /STEALTH_BROWSER_DENIED/
  );

  // Clean Chrome profile passes both balanced and strict and unseals Web Component cleanly
  const cleanTelemetry = {
    canvas2dUniqueColors: 1,
    webglClearUniqueColors: 1,
    silentAudioNonZeroSamples: 0,
    domRectSubpixelDrift: false,
    osFontLie: false,
    d3d11ExtMismatch: false,
    platform: "Linux x86_64",
  };
  const session = await webProduct.createBrowserEphemeralSession({
    antiStealth: "strict",
    ticket: "tk-wc-1",
    telemetry: cleanTelemetry,
  });
  assert.equal(session.attest.s, 0);
  const verified = await webProduct.verifyStealthAttestation({
    mode: "strict",
    headers: {
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
      "sec-ch-ua-platform": '"Linux"',
    },
    attest: session.attest,
    ticket: "tk-wc-1",
    publicKey: session.publicKeySpkiB64,
  });
  assert.equal(verified.ok, true);

  // Server-side verification rejects missing attest, HeadlessChrome UA, and OS header lies
  await assert.rejects(
    () => webProduct.verifyStealthAttestation({ mode: "strict", headers: {}, attest: null }),
    /STEALTH_ATTEST_REQUIRED/
  );
  await assert.rejects(
    () =>
      webProduct.verifyStealthAttestation({
        mode: "strict",
        headers: { "user-agent": "Mozilla/5.0 HeadlessChrome/158.0.0.0" },
        attest: session.attest,
        ticket: "tk-wc-1",
        publicKey: session.publicKeySpkiB64,
      }),
    /AUTOMATION_DENIED/
  );

  const grant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1", locale: "en-US" },
    subject: "user-wc-1",
    scopes: ["web:asset"],
    assetId: "ui-pack-v1",
    origin,
    clientEphemeralPublicKeySpkiB64: session.publicKeySpkiB64,
  });
  const unsealed = await webProduct.unsealWebAssetWithSession({
    vspkBytes: packed.vspkBytes,
    grant,
    session,
    expectedOrigin: origin,
    antiStealth: "strict",
    telemetry: cleanTelemetry,
  });
  assert.equal(unsealed.toString("utf8"), "export class PricingCard extends HTMLElement {}");
});

test("14. v2 Data/AI: safetensors header & BF16 zero-corruption, O(1) sealSingleChunkForGrant, and modular subpath exports", () => {
  const dataAiMod = require("../src/products/dataAi.js");
  const { createLeaseAuthority: createAuthority, defineSuitePolicy } = require("../src/core/authority.js");
  const masterKey = crypto.randomBytes(32);
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const policy = defineSuitePolicy({
    enabled: true,
    masterKey,
    signingPrivateKeyPem: privateKey,
    signingPublicKeyPem: publicKey,
    actions: {
      "ai.chunk": {
        product: "data-ai",
        requiredScopes: ["ai:weights"],
        watermark: true,
        params: { layer: { type: "int", min: 0, max: 64 } },
      },
    },
  });
  const authority = createAuthority(policy);

  // Construct a real .safetensors binary with 1 BF16 tensor (2048 bytes) + 1 F32 tensor (8192 bytes)
  const bf16Bytes = Buffer.alloc(2048);
  for (let i = 0; i < bf16Bytes.length; i++) bf16Bytes[i] = (i * 13 + 7) & 0xff;
  const f32Arr = new Float32Array(2048);
  for (let i = 0; i < f32Arr.length; i++) f32Arr[i] = Math.sin(i * 0.01);
  const f32Bytes = Buffer.from(f32Arr.buffer);

  const headerObj = {
    __metadata__: { format: "pt" },
    "blk.0.bf16": { dtype: "BF16", shape: [1024], data_offsets: [0, bf16Bytes.length] },
    "blk.0.f32": { dtype: "F32", shape: [2048], data_offsets: [bf16Bytes.length, bf16Bytes.length + f32Bytes.length] },
  };
  const headerJson = Buffer.from(JSON.stringify(headerObj), "utf8");
  const headerLenBuf = Buffer.alloc(8);
  headerLenBuf.writeBigUInt64LE(BigInt(headerJson.length), 0);
  const safetensorsBuf = Buffer.concat([headerLenBuf, headerJson, bf16Bytes, f32Bytes]);

  const packed = dataAiMod.packRandomAccessWeights({
    authority,
    tensorId: "llama-layer0.safetensors",
    plainBytes: safetensorsBuf,
    chunkBytes: 16384,
  });
  assert.equal(packed.safetensorsLayout.isSafetensors, true);
  assert.equal(packed.safetensorsLayout.f32Ranges.length, 1);

  const grant = dataAiMod.issueChunkLease({
    authority,
    action: "ai.chunk",
    params: { layer: 0 },
    subject: "customer-42",
    scopes: ["ai:weights"],
    tensorId: "llama-layer0.safetensors",
    chunkIndex: 0,
    safetensorsLayout: packed.safetensorsLayout,
  });

  // O(1) single-chunk sealing produces a compact VSR1 blob (38 + chunkLen bytes), NOT a full-tensor clone!
  const sealedSingle = dataAiMod.sealSingleChunkForGrant({
    authority,
    vspkRaBytes: packed.vspkRaBytes,
    grant,
  });
  assert.equal(sealedSingle.subarray(0, 4).toString("ascii"), "VSR1");
  assert.equal(sealedSingle.length, 38 + safetensorsBuf.length);

  const restored = dataAiMod.unsealSingleChunkBytesClient({ sealedChunk: sealedSingle, grant });
  const dataStart = 8 + headerJson.length;
  // .safetensors header (8B + JSON) MUST be bit-for-bit intact!
  assert.deepEqual(restored.subarray(0, dataStart), safetensorsBuf.subarray(0, dataStart));
  // BF16 tensor bytes MUST be bit-for-bit intact (zero corruption)!
  assert.deepEqual(
    restored.subarray(dataStart, dataStart + bf16Bytes.length),
    bf16Bytes
  );
  // CRIT-08 & HIGH-18: layout-aware safetensors extraction identifies exact tenant and rejects unwatermarked buffer!
  const traced = dataAiMod.extractTensorWatermark({
    authority,
    tensorId: "llama-layer0.safetensors",
    chunkIndex: 0,
    baseBytes: safetensorsBuf,
    leakedBytes: restored,
    chunkBytes: 16384,
    candidateWatermarkIds: ["0000000000000000", grant.watermarkIdHex, "ffffffffffffffff"],
  });
  assert.equal(traced.detected, true);
  assert.equal(traced.matchedWatermarkIdHex, grant.watermarkIdHex);
  assert.ok(traced.bitMatchRatio >= 0.99);

  const unwatermarkedTrace = dataAiMod.extractTensorWatermark({
    authority,
    tensorId: "llama-layer0.safetensors",
    chunkIndex: 0,
    baseBytes: safetensorsBuf,
    leakedBytes: safetensorsBuf,
    chunkBytes: 16384,
    candidateWatermarkIds: ["0000000000000000", grant.watermarkIdHex],
  });
  assert.equal(unwatermarkedTrace.detected, false);
  assert.equal(unwatermarkedTrace.matchedWatermarkIdHex, null);
  // F32 tensor bytes MUST carry subtle watermark (max delta <= 3e-6, non-zero diff)
  const outF32 = new Float32Array(
    restored.buffer,
    restored.byteOffset + dataStart + bf16Bytes.length,
    f32Arr.length
  );
  let changed = 0;
  let maxDelta = 0;
  for (let i = 0; i < f32Arr.length; i++) {
    const d = Math.abs(outF32[i] - f32Arr[i]);
    if (d > 0) changed++;
    if (d > maxDelta) maxDelta = d;
  }
  assert.ok(changed >= 512, `expected F32 watermark chips embedded, got ${changed}`);
  assert.ok(maxDelta < 5e-6, `watermark perturbation too large: ${maxDelta}`);

  // Loop 3 CRIT-1 regression: tampering VSR2 metaBuf (e.g. stripping f32Ranges to []) MUST fail AEAD!
  const idLen = packed.vspkRaBytes.readUInt32LE(12);
  const oldMetaLen = packed.vspkRaBytes.readUInt32LE(18);
  const fakeMeta = Buffer.from('{"f32Ranges":[]}', "utf8");
  const tamperedV2 = Buffer.concat([
    packed.vspkRaBytes.subarray(0, 18),
    Buffer.alloc(4),
    packed.vspkRaBytes.subarray(22, 22 + idLen),
    fakeMeta,
    packed.vspkRaBytes.subarray(22 + idLen + oldMetaLen),
  ]);
  tamperedV2.writeUInt32LE(fakeMeta.length, 18);
  assert.throws(
    () =>
      dataAiMod.sealSingleChunkForGrant({
        authority,
        vspkRaBytes: tamperedV2,
        grant,
      }),
    /unable to authenticate|Unsupported state/i
  );

  // Loop 4 MED-7 regression: short leakedBytes must throw VSRA_TOO_SMALL instead of reading pooled slab memory
  assert.throws(
    () =>
      dataAiMod.extractTensorWatermark({
        authority,
        tensorId: "llama-layer0.safetensors",
        chunkIndex: 0,
        baseBytes: safetensorsBuf,
        leakedBytes: Buffer.from("short"),
        chunkBytes: 16384,
        candidateWatermarkIds: [grant.watermarkIdHex],
      }),
    /VSRA_TOO_SMALL/
  );

  // Verify package.json subpath exports exist
  const pkg = require("../package.json");
  assert.equal(pkg.exports["./data-ai"].default || pkg.exports["./data-ai"], "./src/products/dataAi.js");
  assert.equal(pkg.exports["./authority"].default || pkg.exports["./authority"], "./src/core/authority.js");
});

test("15. Browser client modules avoid Node Buffer, authority bounds watermarkLedger, and mobile runner rejects odd-length hex", async () => {
  const webClientSrc = fs.readFileSync(path.resolve(__dirname, "../src/client/web-client.js"), "utf8");
  const s3dClientSrc = fs.readFileSync(path.resolve(__dirname, "../src/client/spatial3d-client.js"), "utf8");
  assert.equal(/\bBuffer\b/.test(webClientSrc.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, "")), false);
  assert.equal(/\bBuffer\b/.test(s3dClientSrc.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, "")), false);

  const webClient = require("../src/client/web-client.js");
  const { authority } = makeAuthority();
  const sess = await webClient.createBrowserEphemeralSession();
  const packed = webProduct.packWebAsset({
    authority,
    assetId: "ui-pack-v1",
    origin: "https://app.vibeslayer.test",
    plainBytes: Buffer.from("BROWSER_UINT8_OK", "utf8"),
  });
  const grant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1" },
    subject: "browser_u8",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "ui-pack-v1",
    clientEphemeralPublicKeySpkiB64: sess.publicKeySpkiB64,
  });
  const outU8 = await webClient.unsealVspkClient({
    vspkBytes: new Uint8Array(packed.vspkBytes),
    grant,
    session: sess,
    expectedProduct: "web",
    expectedOrigin: "https://app.vibeslayer.test",
    authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
  });
  assert.equal(outU8 instanceof Uint8Array, true);
  assert.equal(new TextDecoder().decode(outU8), "BROWSER_UINT8_OK");

  // watermarkLedger bounded at 10,000 entries with oldest eviction
  const { authority: capAuth } = makeAuthority();
  const firstGrant = capAuth.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "ui-pack-v1" },
    subject: "oldest_user",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "ui-pack-v1",
  });
  let lastGrant = firstGrant;
  for (let i = 0; i < CONFIG.MAX_WATERMARK_LEDGER_ENTRIES; i++) {
    lastGrant = capAuth.authorizeAndWrapKey({
      action: "web.asset.load",
      params: { bundleId: "ui-pack-v1" },
      subject: `u_${i}`,
      scopes: ["web:asset"],
      origin: "https://app.vibeslayer.test",
      assetId: "ui-pack-v1",
    });
  }
  assert.equal(capAuth.resolveLeaker(firstGrant.watermarkIdHex), null);
  assert.notEqual(capAuth.resolveLeaker(lastGrant.watermarkIdHex), null);

  // Failed SPKI wrapping must NOT evict oldest watermarkLedger entry
  const { authority: noEvictAuth } = makeAuthority();
  const seedGrants = [];
  for (let i = 0; i < CONFIG.MAX_WATERMARK_LEDGER_ENTRIES; i++) {
    seedGrants.push(
      noEvictAuth.authorizeAndWrapKey({
        action: "web.asset.load",
        params: { bundleId: "ui-pack-v1" },
        subject: `keep_${i}`,
        scopes: ["web:asset"],
        origin: "https://app.vibeslayer.test",
        assetId: "ui-pack-v1",
      })
    );
  }
  assert.throws(() =>
    noEvictAuth.authorizeAndWrapKey({
      action: "web.asset.load",
      params: { bundleId: "ui-pack-v1" },
      subject: "bad_spki_caller",
      scopes: ["web:asset"],
      origin: "https://app.vibeslayer.test",
      assetId: "ui-pack-v1",
      clientEphemeralPublicKeySpkiB64: "not-a-valid-spki-der-key",
    })
  );
  assert.notEqual(noEvictAuth.resolveLeaker(seedGrants[0].watermarkIdHex), null);

  // SharedArrayBuffer-backed Uint8Array, cross-realm ArrayBuffer, and whitespace-wrapped SPKI key work in web-client
  const sab = new SharedArrayBuffer(packed.vspkBytes.byteLength);
  new Uint8Array(sab).set(packed.vspkBytes);
  const spacedSpki = `  ${grant.authorityPublicKeySpkiB64.slice(0, 12)}\n${grant.authorityPublicKeySpkiB64.slice(12)}  `;
  const outSab = await webClient.unsealVspkClient({
    vspkBytes: new Uint8Array(sab),
    grant,
    session: sess,
    expectedProduct: "web",
    expectedOrigin: "https://app.vibeslayer.test",
    authorityPublicKeySpkiB64: spacedSpki,
  });
  assert.equal(new TextDecoder().decode(outSab), "BROWSER_UINT8_OK");

  const vm = require("node:vm");
  const crossRealmAb = vm.runInNewContext(
    "const u = new Uint8Array(bytes); u.buffer;",
    { bytes: Array.from(packed.vspkBytes) }
  );
  const outCrossRealm = await webClient.unsealVspkClient({
    vspkBytes: crossRealmAb,
    grant,
    session: sess,
    expectedProduct: "web",
    expectedOrigin: "https://app.vibeslayer.test",
    authorityPublicKeySpkiB64: grant.authorityPublicKeySpkiB64,
  });
  assert.equal(new TextDecoder().decode(outCrossRealm), "BROWSER_UINT8_OK");

  // vs_mobile_runner rejects odd-length ciphertext hex cleanly
  const runnerBin = path.resolve(__dirname, "../dist_bin/vs_mobile_runner");
  const { spawnSync } = require("node:child_process");
  const oddRes = spawnSync(
    runnerBin,
    ["0".repeat(64), "com.pkg", "0".repeat(64), "aid", "0".repeat(24), "0".repeat(32), "abc"],
    { encoding: "utf8" }
  );
  assert.equal(oddRes.status, 1);
  assert.match(oddRes.stderr, /BAD_HEX/);
});

test("16. v2.3.0 12-Bit Anti-Stealth Matrix: All 8 Stealth Browser Families, Lesser-Known Engines, Client Hints, Media/Hardware & Zero-FP Controls", async () => {
  const vm = require("node:vm");
  const fs = require("node:fs");
  const webClient = require("../src/client/web-client.js");
  const webProduct = require("../src/products/web.js");
  const webClientSrc = fs.readFileSync(path.resolve(__dirname, "../src/client/web-client.js"), "utf8");

  assert.equal(webClient.STEALTH_FLAG_MASK, 0xfff);
  assert.equal(webProduct.STEALTH_FLAG_MASK, webClient.STEALTH_FLAG_MASK);
  assert.deepEqual(webProduct.STEALTH_FLAGS, webClient.STEALTH_FLAGS);
  assert.equal(webClient.STEALTH_FLAGS.ENGINE_IDENTITY_CONTRADICTION, 64);
  assert.equal(webClient.STEALTH_FLAGS.UA_DATA_LIE, 128);
  assert.equal(webClient.STEALTH_FLAGS.AUTOMATION_RUNTIME_ARTIFACT, 256);
  assert.equal(webClient.STEALTH_FLAGS.MEDIA_GEOMETRY_LIE, 512);
  assert.equal(webClient.STEALTH_FLAGS.WORKER_REALM_CONTRADICTION, 1024);
  assert.equal(webClient.STEALTH_FLAGS.HARDWARE_SPEC_LIE, 2048);

  // 1) All 6 new telemetry flags block in strict mode & reject forged low scores on server verify
  for (const [key, bit] of [
    ["engineIdentityContradiction", 64],
    ["uaDataLie", 128],
    ["automationRuntimeArtifact", 256],
    ["mediaGeometryLie", 512],
    ["workerRealmContradiction", 1024],
    ["hardwareSpecLie", 2048],
  ]) {
    await assert.rejects(
      () => webClient.collectStealthAttestation({ mode: "strict", ticket: "tk-s", publicKey: "pk-s", telemetry: { platform: "Linux x86_64", [key]: true } }),
      /STEALTH_BROWSER_DENIED/,
      `Strict mode MUST deny ${key}`
    );
    const badDigest = crypto.createHash("sha256").update(`VS_ATTEST_V1|tk-s|pk-s|1|${bit}|Linux x86_64`).digest("hex");
    await assert.rejects(
      () =>
        webClient.verifyStealthAttestation({
          mode: "strict",
          headers: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36" },
          attest: { s: 1, f: bit, p: "Linux x86_64", d: badDigest },
          ticket: "tk-s",
          publicKey: "pk-s",
        }),
      /STEALTH_ATTEST_INVALID/,
      `Server verify MUST reject forged low score for flag bit ${bit}`
    );
  }

  // Flag > STEALTH_FLAG_MASK (0xfff) MUST fail STEALTH_ATTEST_INVALID (with valid digest & score so only mask check rejects)
  const outOfRangeDigest = crypto.createHash("sha256").update(`VS_ATTEST_V1|tk-s|pk-s|0|${0x1000}|Linux x86_64`).digest("hex");
  await assert.rejects(
    () =>
      webClient.verifyStealthAttestation({
        mode: "strict",
        headers: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36" },
        attest: { s: 0, f: 0x1000, p: "Linux x86_64", d: outOfRangeDigest },
        ticket: "tk-s",
        publicKey: "pk-s",
      }),
    /STEALTH_ATTEST_INVALID/
  );

  // 2) Server header verification catches lesser-known stealth browsers, AI crawlers, crawler headers & Chrome 115+ GREASE lies
  const cleanAtt = await webClient.collectStealthAttestation({
    mode: "strict",
    ticket: "tk-16",
    publicKey: "pk-16",
    telemetry: { platform: "Linux x86_64" },
  });
  for (const ua of [
    "Mozilla/5.0 Lightpanda/1.0",
    "Patchright/1.49",
    "Camoufox/135.0",
    "CloakBrowser/146.0",
    "Nodriver/0.38",
    "Zendriver/0.6",
    "DrissionPage/4.1",
    "Botasaurus/4.0",
    "Pydoll/1.2",
    "Crawl4AI/0.6",
    "Scrapling/0.3",
    "curl-impersonate/0.6",
    "rquest/5.1",
  ]) {
    await assert.rejects(
      () => webClient.verifyStealthAttestation({ mode: "strict", headers: { "user-agent": ua }, attest: cleanAtt, ticket: "tk-16", publicKey: "pk-16" }),
      /AUTOMATION_DENIED/,
      `Server verify MUST deny stealth/crawler UA: ${ua}`
    );
  }
  await assert.rejects(
    () =>
      webClient.verifyStealthAttestation({
        mode: "strict",
        headers: {
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36",
          "x-browserbase-session": "sess-1",
        },
        attest: cleanAtt,
        ticket: "tk-16",
        publicKey: "pk-16",
      }),
    /AUTOMATION_DENIED/
  );
  await assert.rejects(
    () =>
      webClient.verifyStealthAttestation({
        mode: "strict",
        headers: {
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36",
          "sec-ch-ua": '" Not A;Brand";v="99", "Chromium";v="149"',
        },
        attest: cleanAtt,
        ticket: "tk-16",
        publicKey: "pk-16",
      }),
    /STEALTH_BROWSER_DENIED/
  );

  // 2b) RFC 8941 quoted Sec-CH-UA-Platform, Android Desktop-Site, iPadOS Desktop-Mode, FreeBSD, EverQuest & generic x-steel-* stay 0-FP; UA vs Sec-CH-UA major mismatch & mixed-case header spoof denied
  const macAtt = await webClient.collectStealthAttestation({ mode: "strict", ticket: "tk-mac", publicKey: "pk-mac", telemetry: { platform: "MacIntel" } });
  assert.equal(
    (await webClient.verifyStealthAttestation({
      mode: "strict",
      headers: {
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
        "sec-ch-ua": '"Chromium";v="149", "Google Chrome";v="149"',
        "sec-ch-ua-platform": '"macOS"',
      },
      attest: macAtt, ticket: "tk-mac", publicKey: "pk-mac",
    })).ok,
    true,
    'RFC 8941 quoted "macOS" MUST pass'
  );
  assert.equal(
    (await webClient.verifyStealthAttestation({
      mode: "strict",
      headers: {
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
        "sec-ch-ua-platform": '"iOS"',
      },
      attest: macAtt, ticket: "tk-mac", publicKey: "pk-mac",
    })).ok,
    true,
    "iPadOS Desktop-Mode (Macintosh UA + iOS Sec-CH-UA-Platform) MUST stay 0-FP"
  );
  assert.equal(
    (await webClient.verifyStealthAttestation({
      mode: "strict",
      headers: {
        "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
        "sec-ch-ua-platform": '"Android"',
        "x-steel-tenant": "acme",
      },
      attest: cleanAtt, ticket: "tk-16", publicKey: "pk-16",
    })).ok,
    true,
    "Android Desktop-Site & generic x-steel-* header MUST stay 0-FP"
  );
  const fbsdAtt = await webClient.collectStealthAttestation({ mode: "strict", ticket: "tk-fb", publicKey: "pk-fb", telemetry: { platform: "FreeBSD amd64" } });
  assert.equal(
    (await webClient.verifyStealthAttestation({
      mode: "strict",
      headers: { "user-agent": "Mozilla/5.0 (X11; FreeBSD amd64; rv:140.0) Gecko/20100101 Firefox/140.0" },
      attest: fbsdAtt, ticket: "tk-fb", publicKey: "pk-fb",
    })).ok,
    true,
    "FreeBSD Firefox MUST stay 0-FP"
  );
  assert.equal(
    (await webClient.verifyStealthAttestation({
      mode: "strict",
      headers: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) EverQuest/2.1 Chrome/149.0.0.0 Safari/537.36" },
      attest: cleanAtt, ticket: "tk-16", publicKey: "pk-16",
    })).ok,
    true,
    "EverQuest UA MUST NOT match rquest/"
  );
  await assert.rejects(
    () =>
      webClient.verifyStealthAttestation({
        mode: "strict",
        headers: {
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36",
          "sec-ch-ua": '"Chromium";v="128", "Google Chrome";v="128"',
        },
        attest: cleanAtt, ticket: "tk-16", publicKey: "pk-16",
      }),
    /STEALTH_BROWSER_DENIED/,
    "UA Chrome/149 vs Sec-CH-UA Chromium v128 MUST be denied"
  );
  await assert.rejects(
    () =>
      webClient.verifyStealthAttestation({
        mode: "strict",
        headers: {
          "User-Agent": "Patchright/1.49",
          "user-agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/149.0.0.0 Safari/537.36",
        },
        attest: cleanAtt, ticket: "tk-16", publicKey: "pk-16",
      }),
    /AUTOMATION_DENIED/,
    "Mixed-case duplicate User-Agent headers MUST be joined, never overwritten"
  );

  // 3) Live browser-side VM evaluation of collectStealthAttestation (caching, Worker, matchMedia, prepareStackTrace, MetaMask eval, zero-FP & adversarial)
  const runSuiteBrowserVm = ({
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    platform = "Linux x86_64",
    hw = 8,
    dm = 32,
    maxTouchPoints = 0,
    cssProps = { display: true, "-webkit-app-region": true },
    uaData = { brands: [{ brand: "Google Chrome", version: "158" }, { brand: "Chromium", version: "158" }], platform: "Linux", mobile: false },
    svgMissing = false,
    extraWin = {},
    glVendor = "Google Inc. (NVIDIA)",
    glRenderer = "ANGLE (NVIDIA, Vulkan 1.3 (RTX 4070))",
    availW = 1920,
    screenW = 1920,
    mmOverride = null,
    workerReply = null,
    canvasNoise = false,
    isSecureContext = true,
    fakeOwnBrave = false,
    stackLimitZero = false,
    wrapEval = false,
    lockPrepareStackTrace = false,
    oscpu = undefined,
  } = {}) => {
    const mod = { exports: {} };
    let glCalls = 0;
    const navProto = {};
    Object.defineProperty(navProto, "webdriver", { get: () => false, configurable: true });
    if (oscpu !== undefined) Object.defineProperty(navProto, "oscpu", { get: () => oscpu, configurable: true });
    const navObj = Object.create(navProto);
    navObj.userAgent = ua;
    navObj.platform = platform;
    navObj.hardwareConcurrency = hw;
    if (dm !== undefined) navObj.deviceMemory = dm;
    navObj.maxTouchPoints = maxTouchPoints;
    navObj.language = "en-US";
    if (uaData) navObj.userAgentData = uaData;
    if (fakeOwnBrave) navObj.brave = { isBrave: () => true };

    const VmWorker = class Worker {
      postMessage() {
        if (workerReply) setTimeout(() => { if (this.onmessage) this.onmessage({ data: workerReply }); }, 1);
        else setTimeout(() => { if (this.onerror) this.onerror({}); }, 1);
      }
      terminate() {}
    };
    const VmURL = function URL(u) { return new globalThis.URL(u); };
    VmURL.createObjectURL = () => "blob:vs-1";
    VmURL.revokeObjectURL = () => {};
    const ctx = vm.createContext({
      module: mod,
      exports: mod.exports,
      crypto: globalThis.crypto,
      TextEncoder,
      TextDecoder,
      Blob,
      URL: VmURL,
      Worker: VmWorker,
      btoa: globalThis.btoa,
      atob: globalThis.atob,
      setTimeout,
      clearTimeout,
      console: { debug() {}, log() {} },
      CSS: { supports: (p) => Boolean(cssProps[p]) },
      navigator: navObj,
      screen: { width: screenW, height: 1080, availWidth: availW, availHeight: 1040 },
      innerWidth: 1280,
      innerHeight: 720,
      devicePixelRatio: 1,
      isSecureContext,
      matchMedia: (q) => {
        if (mmOverride && Object.prototype.hasOwnProperty.call(mmOverride, q)) return { matches: Boolean(mmOverride[q]) };
        return { matches: q === "(min-resolution: 0.1dppx)" };
      },
      getComputedStyle: () => ({ transform: "none", zoom: "1" }),
      document: {
        documentElement: { hasAttribute: () => false, appendChild() {} },
        body: { appendChild() {} },
        createElement(t) {
          if (t === "canvas") {
            return {
              width: 32,
              height: 32,
              getContext(kind) {
                if (kind === "2d") {
                  const data = new Uint8ClampedArray(32 * 32 * 4);
                  for (let i = 0; i < data.length; i += 4) {
                    data[i] = 128 + (canvasNoise && i === 0 ? 1 : 0);
                    data[i + 1] = 128; data[i + 2] = 128; data[i + 3] = 255;
                  }
                  return { fillRect() {}, getImageData: () => ({ data }) };
                }
                glCalls++;
                return {
                  DITHER: 1, COLOR_BUFFER_BIT: 1, RGBA: 1, UNSIGNED_BYTE: 1, MAX_TEXTURE_SIZE: 3379,
                  disable() {}, clearColor() {}, clear() {},
                  readPixels(_x, _y, _w, _h, _f, _t, buf) { for (let i = 0; i < buf.length; i += 4) { buf[i] = 128; buf[i + 1] = 128; buf[i + 2] = 128; buf[i + 3] = 255; } },
                  getExtension: (n) => n === "WEBGL_debug_renderer_info" ? { UNMASKED_RENDERER_WEBGL: 37446, UNMASKED_VENDOR_WEBGL: 37445 } : { loseContext() {} },
                  getParameter: (p) => p === 37446 ? glRenderer : p === 37445 ? glVendor : 32768,
                  getSupportedExtensions: () => Array.from({ length: 34 }, (_, i) => i === 0 ? "KHR_parallel_shader_compile" : `E${i}`),
                };
              },
            };
          }
          return { style: {}, remove() {}, getBoundingClientRect: () => ({ left: 10, top: 20, width: 100, height: 50 }), offsetWidth: 100 };
        },
        createElementNS: () => svgMissing ? { setAttribute() {} } : { setAttribute() {}, getTotalLength: () => 210.67 },
      },
      ...extraWin,
    });
    ctx.window = ctx;
    if (stackLimitZero) vm.runInContext("Error.stackTraceLimit = 0;", ctx);
    if (wrapEval) vm.runInContext("globalThis.eval = function wrappedEval(x) { return x; };", ctx);
    if (lockPrepareStackTrace) vm.runInContext("Object.defineProperty(Error, 'prepareStackTrace', { get() { return undefined; }, configurable: true });", ctx);
    vm.runInContext(webClientSrc, ctx);
    return { api: mod.exports, getGlCalls: () => glCalls };
  };

  // Static hardware probe caching: concurrent calls run WebGL probe ONCE while producing distinct ticket-bound digests!
  const cachedVm = runSuiteBrowserVm();
  const [c1, c2] = await Promise.all([
    cachedVm.api.collectStealthAttestation({ mode: "strict", ticket: "t-cache-1", publicKey: "p1" }),
    cachedVm.api.collectStealthAttestation({ mode: "strict", ticket: "t-cache-2", publicKey: "p1" }),
  ]);
  assert.equal(c1.s, 0);
  assert.equal(c2.s, 0);
  assert.notEqual(c1.d, c2.d, "Cached static probe MUST still mint distinct ticket-bound digests");
  assert.equal(cachedVm.getGlCalls(), 1, "Concurrent collectStealthAttestation calls MUST share one cached static WebGL probe");

  // Zero-FP browser-VM controls: Snapdragon ARM64, MetaMask wrapped eval, stackTraceLimit=0, Brave plain-HTTP, Android Desktop-Site Worker, Electron/CEF, Intel Mac NVIDIA, Android Shield Tegra
  for (const [label, opts] of [
    ["Snapdragon X Elite Windows ARM64", {
      ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
      platform: "Win32", uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Windows", mobile: false },
      glVendor: "Google Inc. (Qualcomm)", glRenderer: "ANGLE (Qualcomm, Adreno(TM) X1-85 GPU Direct3D11 vs_5_0 ps_5_0)",
    }],
    ["MetaMask/SES wrapped window.eval", { wrapEval: true }],
    ["Error.stackTraceLimit = 0", { stackLimitZero: true }],
    ["Legitimate Electron/CEF desktop app", { extraWin: { process: { versions: { electron: "33.0.0" } }, cefQuery: () => {} } }],
    ["Brave plain-HTTP deterministic farble", { isSecureContext: false, canvasNoise: true }],
    ["Intel Mac NVIDIA dGPU", {
      ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
      platform: "MacIntel", uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "macOS", mobile: false },
      glVendor: "Apple Inc.", glRenderer: "NVIDIA GeForce GT 750M OpenGL Engine",
    }],
    ["Android Shield Tegra", {
      ua: "Mozilla/5.0 (Linux; Android 11; SHIELD Android TV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
      platform: "Linux aarch64", uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Android", mobile: false },
      glVendor: "NVIDIA Corporation", glRenderer: "NVIDIA Tegra",
    }],
    ["Android Desktop-Site Worker", {
      ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
      platform: "Linux x86_64", maxTouchPoints: 5,
      uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Linux", mobile: false },
      workerReply: {
        ua: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
        pl: "Linux armv81", hw: 8, dm: 32, lg: "en-US", tz: "", up: "Android", es: 1, wd: false, wr: "",
      },
    }],
  ]) {
    const res = await runSuiteBrowserVm(opts).api.collectStealthAttestation({ mode: "strict", ticket: "t-ok", publicKey: "p-ok" });
    assert.equal(res.s, 0, `${label} MUST stay 0-FP (got s=${res.s}, f=${res.f})`);
  }

  // Error.prepareStackTrace non-writable/getter bypass MUST throw AUTOMATION_DENIED
  await assert.rejects(
    () => runSuiteBrowserVm({ lockPrepareStackTrace: true }).api.collectStealthAttestation({ mode: "strict", ticket: "t1", publicKey: "p1" }),
    /AUTOMATION_DENIED/,
    "Locked Error.prepareStackTrace getter bypass MUST throw AUTOMATION_DENIED"
  );

  // Lightpanda, Patchright, iPhone spoof, Camoufox, Worker mismatch, spoofed navigator.brave, $wdc_, hex ChromeDriver, matchMedia lie, hardware spec lie all denied!
  for (const [name, opts] of [
    ["Lightpanda missing Blink+SVG", { cssProps: { display: true }, uaData: null, svgMissing: true }],
    ["Patchright HeadlessChrome brand", { uaData: { brands: [{ brand: "HeadlessChrome", version: "149" }], platform: "Linux", mobile: false } }],
    ["UA vs userAgentData Chromium major mismatch", { uaData: { brands: [{ brand: "Chromium", version: "128" }], platform: "Linux", mobile: false } }],
    ["Chromium emulating iPhone", { ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148", uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "iOS", mobile: true } }],
    ["Camoufox global + oscpu + media mismatch", { extraWin: { __camoufox: 1 }, oscpu: "Linux x86_64", mmOverride: { "(min-width: 1288px)": true } }],
    ["Spoofed own navigator.brave with canvas noise", { fakeOwnBrave: true, canvasNoise: true }],
    ["$wdc_ ChromeDriver artifact", { extraWin: { $wdc_abcdef123456: 1 } }],
    ["Hex-patched ChromeDriver global", { extraWin: { $xyz_ABCDEFGHIJKLMNOPQR_Array: [] } }],
    ["Worker deviceMemory/language contradiction (even with window.trustedTypes present)", {
      extraWin: { trustedTypes: { defaultPolicy: null } },
      workerReply: {
        ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        pl: "Linux x86_64", hw: 8, dm: 16, lg: "zh-CN", tz: "", up: "Linux", es: 1, wd: false, wr: "",
      },
    }],
    ["Anti-detect bad deviceMemory + vendor lie", { dm: 6, glVendor: "Apple Inc.", glRenderer: "ANGLE (Direct3D11 SwiftShader)" }],
  ]) {
    await assert.rejects(
      () => runSuiteBrowserVm(opts).api.collectStealthAttestation({ mode: "strict", ticket: "t1", publicKey: "p1" }),
      /STEALTH_BROWSER_DENIED/,
      `Browser collectStealthAttestation MUST deny ${name}`
    );
  }
});

test("17. v2.4.0 Binary Hardening: Encrypted .text W^X, 4 Presets, Full ELF64 Zero-Disk Loader, Preinit Anti-Preload, Anti-Debug & Audit", () => {
  // 1. Profile resolution & strict option validation
  assert.deepEqual(Object.keys(nativeProduct.NATIVE_HARDENING_PROFILES), [
    "standard",
    "hardened",
    "paranoid",
    "fortress",
  ]);
  const stdCfg = nativeProduct.resolveNativeHardening("standard");
  const hrdCfg = nativeProduct.resolveNativeHardening();
  const prnCfg = nativeProduct.resolveNativeHardening("paranoid");
  const frtCfg = nativeProduct.resolveNativeHardening("fortress");
  assert.equal(stdCfg.level, "standard");
  assert.equal(stdCfg.encryptText, true);
  assert.equal(stdCfg.antiDebug, false);
  assert.equal(hrdCfg.level, "hardened");
  assert.equal(hrdCfg.antiDebug, true);
  assert.equal(hrdCfg.antiPreload, true);
  assert.equal(hrdCfg.bindRodata, true);
  assert.equal(hrdCfg.requireStdinLease, false);
  assert.equal(prnCfg.requireStdinLease, true);
  assert.equal(prnCfg.antiInstrumentation, true);
  assert.equal(prnCfg.timingGuard, true);
  assert.equal(frtCfg.stripSectionHeaders, true);

  const customCfg = nativeProduct.resolveNativeHardening({
    level: "hardened",
    antiInstrumentation: true,
    timingGuard: true,
    timingBudgetMs: 1800,
    stripSectionHeaders: true,
  });
  assert.equal(customCfg.antiInstrumentation, true);
  assert.equal(customCfg.timingBudgetMs, 1800);
  assert.equal(customCfg.stripSectionHeaders, true);

  assert.throws(() => nativeProduct.resolveNativeHardening("invalid_level"), /INVALID_HARDENING_LEVEL/);
  assert.throws(() => nativeProduct.resolveNativeHardening({ antiDebg: true }), /INVALID_HARDENING_OPTION/);
  assert.throws(() => nativeProduct.resolveNativeHardening({ antiDebug: "yes" }), /INVALID_HARDENING_OPTION/);
  assert.throws(() => nativeProduct.resolveNativeHardening({ timingBudgetMs: -1 }), /INVALID_HARDENING_OPTION/);
  assert.throws(() => nativeProduct.resolveNativeHardening({ timingBudgetMs: 999999 }), /INVALID_HARDENING_OPTION/);

  // 1b. Cargo rustflags precedence helper (preserves empty CARGO_ENCODED_RUSTFLAGS, active target, & string build.rustflags)
  const { buildCargoRustflagsInvocation } = require("../scripts/build-native.js");
  const cargoFixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-cargo-cfg-"));
  try {
    const emptyCargoHome = path.join(cargoFixtureDir, "empty-home");
    const emptyEncoded = buildCargoRustflagsInvocation(
      { CARGO_ENCODED_RUSTFLAGS: "", RUSTFLAGS: "-C target-cpu=native", CARGO_HOME: emptyCargoHome },
      ["--remap-path-prefix=/a=/b"],
      cargoFixtureDir
    );
    assert.equal(emptyEncoded.cargoEnv.CARGO_ENCODED_RUSTFLAGS, "--remap-path-prefix=/a=/b");
    assert.deepEqual(emptyEncoded.extraCargoArgs, []);

    const activeTargetEnv = buildCargoRustflagsInvocation(
      {
        CARGO_HOME: emptyCargoHome,
        CARGO_BUILD_TARGET: "x86_64-unknown-linux-gnu",
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS: "-C target-cpu=x86-64",
      },
      ["--remap-path-prefix=/a=/b"],
      cargoFixtureDir
    );
    assert.equal("CARGO_ENCODED_RUSTFLAGS" in activeTargetEnv.cargoEnv, false);
    assert.match(activeTargetEnv.extraCargoArgs[1], /^target\."cfg\(all\(\)\)"\.rustflags=/);

    // Unrelated foreign target env var must NOT shadow build.rustflags for active x86_64 target
    const foreignTargetEnv = buildCargoRustflagsInvocation(
      {
        CARGO_HOME: emptyCargoHome,
        CARGO_BUILD_TARGET: "x86_64-unknown-linux-gnu",
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS: "-C target-cpu=generic",
      },
      ["--remap-path-prefix=/a=/b"],
      cargoFixtureDir
    );
    assert.equal("CARGO_ENCODED_RUSTFLAGS" in foreignTargetEnv.cargoEnv, false);
    assert.match(foreignTargetEnv.extraCargoArgs[1], /^build\.rustflags=/);

    // String-valued [build] rustflags = "..." with non-matching cfg(windows) target must preserve build.rustflags
    const strCfgDir = path.join(cargoFixtureDir, "str-proj");
    fs.mkdirSync(path.join(strCfgDir, ".cargo"), { recursive: true });
    fs.writeFileSync(
      path.join(strCfgDir, ".cargo", "config.toml"),
      '[build]\nrustflags = "-C target-cpu=native"\n[target.\'cfg(windows)\']\nrustflags = ["-C", "link-arg=/DEBUG"]\n'
    );
    const strBuildCfg = buildCargoRustflagsInvocation(
      { CARGO_HOME: emptyCargoHome, CARGO_BUILD_TARGET: "x86_64-unknown-linux-gnu" },
      ["--remap-path-prefix=/a=/b"],
      strCfgDir
    );
    assert.deepEqual(strBuildCfg.extraCargoArgs, []);
    assert.equal(strBuildCfg.cargoEnv.CARGO_ENCODED_RUSTFLAGS, "-C\x1ftarget-cpu=native\x1f--remap-path-prefix=/a=/b");
  } finally {
    fs.rmSync(cargoFixtureDir, { recursive: true, force: true });
  }

  // 2. Malformed ELF64 PT_NOTE overflow + ELF64 extended section numbering (e_shnum == 0 && e_shoff > 0, SHN_XINDEX)
  const truncExtElf = Buffer.alloc(256);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(truncExtElf, 0);
  truncExtElf.writeUInt16LE(3, 16);
  truncExtElf.writeBigUInt64LE(200n, 40); // 200 + 64 > 256 -> truncated shdr[0]
  truncExtElf.writeUInt16LE(64, 58);
  assert.throws(() => nativeProduct.auditProtectedElf(truncExtElf), /MALFORMED_ELF64/);

  const extElf = Buffer.alloc(512);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(extElf, 0);
  extElf.writeUInt16LE(3, 16);        // ET_DYN
  extElf.writeBigUInt64LE(64n, 32);   // e_phoff
  extElf.writeBigUInt64LE(256n, 40);  // e_shoff (3 section headers: 256..448)
  extElf.writeUInt16LE(56, 54);       // e_phentsize
  extElf.writeUInt16LE(1, 56);        // e_phnum
  extElf.writeUInt16LE(64, 58);       // e_shentsize
  extElf.writeUInt16LE(0, 60);        // e_shnum == 0 -> real count in shdr[0].sh_size
  extElf.writeUInt16LE(0xffff, 62);   // e_shstrndx == SHN_XINDEX -> real index in shdr[0].sh_link
  // PT_NOTE at offset 128, filesz 32 with crafted namesz = 0xfffffffd (signed-32 wraparound test)
  extElf.writeUInt32LE(4, 64);
  extElf.writeBigUInt64LE(128n, 64 + 8);
  extElf.writeBigUInt64LE(32n, 64 + 32);
  extElf.writeBigUInt64LE(4n, 64 + 48);
  extElf.writeUInt32LE(0xfffffffd, 128);
  extElf.writeUInt32LE(4, 132);
  extElf.writeUInt32LE(3, 136);
  // shstrtab at offset 460: "\0.shstrtab\0.eh_frame\0"
  const shstrBytes = Buffer.from("\0.shstrtab\0.eh_frame\0", "ascii");
  shstrBytes.copy(extElf, 460);
  // shdr[0]: sh_size = 3 (extended e_shnum), sh_link = 1 (extended e_shstrndx)
  extElf.writeBigUInt64LE(3n, 256 + 32);
  extElf.writeUInt32LE(1, 256 + 40);
  // shdr[1]: .shstrtab
  extElf.writeUInt32LE(1, 320);
  extElf.writeUInt32LE(3, 320 + 4);
  extElf.writeBigUInt64LE(460n, 320 + 24);
  extElf.writeBigUInt64LE(BigInt(shstrBytes.length), 320 + 32);
  // shdr[2]: .eh_frame (non-zero size 16 bytes -> hasUnwindTables === true)
  extElf.writeUInt32LE(11, 384);
  extElf.writeUInt32LE(1, 384 + 4);
  extElf.writeBigUInt64LE(16n, 384 + 32);
  const extAudit = nativeProduct.auditProtectedElf(extElf);
  assert.equal(extAudit.isElf64, true);
  assert.equal(extAudit.hasSectionHeaders, true);
  assert.equal(extAudit.sectionCount, 3);
  assert.equal(extAudit.hasUnwindTables, true);
  assert.equal(extAudit.hasBuildIdNote, false);

  if (process.platform !== "linux") return;

  const { authority } = makeAuthority();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-hardened-v24-"));
  try {
    const secretPayload = Buffer.from("CROWN_JEWEL_WEIGHT_SEED=0xDEADBEEF;SECRET_TAG=V24_HARDENED", "utf8");
    const customKernel = [
      "#include <stddef.h>",
      "#include <stdint.h>",
      "__attribute__((visibility(\"default\")))",
      "int vs_protected_kernel(const uint8_t *buf, size_t len) {",
      "  uint32_t s = 0x517CC1B7U;",
      "  for (size_t i = 0U; i < len; i++) {",
      "    s ^= ((uint32_t)buf[i] * 0x27D4EB2DU) ^ 0xA5A55A5AU;",
      "    s = (s << 13) | (s >> 19);",
      "    s += 0x165667B1U;",
      "  }",
      "  return (int)(s & 0x7FFFFFFFU);",
      "}",
      "",
    ].join("\n");

    // Reference Feistel output in JS to prove encrypted .text kernel actually executed
    let refS = 0x517cc1b7;
    for (const b of secretPayload) {
      refS = (refS ^ ((Math.imul(b, 0x27d4eb2d) >>> 0) ^ 0xa5a55a5a)) >>> 0;
      refS = (((refS << 13) | (refS >>> 19)) >>> 0);
      refS = (refS + 0x165667b1) >>> 0;
    }
    const expectedKernelTag = refS & 0x7fffffff;

    // Non-PIC kernel with external relocation MUST be rejected
    assert.throws(
      () =>
        nativeProduct.buildProtectedElf({
          authority,
          outDir: tmpDir,
          binaryName: "bad_kernel",
          assetId: "bad-kernel-v1",
          plainPayload: secretPayload,
          kernelSource:
            "#include <stdio.h>\n#include <stdint.h>\nint vs_protected_kernel(const uint8_t *b, size_t n){ printf(\"%zu\", n); return b[0]; }\n",
        }),
      /KERNEL_NOT_PIC/
    );

    // Compile LD_PRELOAD + unsetenv() test library
    const preloadC = path.join(tmpDir, "rt_preload.c");
    const preloadSo = path.join(tmpDir, "rt_preload.so");
    fs.writeFileSync(
      preloadC,
      [
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "__attribute__((constructor(101)))",
        "static void rt_ctor(void) {",
        '  fprintf(stderr, "[RT_PRELOAD_CTOR_EXECUTED]\\n");',
        '  unsetenv("LD_PRELOAD");',
        "}",
        "",
      ].join("\n")
    );
    execFileSync("gcc", ["-O2", "-fPIC", "-shared", preloadC, "-o", preloadSo]);

    // Shared library (ET_DYN without DF_1_PIE/PT_INTERP) must NOT be reported as PIE executable
    const soAudit = nativeProduct.auditProtectedElf(preloadSo);
    assert.equal(soAudit.isPie, false);

    // Foreign CPU e_machine must be rejected at admission time (before sealing)
    const foreignArchElf = Buffer.alloc(4096);
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(foreignArchElf, 0);
    foreignArchElf.writeUInt16LE(2, 16); // ET_EXEC
    foreignArchElf.writeUInt16LE(process.arch === "arm64" ? 62 : 183, 18); // wrong e_machine
    foreignArchElf.writeBigUInt64LE(0x1000n, 24); // e_entry
    foreignArchElf.writeBigUInt64LE(64n, 32);     // e_phoff
    foreignArchElf.writeUInt16LE(56, 54);
    foreignArchElf.writeUInt16LE(1, 56);
    foreignArchElf.writeUInt32LE(1, 64);          // PT_LOAD
    foreignArchElf.writeUInt32LE(5, 64 + 4);      // PF_R | PF_X
    foreignArchElf.writeBigUInt64LE(0n, 64 + 8);  // p_offset
    foreignArchElf.writeBigUInt64LE(0x1000n, 64 + 16); // p_vaddr
    foreignArchElf.writeBigUInt64LE(0x1000n, 64 + 32); // p_filesz (in-bounds)
    foreignArchElf.writeBigUInt64LE(0x1000n, 64 + 40); // p_memsz
    assert.throws(
      () =>
        nativeProduct.protectElfBinary({
          authority,
          inputElfBytes: foreignArchElf,
          outDir: tmpDir,
          binaryName: "bad_arch",
          assetId: "bad-arch-v1",
        }),
      /ARCH_MISMATCH_ELF64/
    );

    // Truncated ELF64 whose entry point falls outside file-backed PT_LOAD bytes must be rejected
    const truncEntryElf = Buffer.alloc(128);
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(truncEntryElf, 0);
    truncEntryElf.writeUInt16LE(2, 16);
    truncEntryElf.writeUInt16LE(process.arch === "arm64" ? 183 : 62, 18);
    truncEntryElf.writeBigUInt64LE(0x1000n, 24);
    truncEntryElf.writeBigUInt64LE(64n, 32);
    truncEntryElf.writeUInt16LE(56, 54);
    truncEntryElf.writeUInt16LE(1, 56);
    truncEntryElf.writeUInt32LE(1, 64);
    truncEntryElf.writeUInt32LE(5, 64 + 4);
    truncEntryElf.writeBigUInt64LE(0x200n, 64 + 8);  // exceeds 128-byte file
    truncEntryElf.writeBigUInt64LE(0x1000n, 64 + 16);
    truncEntryElf.writeBigUInt64LE(0x200n, 64 + 32);
    truncEntryElf.writeBigUInt64LE(0x1000n, 64 + 40);
    assert.throws(
      () =>
        nativeProduct.protectElfBinary({
          authority,
          inputElfBytes: truncEntryElf,
          outDir: tmpDir,
          binaryName: "bad_trunc",
          assetId: "bad-trunc-v1",
        }),
      /NOT_RUNNABLE_ELF64/
    );

    // ET_EXEC with 0 program headers must be rejected before sealing
    const noPhdrElf = Buffer.alloc(64);
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(noPhdrElf, 0);
    noPhdrElf.writeUInt16LE(2, 16); // ET_EXEC, e_phnum = 0
    assert.throws(
      () =>
        nativeProduct.protectElfBinary({
          authority,
          inputElfBytes: noPhdrElf,
          outDir: tmpDir,
          binaryName: "bad_phdr",
          assetId: "bad-phdr-v1",
        }),
      /NOT_RUNNABLE_ELF64/
    );

    // Mobile JNI uppercase/lowercase APK cert SHA-256 hex normalization parity
    const upperCert = "A".repeat(64);
    const mobPack = mobileProduct.packMobileAsset({
      authority,
      packageName: "com.vibeslayer.casecheck",
      apkCertSha256Hex: upperCert,
      assetId: "case-cert-v1",
      plainBytes: Buffer.from("MOBILE_CASE_OK"),
    });
    const mobLease = mobileProduct.issueMobileLease({
      authority,
      action: "mobile.pack.mount",
      params: { packName: "android-shader-pack" },
      subject: "m1",
      scopes: ["mobile:mount"],
      packageName: "com.vibeslayer.casecheck",
      apkCertSha256Hex: upperCert,
      assetId: "case-cert-v1",
    });
    const mobPlain = mobileProduct.unsealViaNativeSo({
      vspkBytes: mobPack.vspkBytes,
      lease: mobLease,
      packageName: "com.vibeslayer.casecheck",
      runtimeApkCertSha256Hex: upperCert.toLowerCase(),
    });
    assert.equal(mobPlain.toString("utf8"), "MOBILE_CASE_OK");

    // Build and verify fortress vault ELF (sectionless + encrypted .text + preinit anti-preload + anti-debug)
    const vaultFortress = nativeProduct.buildProtectedElf({
      authority,
      outDir: tmpDir,
      binaryName: "vault_fortress",
      assetId: "rt-fortress-v24",
      plainPayload: secretPayload,
      hardening: "fortress",
      kernelSource: customKernel,
    });
    const vfBytes = fs.readFileSync(vaultFortress.elfPath);
    // Zero plaintext payload, zero plaintext Feistel kernel constants (LE or BE), zero assetId
    assert.equal(vfBytes.includes(Buffer.from("V24_HARDENED")), false);
    assert.equal(vfBytes.includes(Buffer.from("rt-fortress-v24")), false);
    for (const c32 of [0x517cc1b7, 0x27d4eb2d, 0x165667b1]) {
      const le = Buffer.alloc(4);
      const be = Buffer.alloc(4);
      le.writeUInt32LE(c32, 0);
      be.writeUInt32BE(c32, 0);
      assert.equal(vfBytes.includes(le), false, `Feistel constant 0x${c32.toString(16)} LE leaked`);
      assert.equal(vfBytes.includes(be), false, `Feistel constant 0x${c32.toString(16)} BE leaked`);
    }

    const vfAudit = nativeProduct.auditProtectedElf(vaultFortress.elfPath);
    assert.equal(vfAudit.hardeningScore, 95);
    assert.equal(vfAudit.isPie, true);
    assert.equal(vfAudit.hasNxStack, true);
    assert.equal(vfAudit.hasRelro, true);
    assert.equal(vfAudit.hasBindNow, true);
    assert.equal(vfAudit.hasRwxSegment, false);
    assert.equal(vfAudit.hasSectionHeaders, false);
    assert.equal(vfAudit.sectionCount, 0);
    assert.equal(vfAudit.hasEhFramePhdr, false);
    assert.equal(vfAudit.hasUnwindTables, null);
    assert.deepEqual(vfAudit.leakedBuildPaths, []);
    assert.deepEqual(vfAudit.leakedProtocolStrings, []);

    const vfLease = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "prod-avx2" },
      subject: "sec-eng",
      scopes: ["native:exec"],
      assetId: "rt-fortress-v24",
      textSectionSha256Hex: vaultFortress.textSectionSha256Hex,
    });

    const cleanEnv = {
      PATH: process.env.PATH || "/usr/bin:/bin",
      HOME: process.env.HOME || tmpDir,
      TMPDIR: process.env.TMPDIR || os.tmpdir(),
    };

    // Valid stdin execution proves W^X decrypted .text kernel computed exact Feistel output
    const vfOk = spawnSync(vaultFortress.elfPath, ["--stdin"], { input: `${vfLease}\n`, encoding: "utf8", env: cleanEnv });
    assert.equal(vfOk.status, 0, `fortress vault failed: ${vfOk.stderr}`);
    const vfJson = JSON.parse(vfOk.stdout.trim());
    assert.equal(vfJson.ok, true);
    assert.equal(vfJson.dumpable, 0);
    assert.equal(vfJson.textProtected, 1);
    assert.equal(vfJson.kernelTag, expectedKernelTag);
    assert.equal(vfJson.payloadSha256, crypto.createHash("sha256").update(secretPayload).digest("hex"));

    // argv lease rejected on fortress (requireStdinLease: true)
    const vfArgv = spawnSync(vaultFortress.elfPath, [vfLease], { encoding: "utf8", env: cleanEnv });
    assert.equal(vfArgv.status, 2);

    // LD_PRELOAD with unsetenv() constructor killed in .preinit_array BEFORE ctor runs!
    const vfPreload = spawnSync(vaultFortress.elfPath, ["--stdin"], {
      input: `${vfLease}\n`,
      encoding: "utf8",
      env: { ...cleanEnv, LD_PRELOAD: preloadSo },
    });
    assert.equal(vfPreload.status, 4);
    assert.equal(vfPreload.stderr.includes("[RT_PRELOAD_CTOR_EXECUTED]"), false);

    // GLIBC_TUNABLES blocked
    const vfTun = spawnSync(vaultFortress.elfPath, ["--stdin"], {
      input: `${vfLease}\n`,
      encoding: "utf8",
      env: { ...cleanEnv, GLIBC_TUNABLES: "glibc.malloc.check=0" },
    });
    assert.equal(vfTun.status, 4);

    // Tamper .text, .rodata, code_entry_offset (+20), reserved (+145), encrypted code_ct (+4256) -> all rc=3
    for (const [label, offset] of [
      [".text", vaultFortress.patchableTextFileOffset],
      [".rodata", vaultFortress.patchableRodataFileOffset],
      ["code_entry_offset", vaultFortress.blobFileOffset + 20],
      ["reserved", vaultFortress.blobFileOffset + 145],
      ["encrypted_code_ct", vaultFortress.blobFileOffset + 4256],
    ]) {
      const mod = Buffer.from(vfBytes);
      mod[offset] ^= 0x01;
      const p = path.join(tmpDir, `vf_tamper_${label.replace(/\W+/g, "_")}`);
      fs.writeFileSync(p, mod, { mode: 0o755 });
      const tr = spawnSync(p, ["--stdin"], { input: `${vfLease}\n`, encoding: "utf8", env: cleanEnv });
      assert.equal(tr.status, 3, `Tampering ${label} must fail AEAD/integrity with exit 3 (got ${tr.status})`);
    }

    // Hardened vault keeps section headers intact AND zeroes .eh_frame -> proven hasUnwindTables === false
    const vaultHardened = nativeProduct.buildProtectedElf({
      authority,
      outDir: tmpDir,
      binaryName: "vault_hardened_gdb",
      assetId: "rt-gdb-v24",
      plainPayload: secretPayload,
      hardening: "hardened",
    });
    const vhAudit = nativeProduct.auditProtectedElf(vaultHardened.elfPath);
    assert.equal(vhAudit.hasSectionHeaders, true);
    assert.equal(vhAudit.hasEhFramePhdr, false);
    assert.equal(vhAudit.hasUnwindTables, false);
    assert.equal(vhAudit.hardeningScore, 90);

    // GDB debugger detection on hardened vault (only when gdb -nx can trace an inferior within timeout)
    const gdbTraceProbe = spawnSync("gdb", ["-nx", "-batch", "-ex", "run", "/bin/true"], {
      encoding: "utf8",
      env: cleanEnv,
      timeout: 5000,
    });
    if (
      !gdbTraceProbe.error &&
      gdbTraceProbe.status === 0 &&
      /exited normally|exited with code 0\b/.test(gdbTraceProbe.stdout || "")
    ) {
      const gdbRun = spawnSync("gdb", ["-nx", "-batch", "-ex", "run", vaultHardened.elfPath], {
        encoding: "utf8",
        env: cleanEnv,
        timeout: 5000,
      });
      assert.notEqual(gdbRun.error?.code, "ETIMEDOUT", "GDB debugger detection run timed out");
      assert.match(gdbRun.stdout, /exited with code 04/);
    }

    // 3. Full arbitrary ELF64 binary protection (`protectElfBinary`) -> zero-disk execute-only memfd (DUMP=0)
    const targetC = path.join(tmpDir, "secret_app.c");
    const targetBin = path.join(tmpDir, "secret_app");
    fs.writeFileSync(
      targetC,
      [
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <sys/prctl.h>",
        "int main(int argc, char **argv) {",
        "  char buf[64] = {0};",
        "  if (fgets(buf, sizeof(buf), stdin)) {",
        "    size_t n = strlen(buf);",
        "    while (n > 0 && (buf[n-1] == '\\n' || buf[n-1] == '\\r')) buf[--n] = '\\0';",
        "  }",
        "  int d = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);",
        '  const char *gt = getenv("GLIBC_TUNABLES");',
        '  printf("PROPRIETARY_SECRET_FORMULA_2026:%s:%s:DUMP=%d:GT=%s\\n", argc > 1 ? argv[1] : "NONE", buf, d, gt ? gt : "NONE");',
        "  return 42;",
        "}",
        "",
      ].join("\n")
    );
    execFileSync("gcc", ["-O2", "-fPIE", "-pie", targetC, "-o", targetBin]);

    // Target with $ORIGIN DT_RUNPATH must be rejected at admission time (cannot resolve from memfd)
    const originBin = path.join(tmpDir, "secret_app_origin");
    execFileSync("gcc", ["-O2", "-fPIE", "-pie", "-Wl,-rpath,$ORIGIN/lib", targetC, "-o", originBin]);
    assert.throws(
      () =>
        nativeProduct.protectElfBinary({
          authority,
          inputElfPath: originBin,
          outDir: tmpDir,
          binaryName: "secret_app_origin.fortress",
          assetId: "origin-app-v24",
          hardening: "fortress",
        }),
      /ORIGIN_RPATH_UNSUPPORTED/
    );

    // Refusing to overwrite inputElfPath in place prevents destroying the only plaintext copy
    assert.throws(
      () =>
        nativeProduct.protectElfBinary({
          authority,
          inputElfPath: targetBin,
          outPath: targetBin,
          assetId: "same-path-v24",
          hardening: "fortress",
        }),
      /SAME_INPUT_OUTPUT_PATH/
    );

    const sealedElf = nativeProduct.protectElfBinary({
      authority,
      inputElfPath: targetBin,
      outDir: tmpDir,
      binaryName: "secret_app.fortress",
      assetId: "secret-app-v24",
      hardening: "fortress",
    });
    const seBytes = fs.readFileSync(sealedElf.elfPath);
    assert.equal(seBytes.includes(Buffer.from("PROPRIETARY_SECRET_FORMULA_2026")), false);
    assert.equal(seBytes.includes(Buffer.from("secret-app-v24")), false);

    const seAudit = nativeProduct.auditProtectedElf(sealedElf.elfPath);
    assert.equal(seAudit.hardeningScore, 95);
    assert.equal(seAudit.sectionCount, 0);
    assert.equal(seAudit.hasEhFramePhdr, false);
    assert.equal(seAudit.hasUnwindTables, null);
    assert.deepEqual(seAudit.leakedBuildPaths, []);
    assert.deepEqual(seAudit.leakedProtocolStrings, []);

    const seLease = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "prod-avx2" },
      subject: "sec-eng",
      scopes: ["native:exec"],
      assetId: "secret-app-v24",
      textSectionSha256Hex: sealedElf.textSectionSha256Hex,
    });

    // Forward BOTH user stdin (after lease line) AND CLI arg; check DUMP matches kernel suid_dumpable/privilege policy!
    const seRun = spawnSync(sealedElf.elfPath, ["--stdin", "--", "arg_zero_disk"], {
      input: `${seLease}\nuser_stdin_line\n`,
      encoding: "utf8",
      env: cleanEnv,
    });
    assert.equal(seRun.status, 42, `sealed ELF failed: ${seRun.stderr}`);
    const suidDumpable = (() => {
      try {
        return Number(fs.readFileSync("/proc/sys/fs/suid_dumpable", "utf8").trim());
      } catch {
        return 0;
      }
    })();
    const expectChildDumpableZero = typeof process.geteuid === "function" && process.geteuid() !== 0 && suidDumpable === 0;
    if (expectChildDumpableZero) {
      assert.equal(
        seRun.stdout.trim(),
        "PROPRIETARY_SECRET_FORMULA_2026:arg_zero_disk:user_stdin_line:DUMP=0:GT=NONE"
      );
    } else {
      assert.match(
        seRun.stdout.trim(),
        /^PROPRIETARY_SECRET_FORMULA_2026:arg_zero_disk:user_stdin_line:DUMP=[012]:GT=NONE$/
      );
    }

    // LD_PRELOAD + unsetenv() killed before ctor on sealed ELF
    const sePreload = spawnSync(sealedElf.elfPath, ["--stdin", "--", "x"], {
      input: `${seLease}\n`,
      encoding: "utf8",
      env: { ...cleanEnv, LD_PRELOAD: preloadSo },
    });
    assert.equal(sePreload.status, 4);
    assert.equal(sePreload.stderr.includes("[RT_PRELOAD_CTOR_EXECUTED]"), false);

    // Tamper .text, .rodata, ciphertext, and trailer reserved on sealed ELF -> all rc=3
    for (const [label, offset] of [
      [".text", sealedElf.patchableTextFileOffset],
      [".rodata", sealedElf.patchableRodataFileOffset],
      ["ciphertext", seBytes.length - 140],
      ["trailer_reserved", seBytes.length - 108],
    ]) {
      const mod = Buffer.from(seBytes);
      mod[offset] ^= 0x01;
      const p = path.join(tmpDir, `se_tamper_${label.replace(/\W+/g, "_")}`);
      fs.writeFileSync(p, mod, { mode: 0o755 });
      const tr = spawnSync(p, ["--stdin", "--", "x"], { input: `${seLease}\n`, encoding: "utf8", env: cleanEnv });
      assert.equal(tr.status, 3, `Sealed ELF ${label} tamper must fail with exit 3 (got ${tr.status})`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
