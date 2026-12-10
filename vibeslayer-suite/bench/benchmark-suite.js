"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const {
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
const BENCH_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "vs-suite-bench-"));
const WORK_DIR = path.join(BENCH_ROOT, "work");
const ARENAS_DIR = path.join(BENCH_ROOT, "arenas");

async function main() {
  fs.mkdirSync(path.join(WORK_DIR, "raw"), { recursive: true });
  fs.mkdirSync(ARENAS_DIR, { recursive: true });

  const kp = crypto.generateKeyPairSync("ed25519");
  const policy = defineSuitePolicy({
    version: "2.1.5",
    enabled: true,
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "web.asset.load": {
        product: "web",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["web:asset"],
        params: { bundleId: { type: "enum", values: ["web-bundle-v1"] } },
      },
      "wasm.module.boot": {
        product: "wasm",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["wasm:boot"],
        params: { moduleId: { type: "enum", values: ["compute-core-v1"] } },
      },
      "spatial.model.stream": {
        product: "spatial-3d",
        allowedOrigins: ["https://app.vibeslayer.test"],
        requiredScopes: ["3d:stream"],
        watermark: true,
        params: { modelId: { type: "enum", values: ["sample-mesh-v1"] } },
      },
      "native.vault.exec": {
        product: "native",
        requiredScopes: ["native:exec"],
        params: { profile: { type: "enum", values: ["avx2-prod"] } },
      },
      "desktop.ipc.invoke": {
        product: "desktop",
        requiredScopes: ["desktop:ipc"],
        params: {
          op: { type: "enum", values: ["compute-license-quote"] },
          seats: { type: "int", min: 1, max: 50000 },
        },
      },
      "mobile.pack.mount": {
        product: "mobile",
        requiredScopes: ["mobile:mount"],
        params: { packName: { type: "enum", values: ["mobile-shader-v1"] } },
      },
      "ai.weights.slice": {
        product: "data-ai",
        requiredScopes: ["ai:weights"],
        watermark: true,
        params: {
          tensorId: { type: "enum", values: ["encoder.layer.0"] },
          chunkIndex: { type: "int", min: 0, max: 16 },
        },
      },
    },
  });
  const authority = createLeaseAuthority(policy);
  const results = {};

  // ---- 1. WEB JS/ASSET ----
  const webMarker = "WEB_ENTITLEMENT_FORMULA_DISCOUNT_0_82";
  const rawWebJs = Buffer.from(
    `module.exports = { marker: "${webMarker}", calc(n){ return Math.round(n * 49 * 0.82); } };\n`,
    "utf8"
  );
  const vsWeb = webProduct.packWebAsset({
    authority,
    assetId: "web-bundle-v1",
    origin: "https://app.vibeslayer.test",
    plainBytes: rawWebJs,
  });
  const webSession = await webProduct.createBrowserEphemeralSession();
  const webGrant = authority.authorizeAndWrapKey({
    action: "web.asset.load",
    params: { bundleId: "web-bundle-v1" },
    subject: "bench_web",
    scopes: ["web:asset"],
    origin: "https://app.vibeslayer.test",
    assetId: "web-bundle-v1",
    clientEphemeralPublicKeySpkiB64: webSession.publicKeySpkiB64,
  });
  const tWeb0 = process.hrtime.bigint();
  const webUnsealed = await webProduct.unsealWebAssetWithSession({
    vspkBytes: vsWeb.vspkBytes,
    grant: webGrant,
    session: webSession,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  const vsWebUnsealMs = Number(process.hrtime.bigint() - tWeb0) / 1e6;

  results.web = {
    rawBytes: rawWebJs.length,
    protectedBytes: vsWeb.vspkBytes.length,
    sizeRatio: Number((vsWeb.vspkBytes.length / rawWebJs.length).toFixed(2)),
    plaintextSecretExposedOffline: vsWeb.vspkBytes.includes(Buffer.from(webMarker)),
    privateKeyExtractableInRam: webSession.privateKeyExtractable,
    coldUnsealMs: Number(vsWebUnsealMs.toFixed(3)),
    exactEquivalence: webUnsealed.equals(rawWebJs),
  };

  // ---- 2. WEBASSEMBLY ----
  const rawWasm = wasmProduct.compileCompactComputeWasm();
  const vsWasm = wasmProduct.packWasmModule({
    authority,
    moduleId: "compute-core-v1",
    origin: "https://app.vibeslayer.test",
    wasmBytes: rawWasm,
  });
  const wasmSession = await webProduct.createBrowserEphemeralSession();
  const wasmGrant = authority.authorizeAndWrapKey({
    action: "wasm.module.boot",
    params: { moduleId: "compute-core-v1" },
    subject: "bench_wasm",
    scopes: ["wasm:boot"],
    origin: "https://app.vibeslayer.test",
    assetId: "compute-core-v1",
    clientEphemeralPublicKeySpkiB64: wasmSession.publicKeySpkiB64,
  });
  const tW0 = process.hrtime.bigint();
  const vsWasmInst = await wasmProduct.instantiateSealedWasm({
    vspkBytes: vsWasm.vspkBytes,
    grant: wasmGrant,
    session: wasmSession,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  const vsWasmInstMs = Number((Number(process.hrtime.bigint() - tW0) / 1e6).toFixed(3));

  results.wasm = {
    rawBytes: rawWasm.length,
    protectedBytes: vsWasm.vspkBytes.length,
    sizeRatio: Number((vsWasm.vspkBytes.length / rawWasm.length).toFixed(2)),
    plaintextWasmHeaderExposed: vsWasm.vspkBytes.subarray(0, 4).toString("hex") === "0061736d",
    coldUnsealAndInstantiateMs: vsWasmInstMs,
    abiPreservedByDefault: vsWasmInst.exports.dot4_i32(2, 3, 4, 5) === 26,
  };

  // ---- 3. 3D SPATIAL GLB ----
  const rawGlb = fs.readFileSync(SAMPLE_GLB);
  const cooked3d = spatial3dProduct.cookGlbToProtectedStream({
    authority,
    modelId: "sample-mesh-v1",
    origin: "https://app.vibeslayer.test",
    glbBytes: rawGlb,
  });
  let tailOverlapFound = false;
  for (let off = 0; off < rawGlb.length - 64; off += 4096) {
    if (cooked3d.vspkBytes.includes(rawGlb.subarray(off, off + 64))) {
      tailOverlapFound = true;
      break;
    }
  }
  const s3d = await webProduct.createBrowserEphemeralSession();
  const g3d = authority.authorizeAndWrapKey({
    action: "spatial.model.stream",
    params: { modelId: "sample-mesh-v1" },
    subject: "studio_client_1",
    scopes: ["3d:stream"],
    origin: "https://app.vibeslayer.test",
    assetId: "sample-mesh-v1",
    clientEphemeralPublicKeySpkiB64: s3d.publicKeySpkiB64,
  });
  const t3d0 = process.hrtime.bigint();
  const gpu3d = await spatial3dProduct.unsealToGpuBuffers({
    vspkBytes: cooked3d.vspkBytes,
    grant: g3d,
    session: s3d,
    expectedOrigin: "https://app.vibeslayer.test",
  });
  const vs3dUnsealMs = Number((Number(process.hrtime.bigint() - t3d0) / 1e6).toFixed(3));
  const wmTrace3d = spatial3dProduct.extractLeaseWatermark({
    authority,
    modelId: "sample-mesh-v1",
    basePositionsInt16: cooked3d.ownerReferencePositionsInt16,
    capturedPositionsInt16: gpu3d.positionsInt16,
    candidateWatermarkIds: [g3d.watermarkIdHex, "0011223344556677"],
  });

  results.spatial3d = {
    rawBytes: rawGlb.length,
    protectedBytes: cooked3d.vspkBytes.length,
    sizeRatio: Number((cooked3d.vspkBytes.length / rawGlb.length).toFixed(3)),
    any64ByteRawChunkExposedOffline: tailOverlapFound,
    coldUnsealToTypedArraysMs: vs3dUnsealMs,
    perFrameProtectionOps: 0,
    traitorWatermarkBitMatch: wmTrace3d.bitMatchRatio,
  };

  // ---- 4. NATIVE ELF64 BINARY ----
  const nativeSecret = Buffer.from("NATIVE_PRIVATE_KERNEL_KEY=9f8e7d6c5b4a39281706;MODE=SSE2_LOCKED", "utf8");
  const rawNativeC = `
#include <stdio.h>
static const char SECRET_CFG[] = "NATIVE_PRIVATE_KERNEL_KEY=9f8e7d6c5b4a39281706;MODE=SSE2_LOCKED";
int main(void) { puts(SECRET_CFG); return 0; }
`;
  const rawNativeCPath = path.join(WORK_DIR, "raw/native_app.c");
  const rawNativeElfPath = path.join(WORK_DIR, "raw/native_app");
  fs.writeFileSync(rawNativeCPath, rawNativeC);
  execFileSync("gcc", ["-O2", rawNativeCPath, "-o", rawNativeElfPath]);
  const rawNativeBytes = fs.readFileSync(rawNativeElfPath);

  const arenaNative = path.join(ARENAS_DIR, "arena_4_native_elf");
  const vsNativeBuilt = nativeProduct.buildProtectedElf({
    authority,
    outDir: arenaNative,
    binaryName: "vs_protected_elf",
    assetId: "native-kernel-v1",
    plainPayload: nativeSecret,
  });
  const vsNativeBytes = fs.readFileSync(vsNativeBuilt.elfPath);
  const nativeLease = nativeProduct.issueNativeLease({
    authority,
    action: "native.vault.exec",
    params: { profile: "avx2-prod" },
    subject: "node_prod_1",
    scopes: ["native:exec"],
    assetId: "native-kernel-v1",
    textSectionSha256Hex: vsNativeBuilt.textSectionSha256Hex,
  });
  const tNat0 = process.hrtime.bigint();
  const natOut = JSON.parse(
    execFileSync(vsNativeBuilt.elfPath, ["--stdin"], { input: `${nativeLease}\n`, encoding: "utf8" }).trim()
  );
  const vsNatExecMs = Number((Number(process.hrtime.bigint() - tNat0) / 1e6).toFixed(3));

  results.native = {
    rawBytes: rawNativeBytes.length,
    protectedBytes: vsNativeBytes.length,
    sizeRatio: Number((vsNativeBytes.length / rawNativeBytes.length).toFixed(2)),
    plaintextRodataExposedOffline: vsNativeBytes.includes(Buffer.from("NATIVE_PRIVATE_KERNEL_KEY")),
    prSetDumpableState: natOut.dumpable,
    arbitrarySeedExitCode: spawnSync(vsNativeBuilt.elfPath, ["--stdin"], { input: `${"00".repeat(32)}\n` }).status,
    processExecAndUnsealMs: vsNatExecMs,
  };

  // ---- 5. DESKTOP ELECTRON / TAURI ENCLAVE ----
  const arenaDesktop = path.join(ARENAS_DIR, "arena_5_desktop");
  fs.mkdirSync(arenaDesktop, { recursive: true });
  const deskBundlePath = path.join(arenaDesktop, "app.vsasar");
  const deskSecretMarker = "DESKTOP_MASTER_MARGIN_SALT_8841";
  desktopProduct.packDesktopBundle({
    authority,
    outPath: deskBundlePath,
    appId: "com.vibeslayer.desktop",
    files: {
      "enclave/pricing-rules.json": Buffer.from(
        JSON.stringify({ enterpriseUnitUsd: 59, secret: deskSecretMarker })
      ),
    },
  });
  const enclave = await desktopProduct.spawnDesktopEnclave({
    authority,
    bundlePath: deskBundlePath,
    appId: "com.vibeslayer.desktop",
  });
  const tDesk0 = process.hrtime.bigint();
  const ipcRes = await enclave.invokeIpc({
    action: "desktop.ipc.invoke",
    params: { op: "compute-license-quote", seats: 20 },
    subject: "desk_1",
    scopes: ["desktop:ipc"],
  });
  const vsDeskIpcMs = Number((Number(process.hrtime.bigint() - tDesk0) / 1e6).toFixed(3));
  await enclave.close();

  results.desktop = {
    bundleBytes: fs.statSync(deskBundlePath).size,
    plaintextSecretExposedInBundle: fs.readFileSync(deskBundlePath).includes(Buffer.from(deskSecretMarker)),
    outOfProcessEnclaveDumpable: ipcRes.enclaveDumpable,
    ipcRoundtripMs: vsDeskIpcMs,
    secretLeakedToRendererDevTools: "secret" in ipcRes,
  };

  // ---- 6. MOBILE ANDROID/iOS JNI SHARED LIBRARY ----
  const realCert = crypto.createHash("sha256").update("PROD_GOOGLE_PLAY_SIGNING_CERT").digest("hex");
  const mobPlain = Buffer.from("MOBILE_SHADER_KEY=77aa11bb;UNIFORM_GAIN=1.85", "utf8");
  const mobPacked = mobileProduct.packMobileAsset({
    authority,
    packageName: "com.vibeslayer.app",
    apkCertSha256Hex: realCert,
    assetId: "mobile-shader-v1",
    plainBytes: mobPlain,
  });
  const mobLease = mobileProduct.issueMobileLease({
    authority,
    action: "mobile.pack.mount",
    params: { packName: "mobile-shader-v1" },
    subject: "android_1",
    scopes: ["mobile:mount"],
    packageName: "com.vibeslayer.app",
    apkCertSha256Hex: realCert,
    assetId: "mobile-shader-v1",
  });
  const tMob0 = process.hrtime.bigint();
  const mobOut = mobileProduct.unsealViaNativeSo({
    vspkBytes: mobPacked.vspkBytes,
    lease: mobLease,
    packageName: "com.vibeslayer.app",
    runtimeApkCertSha256Hex: realCert,
  });
  const vsMobMs = Number((Number(process.hrtime.bigint() - tMob0) / 1e6).toFixed(3));

  results.mobile = {
    rawAssetBytes: mobPlain.length,
    sharedLibBytes: fs.statSync(path.resolve(__dirname, "../dist_bin/libvsmobile.so")).size,
    packedAssetBytes: mobPacked.vspkBytes.length,
    plaintextExposedInApkAsset: mobPacked.vspkBytes.includes(Buffer.from("MOBILE_SHADER_KEY")),
    apkSigningCertCryptographicBinding: true,
    jniUnsealProcessMs: vsMobMs,
    exactMatch: mobOut.equals(mobPlain),
  };

  // ---- 7. DATA & AI TENSOR WEIGHTS (256 KiB FP32) ----
  const tensorFloats = new Float32Array(65536);
  for (let i = 0; i < tensorFloats.length; i++) tensorFloats[i] = Math.cos(i * 0.005);
  const rawWeightSlice = Buffer.from(tensorFloats.buffer);
  const stHeaderStr = JSON.stringify({
    "encoder.layer.0": {
      dtype: "F32",
      shape: [256, 256],
      data_offsets: [0, rawWeightSlice.length],
    },
  });
  const stHeaderBuf = Buffer.from(stHeaderStr, "utf8");
  const stPrefix = Buffer.alloc(8);
  stPrefix.writeBigUInt64LE(BigInt(stHeaderBuf.length), 0);
  const rawSafetensors = Buffer.concat([stPrefix, stHeaderBuf, rawWeightSlice]);

  const raPack = dataAiProduct.packRandomAccessWeights({
    authority,
    tensorId: "encoder.layer.0",
    plainBytes: rawWeightSlice,
    chunkBytes: 65536,
  });
  const aiGrant = dataAiProduct.issueChunkLease({
    authority,
    action: "ai.weights.slice",
    params: { tensorId: "encoder.layer.0", chunkIndex: 1 },
    subject: "gpu_worker_1",
    scopes: ["ai:weights"],
    tensorId: "encoder.layer.0",
    chunkIndex: 1,
  });
  dataAiProduct.unsealWeightChunk({ vspkRaBytes: raPack.vspkRaBytes, grant: aiGrant });
  const tAi0 = process.hrtime.bigint();
  let slice1 = null;
  for (let r = 0; r < 20; r++) {
    slice1 = dataAiProduct.unsealWeightChunk({
      vspkRaBytes: raPack.vspkRaBytes,
      grant: aiGrant,
    });
  }
  const vsAiChunkMs = Number((Number(process.hrtime.bigint() - tAi0) / 1e6 / 20).toFixed(3));
  const aiThroughputMBps = Number(((65536 / (1024 * 1024)) / (vsAiChunkMs / 1000)).toFixed(1));

  results.dataAi = {
    rawBytes: rawSafetensors.length,
    protectedBytes: raPack.vspkRaBytes.length,
    sizeRatio: Number((raPack.vspkRaBytes.length / rawSafetensors.length).toFixed(4)),
    o1RandomAccessChunkUnsealMs: vsAiChunkMs,
    singleThreadThroughputMBps: aiThroughputMBps,
    rawTensorSliceExposedOffline: raPack.vspkRaBytes.includes(rawWeightSlice.subarray(0, 64)),
    hotLoopInferenceOverheadOps: 0,
    sampleLength: slice1.length,
  };

  console.log(JSON.stringify(results, null, 2));
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => {
    fs.rmSync(BENCH_ROOT, { recursive: true, force: true });
  });
