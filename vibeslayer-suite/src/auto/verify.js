"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const { deriveAssetKey32, unpackVspk } = require("../core/authority.js");
const nativeProduct = require("../products/native.js");
const spatial3dProduct = require("../products/spatial3d.js");
const {
  HEX_KEY_64_RE,
  VSPK3_V2_CHUNK_PLAIN,
  ensureNativeBinary,
  fileStatsAndMagicScan,
  inspectVspk3V2File,
  readFileHeaderPeek,
  sha256Buf,
  shannonEntropy,
  verifyVspk3V2StreamSha256,
} = require("./vspk3.js");
const {
  loadRegularJsonIfExists,
  resolveKnownMetadata,
  verifyManifestEd25519,
} = require("./registry.js");
const {
  isNativeBinaryCandidate,
  isRunnableElf64,
  resolveContainedPath,
} = require("./scanner.js");
const { sanitizeRuntimeEnv } = require("./runtime.js");

function applyAuditChecks(checks, audit, entry) {
  checks.hardeningScore = audit.hardeningScore;
  if (audit.format === "elf64") {
    checks.pieEnabled = audit.isPie;
    checks.nxStackAndWx = audit.hasNxStack && !audit.hasRwxSegment;
    checks.relroFull = audit.hasRelro && audit.hasBindNow;
  } else if (audit.format === "pe64") {
    checks.aslrEnabled = audit.hasAslr && audit.hasHighEntropyVa;
    checks.nxAndWx = audit.hasNxCompat && !audit.hasRwxSection;
  } else if (audit.format === "macho64") {
    checks.pieEnabled = audit.isPie;
    checks.wxClean = !audit.hasRwxSegment;
    checks.codeSigned = audit.hasCodeSignature;
    const expectRestrict =
      typeof entry?.antiPreload === "boolean"
        ? entry.antiPreload
        : entry?.hardeningLevel !== "standard";
    if (expectRestrict) {
      checks.restrictSegment = audit.hasRestrictSegment;
    }
  }
}

function resignMacosProbeBinary(filePath, allowJit, runDir, binaryFormat) {
  if (process.platform !== "darwin" || binaryFormat !== "macho64") return;
  const args = ["--force", "--sign", "-", "--options", "runtime"];
  if (allowJit) {
    const entPath = path.join(runDir, "vs_probe_ent.plist");
    if (!fs.existsSync(entPath)) {
      fs.writeFileSync(
        entPath,
        `<?xml version="1.0" encoding="UTF-8"?>\n` +
          `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n` +
          `<plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>\n`,
        { mode: 0o600 }
      );
    }
    args.push("--entitlements", entPath);
  }
  args.push(filePath);
  execFileSync("codesign", args, { stdio: "pipe" });
}

function testNativeVaultElf({ buf, entry }) {
  const checks = {
    entropyBitsPerByte: shannonEntropy(buf),
    entropyOk: shannonEntropy(buf) >= 5.0,
  };
  const actualSha = sha256Buf(buf);
  const leaseKeyHex = entry?.leaseKeyHex || null;
  if (!leaseKeyHex || typeof entry?.outputSha256 !== "string" || entry.outputSha256 !== actualSha) {
    checks.digestAuthenticated = false;
    return { ok: false, type: "native-vault", checks };
  }
  checks.digestAuthenticated = true;

  const probeEnv = sanitizeRuntimeEnv(process.env);
  const runDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-nv-verify-"));
  const exeSuffix = process.platform === "win32" ? ".exe" : "";
  const expectEncryptedText = entry?.encryptText !== false;
  try {
    fs.chmodSync(runDir, 0o700);
    const verifiedBin = path.join(runDir, `verified_vault${exeSuffix}`);
    fs.writeFileSync(verifiedBin, buf, { mode: 0o700 });

    const rNoKey = spawnSync(verifiedBin, [], { encoding: "utf8", env: probeEnv });
    checks.missingKeyRejected = rNoKey.status === 2;

    const rWrongKey = spawnSync(verifiedBin, ["--stdin"], { input: `${"0".repeat(64)}\n`, encoding: "utf8", env: probeEnv });
    checks.wrongKeyRejected = rWrongKey.status === 3;

    const rOk = spawnSync(verifiedBin, ["--stdin"], { input: `${leaseKeyHex}\n`, encoding: "utf8", env: probeEnv });
    if (rOk.status === 0) {
      const parsed = JSON.parse((rOk.stdout || "").trim());
      checks.dumpableZero = parsed.dumpable === 0;
      checks.payloadSha256Match = !entry.originalSha256 || parsed.payloadSha256 === entry.originalSha256;
      if (parsed.textProtected !== undefined) {
        checks.textProtected = parsed.textProtected === (expectEncryptedText ? 1 : 0);
      }
    } else {
      checks.vaultExecOk = false;
    }

    const binAudit = nativeProduct.auditProtectedBinary(buf);
    applyAuditChecks(checks, binAudit, entry);

    if (typeof entry?.patchableTextFileOffset === "number" && entry.patchableTextFileOffset >= 0) {
      const mod = Buffer.from(buf);
      mod[entry.patchableTextFileOffset] ^= 0x01;
      const patched = path.join(runDir, `patched_vault${exeSuffix}`);
      fs.writeFileSync(patched, mod, { mode: 0o700 });
      resignMacosProbeBinary(patched, expectEncryptedText, runDir, binAudit.format);
      const rPatch = spawnSync(patched, ["--stdin"], { input: `${leaseKeyHex}\n`, encoding: "utf8", env: probeEnv });
      checks.tamperTextRejected = rPatch.status === 3;
    }
    const expectBindRodata =
      typeof entry?.bindRodata === "boolean" ? entry.bindRodata : entry?.hardeningLevel !== "standard";
    if (
      expectBindRodata &&
      typeof entry?.patchableRodataFileOffset === "number" &&
      entry.patchableRodataFileOffset >= 0
    ) {
      const modRo = Buffer.from(buf);
      modRo[entry.patchableRodataFileOffset] ^= 0x01;
      const patchedRo = path.join(runDir, `patched_ro_vault${exeSuffix}`);
      fs.writeFileSync(patchedRo, modRo, { mode: 0o700 });
      resignMacosProbeBinary(patchedRo, expectEncryptedText, runDir, binAudit.format);
      const rRo = spawnSync(patchedRo, ["--stdin"], { input: `${leaseKeyHex}\n`, encoding: "utf8", env: probeEnv });
      checks.tamperRodataRejected = rRo.status === 3;
    }
  } finally {
    fs.rmSync(runDir, { recursive: true, force: true });
  }

  const ok = Object.entries(checks)
    .filter(([, v]) => typeof v === "boolean")
    .every(([, v]) => v === true);
  return { ok, type: "native-vault", checks };
}

function testNativeElf({ buf, entry }) {
  const reportType = entry?.engine === "native-bin" ? "native-bin" : "native-elf";
  const checks = {
    entropyBitsPerByte: shannonEntropy(buf),
    entropyOk: shannonEntropy(buf) >= 5.0,
  };
  const actualSha = sha256Buf(buf);
  const leaseKeyHex = entry?.leaseKeyHex || null;
  if (!leaseKeyHex || typeof entry?.outputSha256 !== "string" || entry.outputSha256 !== actualSha) {
    checks.digestAuthenticated = false;
    return { ok: false, type: reportType, checks };
  }
  checks.digestAuthenticated = true;

  const binAudit = nativeProduct.auditProtectedBinary(buf);
  applyAuditChecks(checks, binAudit, entry);

  const probeEnv = sanitizeRuntimeEnv(process.env);
  const runDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-nelf-verify-"));
  const exeSuffix = process.platform === "win32" ? ".exe" : "";
  try {
    fs.chmodSync(runDir, 0o700);
    const verifiedBin = path.join(runDir, `verified_bin${exeSuffix}`);
    fs.writeFileSync(verifiedBin, buf, { mode: 0o700 });

    const rNoKey = spawnSync(verifiedBin, [], { encoding: "utf8", env: probeEnv });
    checks.missingKeyRejected = rNoKey.status === 2;

    const rWrongKey = spawnSync(verifiedBin, ["--vs-verify-only", "--stdin"], {
      input: `${"0".repeat(64)}\n`,
      encoding: "utf8",
      env: probeEnv,
    });
    checks.wrongKeyRejected = rWrongKey.status === 3;

    /* Positive authentication probe: decrypts & validates intact binary without executing wrapped payload. */
    const rVerify = spawnSync(verifiedBin, ["--vs-verify-only", "--stdin"], {
      input: `${leaseKeyHex}\n`,
      encoding: "utf8",
      env: probeEnv,
    });
    checks.authVerifyOk = rVerify.status === 0;

    if (typeof entry?.patchableTextFileOffset === "number" && entry.patchableTextFileOffset >= 0) {
      const mod = Buffer.from(buf);
      mod[entry.patchableTextFileOffset] ^= 0x01;
      const patched = path.join(runDir, `patched_bin${exeSuffix}`);
      fs.writeFileSync(patched, mod, { mode: 0o700 });
      resignMacosProbeBinary(patched, false, runDir, binAudit.format);
      const rPatch = spawnSync(patched, ["--vs-verify-only", "--stdin"], {
        input: `${leaseKeyHex}\n`,
        encoding: "utf8",
        env: probeEnv,
      });
      checks.tamperTextRejected = rPatch.status === 3;
    }

    const expectBindRodata =
      typeof entry?.bindRodata === "boolean" ? entry.bindRodata : entry?.hardeningLevel !== "standard";
    if (
      expectBindRodata &&
      typeof entry?.patchableRodataFileOffset === "number" &&
      entry.patchableRodataFileOffset >= 0
    ) {
      const modRo = Buffer.from(buf);
      modRo[entry.patchableRodataFileOffset] ^= 0x01;
      const patchedRo = path.join(runDir, `patched_ro_bin${exeSuffix}`);
      fs.writeFileSync(patchedRo, modRo, { mode: 0o700 });
      resignMacosProbeBinary(patchedRo, false, runDir, binAudit.format);
      const rRo = spawnSync(patchedRo, ["--vs-verify-only", "--stdin"], {
        input: `${leaseKeyHex}\n`,
        encoding: "utf8",
        env: probeEnv,
      });
      checks.tamperRodataRejected = rRo.status === 3;
    }

    const ctOff =
      typeof entry?.patchableCiphertextFileOffset === "number" && entry.patchableCiphertextFileOffset >= 0
        ? entry.patchableCiphertextFileOffset
        : buf.length > 160
          ? buf.length - 140
          : -1;
    if (ctOff >= 0 && ctOff < buf.length) {
      const modCt = Buffer.from(buf);
      modCt[ctOff] ^= 0x01;
      const patchedCt = path.join(runDir, `patched_ct_bin${exeSuffix}`);
      fs.writeFileSync(patchedCt, modCt, { mode: 0o700 });
      resignMacosProbeBinary(patchedCt, false, runDir, binAudit.format);
      const rCt = spawnSync(patchedCt, ["--vs-verify-only", "--stdin"], {
        input: `${leaseKeyHex}\n`,
        encoding: "utf8",
        env: probeEnv,
      });
      checks.tamperCiphertextRejected = rCt.status === 3;
    }
  } finally {
    fs.rmSync(runDir, { recursive: true, force: true });
  }

  const ok = Object.entries(checks)
    .filter(([, v]) => typeof v === "boolean")
    .every(([, v]) => v === true);
  return { ok, type: reportType, checks };
}

const MAX_TAMPER_COPY_BYTES = 16 * 1024 * 1024;
const MAX_FULL_STREAM_SHA_VERIFY_BYTES = 32 * 1024 * 1024;
const VSPK3_V2_MIN_CONTAINER_BYTES = 64 + 1024 + 48; // 1136 B: valid 1-chunk prefix + 1 KiB padded body + 48 B trailer

function testVspk3File({ filePath, fileSha256, entry, vault, nativeCliBin, preferNative }) {
  // Always hash the current file during the magic/entropy pass so an intermediate-record change
  // in a >32 MiB vault cannot evade verification even when native `vault inspect` is used.
  const stats = fileStatsAndMagicScan(filePath, { computeSha256: true });
  const actualSha = stats.sha256;
  const checks = {
    entropyBitsPerByte: stats.entropyBitsPerByte,
    entropyOk: stats.entropyBitsPerByte >= 7.0,
    noPlaintextMagic: stats.noPlaintextMagic,
  };

  if (!vault?.masterKeyHex || !entry?.assetId) {
    checks.authenticated = false;
    return { ok: false, type: entry?.engine || "vspk3", checks };
  }
  if (
    (typeof entry.outputSha256 === "string" && entry.outputSha256 !== actualSha) ||
    (typeof fileSha256 === "string" && fileSha256 !== actualSha)
  ) {
    checks.digestAuthenticated = false;
    return { ok: false, type: entry?.engine || "vspk3", checks };
  }

  const domain = entry.domain || "asset";
  const assetId = entry.assetId;
  const context = entry.context || "";
  const inspectOpts = { nativeCliBin, preferNative };

  // 1. Tamper rejection probe (bounded so multi-GB vaults never copy gigabytes to /tmp)
  let tamperRejected = false;
  const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-vspk-tamper-"));
  try {
    fs.chmodSync(probeDir, 0o700);
    const probePath = path.join(probeDir, "tampered.vspk3");
    if (stats.bytes <= MAX_TAMPER_COPY_BYTES) {
      const tampered = fs.readFileSync(filePath);
      if (tampered.length > 0) tampered[tampered.length - 1] ^= 0x01;
      fs.writeFileSync(probePath, tampered, { mode: 0o600 });
    } else {
      // Flip header commitment byte 63 in a valid-sized 1136 B probe for huge (>16 MiB) files
      const head = Buffer.from(readFileHeaderPeek(filePath, VSPK3_V2_MIN_CONTAINER_BYTES));
      if (head.length >= 64) head[63] ^= 0x01;
      fs.writeFileSync(probePath, head, { mode: 0o600 });
    }
    try {
      inspectVspk3V2File(vault.masterKeyHex, domain, assetId, context, probePath, inspectOpts);
    } catch (err) {
      tamperRejected = Boolean(err && /VAULT_AUTH_FAILED/.test(String(err.message || "")));
    }
  } finally {
    fs.rmSync(probeDir, { recursive: true, force: true });
  }
  checks.tamperRejected = tamperRejected;

  // 2. Wrong-asset binding rejection (O(1) CMT-4 header check via `vault inspect` or streaming JS)
  let wrongAssetRejected = false;
  try {
    inspectVspk3V2File(vault.masterKeyHex, domain, `${assetId}__wrong`, context, filePath, inspectOpts);
  } catch (err) {
    wrongAssetRejected = Boolean(err && /VAULT_AUTH_FAILED/.test(String(err.message || "")));
  }
  checks.wrongAssetRejected = wrongAssetRejected;

  // 3. Full authentication (delegating to native `vibe-slayer vault inspect` + bounded streaming SHA-256 check)
  try {
    const inspectRes = inspectVspk3V2File(vault.masterKeyHex, domain, assetId, context, filePath, inspectOpts);
    checks.inspectBackend = inspectRes.backend;
    let roundTripOk = Boolean(inspectRes.ok);
    if (roundTripOk) {
      if (inspectRes.plainSha256) {
        roundTripOk = !entry.originalSha256 || inspectRes.plainSha256 === entry.originalSha256;
      } else if (stats.bytes <= MAX_FULL_STREAM_SHA_VERIFY_BYTES) {
        const streamRes = verifyVspk3V2StreamSha256(vault.masterKeyHex, domain, assetId, context, filePath);
        roundTripOk = !entry.originalSha256 || streamRes.plainSha256 === entry.originalSha256;
      } else if (typeof entry.inputBytes === "number" && typeof inspectRes.chunkCount === "number") {
        const expectedChunks = Math.max(1, Math.ceil(entry.inputBytes / VSPK3_V2_CHUNK_PLAIN));
        roundTripOk = inspectRes.chunkCount === expectedChunks;
      }
    }
    checks.roundTripUnsealOk = roundTripOk;
  } catch {
    checks.roundTripUnsealOk = false;
  }

  const ok = Object.entries(checks)
    .filter(([, v]) => typeof v === "boolean")
    .every(([, v]) => v === true);
  return { ok, type: entry?.engine || "vspk3", checks };
}

function testVs3dFile({ buf, entry, vault }) {
  const checks = {
    entropyBitsPerByte: shannonEntropy(buf),
    entropyOk: shannonEntropy(buf) >= 7.0,
    noPlainGlbLeaked: !buf.includes(Buffer.from("glTF")) && !buf.includes(Buffer.from("VS3D")),
  };

  if (
    !vault?.masterKeyHex ||
    !HEX_KEY_64_RE.test(vault.masterKeyHex) ||
    !entry?.assetId ||
    !entry?.ownerRefPath ||
    !fs.existsSync(entry.ownerRefPath)
  ) {
    checks.authenticated = false;
    return { ok: false, type: "vs3d", checks };
  }

  const ownerBuf = fs.readFileSync(entry.ownerRefPath);
  const basePos = new Int16Array(
    ownerBuf.buffer.slice(ownerBuf.byteOffset, ownerBuf.byteOffset + ownerBuf.byteLength)
  );
  const wmHex = "cafe2026deadbeef";
  const masterKey = Buffer.from(vault.masterKeyHex, "hex");
  const assetKey = deriveAssetKey32(masterKey, "spatial-3d", entry.assetId, entry.context || "");
  try {
    // 1. Tampering the actual .vs3d container MUST fail AEAD authentication
    const tampered = Buffer.from(buf);
    tampered[tampered.length - 1] ^= 0x01;
    let tamperRejected = false;
    try {
      const badPlain = unpackVspk({
        vspkBytes: tampered,
        key32: assetKey,
        expectedDomain: "spatial-3d",
        expectedOrigin: entry.context || "",
      });
      badPlain.fill(0);
    } catch {
      tamperRejected = true;
    }
    checks.tamperRejected = tamperRejected;

    // 2. Authenticate and unpack the actual .vs3d artifact bytes and verify against owner reference
    try {
      const plain = unpackVspk({
        vspkBytes: buf,
        key32: assetKey,
        expectedDomain: "spatial-3d",
        expectedOrigin: entry.context || "",
      });
      const descLen = plain.readUInt32LE(4);
      const posByteLen = plain.readUInt32LE(8);
      const posStart = 16 + descLen;
      const artifactPosSlice = plain.subarray(posStart, posStart + posByteLen);
      checks.artifactAuthenticated =
        posStart + posByteLen <= plain.length && Buffer.compare(artifactPosSlice, ownerBuf) === 0;
      plain.fill(0);
    } catch {
      checks.artifactAuthenticated = false;
    }

    // 3. Verify 64-bit spread-spectrum watermark robustness under +-2 LSB noise
    const emb = spatial3dProduct.embedLeaseWatermark64({
      masterKey,
      modelId: entry.assetId,
      positionsInt16: basePos,
      watermarkIdHex: wmHex,
    });
    const noisy = new Int16Array(emb.positionsInt16.length);
    for (let i = 0; i < emb.positionsInt16.length; i++) {
      const delta = i % 3 === 0 ? 2 : -2;
      noisy[i] = Math.max(-32767, Math.min(32767, emb.positionsInt16[i] + delta));
    }
    const dec = spatial3dProduct.decodeLeaseWatermark64O1({
      masterKey,
      modelId: entry.assetId,
      basePositionsInt16: basePos,
      capturedPositionsInt16: noisy,
    });
    checks.wm64SurvivesNoise =
      dec.decodedWatermarkIdHex === wmHex && dec.meanChipConfidence >= 0.45;
  } finally {
    assetKey.fill(0);
    masterKey.fill(0);
  }

  const ok = Object.entries(checks)
    .filter(([, v]) => typeof v === "boolean")
    .every(([, v]) => v === true);
  return { ok, type: "vs3d", checks };
}

function detectCaseInsensitiveReadOnly(rootDir) {
  try {
    const low = fs.lstatSync(path.join(rootDir, "vibeslayer.manifest.json"));
    if (process.platform !== "win32" && low.nlink > 1) {
      return false;
    }
    const base = "vibeslayer.manifest.json";
    const rnd = crypto.randomBytes(base.length);
    let mixed = "";
    let hasUpper = false;
    let hasLower = false;
    for (let i = 0; i < base.length; i++) {
      const ch = base[i];
      if (ch >= "a" && ch <= "z") {
        const up = (rnd[i] & 1) === 1;
        if (up) hasUpper = true;
        else hasLower = true;
        mixed += up ? ch.toUpperCase() : ch;
      } else {
        mixed += ch;
      }
    }
    if (!hasUpper || !hasLower) {
      mixed = `V${base.slice(1)}`;
    }
    const probe = fs.lstatSync(path.join(rootDir, mixed));
    return low.dev === probe.dev && (low.ino === 0 || low.ino === probe.ino);
  } catch {
    return false;
  }
}

function scanUnexpectedProtectedDirEntries(rootDir, expectedOutRelSet) {
  const foldCase = detectCaseInsensitiveReadOnly(rootDir);
  const norm = (p) => (foldCase ? p.toLowerCase() : p);
  const expectedNorm = new Set();
  for (const rel of expectedOutRelSet) expectedNorm.add(norm(rel));
  const seenExpected = new Set();
  let seenManifest = false;
  let seenMetaDir = false;
  let seenVaultRef = false;

  const unexpected = [];
  function visitVibeslayerMetaDir(metaDir) {
    const entries = fs.readdirSync(metaDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const rel = `.vibeslayer/${ent.name}`;
      const full = path.join(metaDir, ent.name);
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) {
        unexpected.push({
          relPath: rel,
          type: "unexpected",
          ok: false,
          error: "UNEXPECTED_SYMLINK_IN_PROTECTED_DIR",
        });
        continue;
      }
      if (lst.isFile() && norm(ent.name) === "vault-ref.json" && !seenVaultRef) {
        seenVaultRef = true;
        continue;
      }
      if (lst.isFile() || lst.isDirectory()) {
        unexpected.push({
          relPath: rel,
          type: "unexpected",
          ok: false,
          error: "UNEXPECTED_FILE_IN_PROTECTED_DIR",
        });
      } else {
        unexpected.push({
          relPath: rel,
          type: "unexpected",
          ok: false,
          error: "UNEXPECTED_SPECIAL_FILE_IN_PROTECTED_DIR",
        });
      }
    }
  }

  function visit(curDir, relPrefix) {
    const entries = fs.readdirSync(curDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      const relNorm = norm(rel);
      const full = path.join(curDir, ent.name);
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) {
        unexpected.push({
          relPath: rel,
          type: "unexpected",
          ok: false,
          error: "UNEXPECTED_SYMLINK_IN_PROTECTED_DIR",
        });
        continue;
      }
      if (relNorm === "vibeslayer.manifest.json") {
        if (lst.isFile() && !seenManifest) {
          seenManifest = true;
        } else {
          unexpected.push({
            relPath: rel,
            type: "unexpected",
            ok: false,
            error: lst.isFile() ? "UNEXPECTED_FILE_IN_PROTECTED_DIR" : "UNEXPECTED_SPECIAL_FILE_IN_PROTECTED_DIR",
          });
        }
        continue;
      }
      if (relNorm === ".vibeslayer") {
        if (lst.isDirectory() && !seenMetaDir) {
          seenMetaDir = true;
          visitVibeslayerMetaDir(full);
        } else {
          unexpected.push({
            relPath: rel,
            type: "unexpected",
            ok: false,
            error: lst.isFile() || lst.isDirectory()
              ? "UNEXPECTED_FILE_IN_PROTECTED_DIR"
              : "UNEXPECTED_SPECIAL_FILE_IN_PROTECTED_DIR",
          });
        }
        continue;
      }
      if (lst.isDirectory()) {
        visit(full, rel);
      } else if (lst.isFile()) {
        if (!expectedNorm.has(relNorm) || seenExpected.has(relNorm)) {
          unexpected.push({
            relPath: rel,
            type: "unexpected",
            ok: false,
            error: "UNEXPECTED_FILE_IN_PROTECTED_DIR",
          });
        } else {
          seenExpected.add(relNorm);
        }
      } else {
        unexpected.push({
          relPath: rel,
          type: "unexpected",
          ok: false,
          error: "UNEXPECTED_SPECIAL_FILE_IN_PROTECTED_DIR",
        });
      }
    }
  }
  visit(rootDir, "");
  return unexpected;
}

async function testProtectedTarget(targetPath, opts = {}) {
  const ctx = resolveKnownMetadata(targetPath, opts);
  const absTarget = ctx.absTarget;
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Protected target does not exist: ${absTarget}`);
  }
  const st = fs.statSync(absTarget);
  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!st.isDirectory()) {
    const regEngine = ctx.entry?.engine || null;
    let report;
    if (regEngine === "native-elf" || regEngine === "native-bin") {
      report = testNativeElf({ filePath: absTarget, buf: fs.readFileSync(absTarget), entry: ctx.entry });
    } else if (regEngine === "native-vault") {
      report = testNativeVaultElf({ filePath: absTarget, buf: fs.readFileSync(absTarget), entry: ctx.entry });
    } else if (regEngine === "cook-glb-vs3d" || (!regEngine && absTarget.endsWith(".vs3d"))) {
      report = testVs3dFile({ buf: fs.readFileSync(absTarget), entry: ctx.entry, vault: ctx.vault });
    } else if (regEngine === "vspk3" || regEngine === "vspk3-exec") {
      report = testVspk3File({
        filePath: absTarget,
        fileSha256: ctx.targetSha,
        entry: ctx.entry,
        vault: ctx.vault,
        nativeCliBin,
        preferNative: opts.preferNative,
      });
    } else {
      const peek = readFileHeaderPeek(absTarget, 65536);
      if (
        isRunnableElf64(peek, path.basename(absTarget)) ||
        isNativeBinaryCandidate(peek, path.basename(absTarget)) !== null
      ) {
        report = testNativeVaultElf({ filePath: absTarget, buf: fs.readFileSync(absTarget), entry: ctx.entry });
      } else {
        report = testVspk3File({
          filePath: absTarget,
          fileSha256: ctx.targetSha,
          entry: ctx.entry,
          vault: ctx.vault,
          nativeCliBin,
          preferNative: opts.preferNative,
        });
      }
    }
    return { ok: report.ok, mode: "file", targetPath: absTarget, ...report };
  }

  const manifestPath = path.join(absTarget, "vibeslayer.manifest.json");
  let manifestLst = null;
  try {
    manifestLst = fs.lstatSync(manifestPath);
  } catch {
    manifestLst = null;
  }
  if (!manifestLst) {
    throw new Error(`No vibeslayer.manifest.json found in directory: ${absTarget}`);
  }
  if (manifestLst.isSymbolicLink() || !manifestLst.isFile()) {
    return {
      ok: false,
      mode: "directory",
      targetPath: absTarget,
      manifestSignatureValid: false,
      error: "MANIFEST_SYMLINK_OR_NON_REGULAR",
      testedCount: 0,
      files: [],
    };
  }
  const manifest = loadRegularJsonIfExists(manifestPath);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error(`No vibeslayer.manifest.json found in directory: ${absTarget}`);
  }

  const sigCheck = verifyManifestEd25519(manifest, ctx.vault?.signingPublicKeyPem);
  if (!sigCheck.valid) {
    return {
      ok: false,
      mode: "directory",
      targetPath: absTarget,
      manifestSignatureValid: false,
      error: sigCheck.error,
      testedCount: 0,
      files: [],
    };
  }

  const preloaded = { vault: ctx.vault, keysPath: ctx.keysPath, registry: ctx.registry };
  const fileReports = [];
  const expectedOutRelSet = new Set();
  for (const mf of manifest.files) {
    const mfType = mf?.engine || "unknown";
    let fPath;
    try {
      fPath = resolveContainedPath(absTarget, mf.outRelPath);
    } catch {
      fileReports.push({
        relPath: String(mf?.outRelPath || ""),
        type: mfType,
        ok: false,
        error: "PATH_TRAVERSAL_BLOCKED",
      });
      continue;
    }
    expectedOutRelSet.add(path.relative(absTarget, fPath).replace(/\\/g, "/"));
    if (!fs.existsSync(fPath)) {
      fileReports.push({ relPath: mf.outRelPath, type: mfType, ok: false, error: "MISSING_FILE" });
      continue;
    }
    const fCtx = resolveKnownMetadata(fPath, {
      ...opts,
      keysFile: ctx.keysPath || opts.keysFile,
      preloaded,
    });
    if (mf.engine === "copy-public") {
      const activeVault = fCtx.vault || ctx.vault;
      const activeReg = (fCtx.registry || ctx.registry)?.data;
      const vaultPathSha =
        activeVault?.byPath && Object.hasOwn(activeVault.byPath, fPath)
          ? activeVault.byPath[fPath]
          : null;
      const vaultPathEntry = vaultPathSha ? activeVault?.artifacts?.[vaultPathSha] : null;
      const regPathSha =
        activeReg?.byPath && Object.hasOwn(activeReg.byPath, fPath)
          ? activeReg.byPath[fPath]
          : null;
      const regPathEntry = regPathSha ? activeReg?.artifacts?.[regPathSha] : null;
      const recordedProtected =
        (fCtx.entry && fCtx.entry.engine && fCtx.entry.engine !== "copy-public") ||
        (Boolean(vaultPathSha) && (vaultPathEntry?.engine !== "copy-public" || vaultPathSha !== fCtx.targetSha)) ||
        (Boolean(regPathSha) && (regPathEntry?.engine !== "copy-public" || regPathSha !== fCtx.targetSha));
      if (recordedProtected) {
        fileReports.push({
          relPath: mf.outRelPath,
          type: "copy-public",
          ok: false,
          error: "COPY_PUBLIC_VAULT_CONFLICT",
        });
        continue;
      }
      if (
        typeof mf.outputSha256 !== "string" ||
        !HEX_KEY_64_RE.test(mf.outputSha256) ||
        mf.outputSha256.toLowerCase() !== fCtx.targetSha
      ) {
        fileReports.push({
          relPath: mf.outRelPath,
          type: "copy-public",
          ok: false,
          error: "COPY_PUBLIC_INTEGRITY_MISMATCH",
        });
        continue;
      }
      fileReports.push({ relPath: mf.outRelPath, ok: true, type: "copy-public" });
      continue;
    }
    // Bind every protected file strictly to its signed manifest digest & assetId so swapping
    // one registered artifact for another inside the protected directory fails closed.
    if (
      typeof mf.outputSha256 !== "string" ||
      !HEX_KEY_64_RE.test(mf.outputSha256) ||
      mf.outputSha256.toLowerCase() !== fCtx.targetSha ||
      !fCtx.entry ||
      (mf.assetId && fCtx.entry.assetId !== mf.assetId) ||
      (mf.engine && fCtx.entry.engine !== mf.engine)
    ) {
      fileReports.push({
        relPath: mf.outRelPath,
        type: mf.engine || "vspk3",
        ok: false,
        error: "MANIFEST_ARTIFACT_MISMATCH",
      });
      continue;
    }
    let rep;
    if (mf.engine === "native-elf" || mf.engine === "native-bin") {
      rep = testNativeElf({ filePath: fPath, buf: fs.readFileSync(fPath), entry: fCtx.entry });
    } else if (mf.engine === "native-vault") {
      rep = testNativeVaultElf({ filePath: fPath, buf: fs.readFileSync(fPath), entry: fCtx.entry });
    } else if (mf.engine === "cook-glb-vs3d") {
      rep = testVs3dFile({ buf: fs.readFileSync(fPath), entry: fCtx.entry, vault: fCtx.vault });
    } else {
      rep = testVspk3File({
        filePath: fPath,
        fileSha256: fCtx.targetSha,
        entry: fCtx.entry,
        vault: fCtx.vault,
        nativeCliBin,
        preferNative: opts.preferNative,
      });
    }
    fileReports.push({ relPath: mf.outRelPath, ...rep });
  }

  const unexpectedEntries = scanUnexpectedProtectedDirEntries(absTarget, expectedOutRelSet);
  for (const extra of unexpectedEntries) {
    fileReports.push(extra);
  }

  return {
    ok: fileReports.length > 0 && fileReports.every((r) => r.ok),
    mode: "directory",
    targetPath: absTarget,
    manifestSignatureValid: true,
    testedCount: fileReports.length,
    files: fileReports,
  };
}

module.exports = {
  testProtectedTarget,
  verifyTarget: testProtectedTarget,
};
