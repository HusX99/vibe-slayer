"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SUITE_ROOT = path.resolve(__dirname, "..", "..");
const WORKSPACE_ROOT = path.resolve(SUITE_ROOT, "..");
const NATIVE_CORE_DIR = path.resolve(WORKSPACE_ROOT, "vibeslayer-native-core");
const NATIVE_BIN = path.resolve(
  NATIVE_CORE_DIR,
  process.platform === "win32" ? "bin/vibe-slayer.exe" : "bin/vibe-slayer"
);

const VSPK3_V2_PREFIX_LEN = 64;
const VSPK3_V2_CHUNK_PLAIN = 65536;
const VSPK3_V2_PAD_QUANTUM = 1024;
const VSPK3_V2_TRAILER_LEN = 48;
const VSPK3_V2_INTERMEDIATE_REC = VSPK3_V2_CHUNK_PLAIN + VSPK3_V2_TRAILER_LEN;
const VSPK3_V2_MIN_FINAL_REC = VSPK3_V2_PAD_QUANTUM + VSPK3_V2_TRAILER_LEN;
const VSPK3_V2_MAX_FINAL_REC =
  Math.ceil((4 + VSPK3_V2_CHUNK_PLAIN) / VSPK3_V2_PAD_QUANTUM) * VSPK3_V2_PAD_QUANTUM +
  VSPK3_V2_TRAILER_LEN;

const STREAM_IO_CHUNK_BYTES = 65536;
const HEX_KEY_64_RE = /^[0-9a-fA-F]{64}$/;
const HKDF_SUFFIX_BYTES = 14; // "|AES256GCM|ENC" / "|AES256GCM|CMT"
const NODE_HKDF_MAX_INFO_BYTES = 1024;

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const chunk = Buffer.allocUnsafe(STREAM_IO_CHUNK_BYTES);
  const fd = fs.openSync(filePath, "r");
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function shannonEntropyFromCounts(counts, totalBytes) {
  if (!totalBytes) return 0;
  let h = 0;
  const invN = 1 / totalBytes;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] * invN;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(5));
}

function shannonEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Float64Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  return shannonEntropyFromCounts(counts, buf.length);
}

function fileStatsSha256AndEntropy(filePath) {
  const hash = crypto.createHash("sha256");
  const counts = new Float64Array(256);
  const chunk = Buffer.allocUnsafe(STREAM_IO_CHUNK_BYTES);
  let totalBytes = 0;
  const fd = fs.openSync(filePath, "r");
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      const slice = chunk.subarray(0, bytesRead);
      hash.update(slice);
      for (let i = 0; i < bytesRead; i++) counts[slice[i]]++;
      totalBytes += bytesRead;
    }
  } finally {
    fs.closeSync(fd);
  }
  return {
    bytes: totalBytes,
    sha256: hash.digest("hex"),
    entropyBitsPerByte: shannonEntropyFromCounts(counts, totalBytes),
  };
}

function writeAtomicPrivate(filePath, buf, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.vstmp`
  );
  let fd = -1;
  let renamed = false;
  try {
    fd = fs.openSync(tmp, "wx", mode);
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(tmp, filePath);
    renamed = true;
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmp);
      } catch {}
    }
  }
}

// ==================== WIRE-COMPATIBLE VSPK3 v2 STREAM (AES-256-GCM) ====================
//
// Native delegation vs. zero-binary fallback boundary:
// - File-based vault helpers (`sealVspk3V2File`, `unsealVspk3V2File`, `protectTarget`, `unsealTarget`)
//   prefer the audited Rust `vibe-slayer` binary resolved by `ensureNativeBinary()` (constant ~134 KiB
//   streaming RAM, key passed via `--key-stdin`, zero argv/env exposure).
// - `sealVspk3V2Buffer` and `unsealVspk3V2Buffer` below are the explicit zero-binary pure-JS fallback
//   (and in-memory Buffer API), wire-compatible byte-for-byte with Rust `vs-vault` VSPK3 v2 STREAM.

function assertValidMasterKeyHex(masterKeyHex) {
  if (typeof masterKeyHex !== "string" || !HEX_KEY_64_RE.test(masterKeyHex)) {
    throw new Error("INVALID_MASTER_KEY_HEX: expected 64 hexadecimal characters");
  }
}

function encodeVspk3V2Info(domain, assetId, context) {
  const d = Buffer.from(String(domain || ""), "utf8");
  const a = Buffer.from(String(assetId || ""), "utf8");
  const c = Buffer.from(String(context || ""), "utf8");
  const tag = Buffer.from("VSPK3_V2_STREAM", "ascii");
  const totalLen = tag.length + 12 + d.length + a.length + c.length;
  if (totalLen + HKDF_SUFFIX_BYTES > NODE_HKDF_MAX_INFO_BYTES) {
    throw new Error(
      `HKDF_INFO_TOO_LONG: encoded VSPK3 info + 14B suffix (${totalLen + HKDF_SUFFIX_BYTES}B) exceeds ${NODE_HKDF_MAX_INFO_BYTES}B limit`
    );
  }
  const out = Buffer.alloc(totalLen);
  let p = 0;
  tag.copy(out, p); p += tag.length;
  out.writeUInt32LE(d.length, p); p += 4;
  d.copy(out, p); p += d.length;
  out.writeUInt32LE(a.length, p); p += 4;
  a.copy(out, p); p += a.length;
  out.writeUInt32LE(c.length, p); p += 4;
  c.copy(out, p);
  return out;
}

function deriveVspk3V2Subkeys(masterKey32, salt32, info) {
  const algTag = Buffer.from("|AES256GCM", "ascii");
  const encInfo = Buffer.concat([info, algTag, Buffer.from("|ENC", "ascii")]);
  const cmtInfo = Buffer.concat([info, algTag, Buffer.from("|CMT", "ascii")]);
  const encKey = Buffer.from(crypto.hkdfSync("sha256", masterKey32, salt32, encInfo, 32));
  const cmtKey = Buffer.from(crypto.hkdfSync("sha256", masterKey32, salt32, cmtInfo, 32));
  const hdrCmt = crypto
    .createHmac("sha256", cmtKey)
    .update(Buffer.from("VSPK3_V2_HDR|", "ascii"))
    .update(salt32)
    .update(algTag)
    .update(info)
    .digest();
  return { encKey, cmtKey, hdrCmt };
}

function vspk3V2Nonce(chunkIndex, isFinal) {
  const nonce = Buffer.alloc(12);
  if (isFinal) nonce[3] = 1;
  nonce.writeBigUInt64BE(BigInt(chunkIndex), 4);
  return nonce;
}

function vspk3V2Aad(salt32, hdrCmt32, chunkIndex, isFinal, info) {
  const meta = Buffer.alloc(9);
  meta.writeBigUInt64BE(BigInt(chunkIndex), 0);
  meta[8] = isFinal ? 1 : 0;
  return Buffer.concat([salt32, hdrCmt32, meta, info]);
}

function vspk3V2CtxCommitment(cmtKey32, salt32, nonce12, info, chunkIndex, isFinal, tag16) {
  const idxBe = Buffer.alloc(8);
  idxBe.writeBigUInt64BE(BigInt(chunkIndex), 0);
  return crypto
    .createHmac("sha256", cmtKey32)
    .update(Buffer.from("VSPK3_V2_CTX|", "ascii"))
    .update(salt32)
    .update(nonce12)
    .update(idxBe)
    .update(Buffer.from([isFinal ? 1 : 0]))
    .update(info)
    .update(tag16)
    .digest();
}

/**
 * Explicit zero-binary pure-JS fallback (and in-memory Buffer API) for VSPK3 v2 STREAM (AES-256-GCM).
 * Wire-compatible byte-for-byte with Rust `vibe-slayer vault seal --cipher aes-gcm`.
 * For file-to-file sealing, prefer `sealVspk3V2File` which delegates to `ensureNativeBinary()` when available.
 */
function sealVspk3V2Buffer(masterKeyHex, domain, assetId, context, plainBuf) {
  assertValidMasterKeyHex(masterKeyHex);
  const plain = Buffer.isBuffer(plainBuf) ? plainBuf : Buffer.from(plainBuf);
  const info = encodeVspk3V2Info(domain, assetId, context);
  const masterKey = Buffer.from(masterKeyHex, "hex");
  const salt = crypto.randomBytes(32);
  const { encKey, cmtKey, hdrCmt } = deriveVspk3V2Subkeys(masterKey, salt, info);

  try {
    const parts = [salt, hdrCmt];
    let offset = 0;
    let chunkIndex = 0;

    while (plain.length - offset > VSPK3_V2_CHUNK_PLAIN) {
      const slice = plain.subarray(offset, offset + VSPK3_V2_CHUNK_PLAIN);
      const nonce = vspk3V2Nonce(chunkIndex, false);
      const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, false, info);
      const cipher = crypto.createCipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
      cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(slice), cipher.final()]);
      const tag = cipher.getAuthTag();
      const ctxCmt = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, false, tag);
      parts.push(ct, tag, ctxCmt);
      offset += VSPK3_V2_CHUNK_PLAIN;
      chunkIndex += 1;
    }

    const rem = plain.subarray(offset);
    const paddedLen =
      Math.ceil((4 + rem.length) / VSPK3_V2_PAD_QUANTUM) * VSPK3_V2_PAD_QUANTUM;
    const finalPlain = Buffer.alloc(paddedLen);
    finalPlain.writeUInt32LE(rem.length, 0);
    rem.copy(finalPlain, 4);

    const nonce = vspk3V2Nonce(chunkIndex, true);
    const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, true, info);
    const cipher = crypto.createCipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(finalPlain), cipher.final()]);
    finalPlain.fill(0);
    const tag = cipher.getAuthTag();
    const ctxCmt = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, true, tag);
    parts.push(ct, tag, ctxCmt);

    return Buffer.concat(parts);
  } finally {
    masterKey.fill(0);
    encKey.fill(0);
    cmtKey.fill(0);
  }
}

/**
 * Explicit zero-binary pure-JS fallback (and in-memory Buffer API) for VSPK3 v2 STREAM (AES-256-GCM).
 * Wire-compatible byte-for-byte with Rust `vibe-slayer vault unseal --cipher aes-gcm`.
 * For file-to-file unsealing, prefer `unsealVspk3V2File` which delegates to `ensureNativeBinary()` when available.
 */
function unsealVspk3V2Buffer(masterKeyHex, domain, assetId, context, sealedBuf) {
  assertValidMasterKeyHex(masterKeyHex);
  const info = encodeVspk3V2Info(domain, assetId, context);
  const sealed = Buffer.isBuffer(sealedBuf)
    ? sealedBuf
    : sealedBuf instanceof Uint8Array
      ? Buffer.from(sealedBuf)
      : null;
  if (!sealed || sealed.length < VSPK3_V2_PREFIX_LEN + VSPK3_V2_MIN_FINAL_REC) {
    throw new Error("VAULT_AUTH_FAILED");
  }
  sealedBuf = sealed;
  const masterKey = Buffer.from(masterKeyHex, "hex");
  const salt = sealedBuf.subarray(0, 32);
  const hdrCmt = sealedBuf.subarray(32, 64);
  const { encKey, cmtKey, hdrCmt: expectedHdr } = deriveVspk3V2Subkeys(masterKey, salt, info);
  const chunks = [];

  try {
    if (!crypto.timingSafeEqual(hdrCmt, expectedHdr)) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    let pos = VSPK3_V2_PREFIX_LEN;
    let chunkIndex = 0;

    while (true) {
      const remBytes = sealedBuf.length - pos;
      if (remBytes < VSPK3_V2_MIN_FINAL_REC) {
        throw new Error("VAULT_AUTH_FAILED");
      }
      const isFinal = remBytes <= VSPK3_V2_MAX_FINAL_REC;
      if (!isFinal) {
        if (remBytes < VSPK3_V2_INTERMEDIATE_REC + VSPK3_V2_MIN_FINAL_REC) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const ct = sealedBuf.subarray(pos, pos + VSPK3_V2_CHUNK_PLAIN);
        const tag = sealedBuf.subarray(pos + VSPK3_V2_CHUNK_PLAIN, pos + VSPK3_V2_CHUNK_PLAIN + 16);
        const ctxCmt = sealedBuf.subarray(pos + VSPK3_V2_CHUNK_PLAIN + 16, pos + VSPK3_V2_INTERMEDIATE_REC);
        const nonce = vspk3V2Nonce(chunkIndex, false);
        const expCtx = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, false, tag);
        if (!crypto.timingSafeEqual(ctxCmt, expCtx)) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, false, info);
        const dec = crypto.createDecipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
        dec.setAAD(aad);
        dec.setAuthTag(tag);
        chunks.push(Buffer.concat([dec.update(ct), dec.final()]));
        pos += VSPK3_V2_INTERMEDIATE_REC;
        chunkIndex += 1;
      } else {
        const ctLen = remBytes - VSPK3_V2_TRAILER_LEN;
        if (ctLen < VSPK3_V2_PAD_QUANTUM || ctLen % VSPK3_V2_PAD_QUANTUM !== 0) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const ct = sealedBuf.subarray(pos, pos + ctLen);
        const tag = sealedBuf.subarray(pos + ctLen, pos + ctLen + 16);
        const ctxCmt = sealedBuf.subarray(pos + ctLen + 16, pos + remBytes);
        const nonce = vspk3V2Nonce(chunkIndex, true);
        const expCtx = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, true, tag);
        if (!crypto.timingSafeEqual(ctxCmt, expCtx)) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, true, info);
        const dec = crypto.createDecipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
        dec.setAAD(aad);
        dec.setAuthTag(tag);
        const plainPadded = Buffer.concat([dec.update(ct), dec.final()]);
        const remPlainLen = plainPadded.readUInt32LE(0);
        if (remPlainLen > VSPK3_V2_CHUNK_PLAIN || 4 + remPlainLen > plainPadded.length) {
          plainPadded.fill(0);
          throw new Error("VAULT_AUTH_FAILED");
        }
        let padOr = 0;
        for (let i = 4 + remPlainLen; i < plainPadded.length; i++) {
          padOr |= plainPadded[i];
        }
        if (padOr !== 0) {
          plainPadded.fill(0);
          throw new Error("VAULT_AUTH_FAILED");
        }
        chunks.push(Buffer.from(plainPadded.subarray(4, 4 + remPlainLen)));
        plainPadded.fill(0);
        break;
      }
    }
    const assembled = Buffer.concat(chunks);
    for (const ch of chunks) ch.fill(0);
    chunks.length = 0;
    return assembled;
  } catch {
    throw new Error("VAULT_AUTH_FAILED");
  } finally {
    for (const ch of chunks) ch.fill(0);
    chunks.length = 0;
    masterKey.fill(0);
    encKey.fill(0);
    cmtKey.fill(0);
  }
}

// ==================== NATIVE BINARY RESOLUTION & STREAM DELEGATION ====================

function isExecutableRegularFile(candidatePath, platform = process.platform) {
  if (typeof candidatePath !== "string" || candidatePath.length === 0 || candidatePath.includes("\0")) {
    return false;
  }
  try {
    const st = fs.statSync(candidatePath);
    if (!st.isFile()) return false;
    if (platform !== "win32") {
      fs.accessSync(candidatePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function getEnvVar(env, name, platform) {
  if (!env || typeof env !== "object") return undefined;
  if (platform !== "win32") return env[name];
  const target = name.toLowerCase();
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === target) return env[key];
  }
  return undefined;
}

function findBinaryOnPath(binName, env, platform) {
  const rawPath = getEnvVar(env, "PATH", platform);
  if (typeof rawPath !== "string" || rawPath.length === 0) return null;

  const delimiter = platform === "win32" ? ";" : ":";
  const isAbsoluteDir =
    platform === "win32"
      ? (dir) => path.win32.isAbsolute(dir)
      : (dir) => path.posix.isAbsolute(dir);
  // On Windows, restrict PATH candidates strictly to directly spawnable PE `.exe` binaries
  // (never `.bat`/`.cmd`/`.vbs`), checking `.EXE` only on non-Windows hosts to avoid double-stat on NTFS.
  const candidateNames =
    platform === "win32"
      ? process.platform === "win32"
        ? [`${binName}.exe`]
        : [`${binName}.exe`, `${binName}.EXE`]
      : [binName];

  for (const rawEntry of rawPath.split(delimiter)) {
    const dir = platform === "win32" ? rawEntry.trim().replace(/^"(.*)"$/, "$1") : rawEntry;
    if (!dir || !isAbsoluteDir(dir)) continue;
    for (const name of candidateNames) {
      const fullPath = path.join(dir, name);
      if (isExecutableRegularFile(fullPath, platform)) {
        return fullPath;
      }
    }
  }
  return null;
}

function ensureNativeBinary(opts = {}) {
  const { env = process.env, platform = process.platform, candidates } = opts || {};
  const exe = platform === "win32" ? "vibe-slayer.exe" : "vibe-slayer";

  const rawEnvBin = getEnvVar(env, "VIBESLAYER_BIN", platform);
  const envBin = typeof rawEnvBin === "string" ? rawEnvBin.trim() : "";
  if (envBin.length > 0) {
    if (envBin.includes("\0")) return null;
    const resolvedEnvBin = path.resolve(envBin);
    return isExecutableRegularFile(resolvedEnvBin, platform) ? resolvedEnvBin : null;
  }

  const repoCandidates = Array.isArray(candidates)
    ? candidates
    : [
        path.resolve(NATIVE_CORE_DIR, "bin", exe),
        path.resolve(WORKSPACE_ROOT, "target/release", exe),
      ];
  for (const candidate of repoCandidates) {
    if (isExecutableRegularFile(candidate, platform)) return candidate;
  }

  return findBinaryOnPath("vibe-slayer", env, platform);
}

function buildNativeCliEnv(baseEnv) {
  const clean = { ...(baseEnv || process.env) };
  for (const k of Object.keys(clean)) {
    if (k.toUpperCase() === "VIBESLAYER_KEY") {
      delete clean[k];
    }
  }
  return clean;
}

function tryParseJsonOk(stdout) {
  if (typeof stdout !== "string" || stdout.trim().length === 0) return false;
  try {
    const parsed = JSON.parse(stdout.trim());
    return Boolean(parsed && parsed.ok === true);
  } catch {
    return false;
  }
}

/**
 * Seal a file into VSPK3 v2 STREAM (AES-256-GCM), preferring the native `vibe-slayer` binary
 * resolved via `ensureNativeBinary()` (key piped via `--key-stdin`, constant streaming RAM)
 * and falling back explicitly to pure-JS `sealVspk3V2Buffer` when no native binary is available.
 */
function sealVspk3V2File(masterKeyHex, domain, assetId, context, inPath, outPath, opts = {}) {
  assertValidMasterKeyHex(masterKeyHex);
  encodeVspk3V2Info(domain, assetId, context);
  const absIn = path.resolve(inPath);
  const absOut = path.resolve(outPath);
  const hasPlainSnapshot = Buffer.isBuffer(opts.plainBuf);
  if (!hasPlainSnapshot && !fs.existsSync(absIn)) {
    throw new Error(`Input path does not exist: ${absIn}`);
  }
  fs.mkdirSync(path.dirname(absOut), { recursive: true });

  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!nativeCliBin && opts.requireNative) {
    throw new Error("NATIVE_VAULT_SEAL_FAILED: native vibe-slayer binary not found");
  }

  if (nativeCliBin) {
    let snapshotPath = null;
    try {
      let cliInPath = absIn;
      if (hasPlainSnapshot) {
        snapshotPath = path.join(
          os.tmpdir(),
          `.vs-seal-snap-${process.pid}-${crypto.randomBytes(6).toString("hex")}.bin`
        );
        writeAtomicPrivate(snapshotPath, opts.plainBuf, 0o600);
        cliInPath = snapshotPath;
      }
      const res = spawnSync(
        nativeCliBin,
        [
          "--json",
          "--no-anim",
          "vault",
          "seal",
          `--in=${cliInPath}`,
          `--out=${absOut}`,
          "--key-stdin",
          `--domain=${String(domain || "")}`,
          `--asset-id=${String(assetId || "")}`,
          `--context=${String(context || "")}`,
          "--cipher=aes-gcm",
        ],
        {
          input: `${masterKeyHex}\n`,
          encoding: "utf8",
          env: buildNativeCliEnv(opts.env),
          maxBuffer: 4 * 1024 * 1024,
        }
      );
      if (!res.error && res.status === 0 && tryParseJsonOk(res.stdout) && fs.existsSync(absOut)) {
        return { backend: "native-cli", binaryPath: nativeCliBin, outputPath: absOut };
      }
      if (res.error?.code !== "ENOENT" || opts.requireNative) {
        throw new Error(
          `NATIVE_VAULT_SEAL_FAILED: ${(res.stderr || res.error?.message || `exit ${res.status ?? res.signal}`).trim()}`
        );
      }
    } finally {
      if (snapshotPath) {
        try {
          fs.unlinkSync(snapshotPath);
        } catch {}
      }
    }
  }

  const plainBuf = hasPlainSnapshot ? opts.plainBuf : fs.readFileSync(absIn);
  const sealed = sealVspk3V2Buffer(masterKeyHex, domain, assetId, context, plainBuf);
  writeAtomicPrivate(absOut, sealed, 0o600);
  return { backend: "js-fallback", binaryPath: null, outputPath: absOut };
}

/**
 * Unseal a VSPK3 v2 STREAM (AES-256-GCM) file, preferring the native `vibe-slayer` binary
 * resolved via `ensureNativeBinary()` (key piped via `--key-stdin`, atomic 0600 temp staging)
 * and falling back explicitly to pure-JS `unsealVspk3V2Buffer` when no native binary is available.
 */
function unsealVspk3V2File(masterKeyHex, domain, assetId, context, inPath, outPath, opts = {}) {
  assertValidMasterKeyHex(masterKeyHex);
  encodeVspk3V2Info(domain, assetId, context);
  const absIn = path.resolve(inPath);
  const absOut = path.resolve(outPath);
  if (!fs.existsSync(absIn)) {
    throw new Error(`Protected target does not exist: ${absIn}`);
  }
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  const outMode = opts.mode ?? 0o600;

  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!nativeCliBin && opts.requireNative) {
    throw new Error("NATIVE_VAULT_UNSEAL_FAILED: native vibe-slayer binary not found");
  }

  if (nativeCliBin) {
    const res = spawnSync(
      nativeCliBin,
      [
        "--json",
        "--no-anim",
        "vault",
        "unseal",
        `--in=${absIn}`,
        `--out=${absOut}`,
        "--key-stdin",
        `--domain=${String(domain || "")}`,
        `--asset-id=${String(assetId || "")}`,
        `--context=${String(context || "")}`,
        "--cipher=aes-gcm",
      ],
      {
        input: `${masterKeyHex}\n`,
        encoding: "utf8",
        env: buildNativeCliEnv(opts.env),
        maxBuffer: 4 * 1024 * 1024,
      }
    );
    if (!res.error && res.status === 0 && tryParseJsonOk(res.stdout) && fs.existsSync(absOut)) {
      if (process.platform !== "win32" && outMode !== 0o600) {
        fs.chmodSync(absOut, outMode);
      }
      return { backend: "native-cli", binaryPath: nativeCliBin, outputPath: absOut };
    }
    if (!res.error && res.status === 3) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    if (res.error?.code !== "ENOENT" || opts.requireNative) {
      throw new Error(
        `NATIVE_VAULT_UNSEAL_FAILED: ${(res.stderr || res.error?.message || `exit ${res.status ?? res.signal}`).trim()}`
      );
    }
  }

  const sealed = fs.readFileSync(absIn);
  const plain = unsealVspk3V2Buffer(masterKeyHex, domain, assetId, context, sealed);
  try {
    writeAtomicPrivate(absOut, plain, outMode);
  } finally {
    plain.fill(0);
  }
  return { backend: "js-fallback", binaryPath: null, outputPath: absOut };
}

module.exports = {
  SUITE_ROOT,
  WORKSPACE_ROOT,
  NATIVE_CORE_DIR,
  NATIVE_BIN,
  HEX_KEY_64_RE,
  sha256Buf,
  sha256File,
  shannonEntropy,
  fileStatsSha256AndEntropy,
  writeAtomicPrivate,
  sealVspk3V2Buffer,
  unsealVspk3V2Buffer,
  ensureNativeBinary,
  sealVspk3V2File,
  unsealVspk3V2File,
};
