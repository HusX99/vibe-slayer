"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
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

function assertRegularFileNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`NOT_A_REGULAR_FILE: ${filePath}`);
  }
  return lst;
}

function openRegularFileNoFollow(filePath) {
  const lst = assertRegularFileNoFollow(filePath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (lst.ino !== 0 && (st.dev !== lst.dev || st.ino !== lst.ino))) {
      throw new Error(`NOT_A_REGULAR_FILE: ${filePath}`);
    }
    return fd;
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {}
    throw err;
  }
}

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256AndBytesFile(filePath) {
  const hash = crypto.createHash("sha256");
  const chunk = Buffer.allocUnsafe(STREAM_IO_CHUNK_BYTES);
  let totalBytes = 0;
  const fd = openRegularFileNoFollow(filePath);
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, bytesRead));
      totalBytes += bytesRead;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { sha256: hash.digest("hex"), bytes: totalBytes };
}

function sha256File(filePath) {
  return sha256AndBytesFile(filePath).sha256;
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
  const fd = openRegularFileNoFollow(filePath);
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
  let encKey = null;
  let cmtKey = null;

  try {
    const salt = crypto.randomBytes(32);
    const derived = deriveVspk3V2Subkeys(masterKey, salt, info);
    encKey = derived.encKey;
    cmtKey = derived.cmtKey;
    const hdrCmt = derived.hdrCmt;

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
    let ct;
    let tag;
    let nonce;
    try {
      finalPlain.writeUInt32LE(rem.length, 0);
      rem.copy(finalPlain, 4);

      nonce = vspk3V2Nonce(chunkIndex, true);
      const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, true, info);
      const cipher = crypto.createCipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
      cipher.setAAD(aad);
      ct = Buffer.concat([cipher.update(finalPlain), cipher.final()]);
      tag = cipher.getAuthTag();
    } finally {
      finalPlain.fill(0);
    }
    const ctxCmt = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, true, tag);
    parts.push(ct, tag, ctxCmt);

    return Buffer.concat(parts);
  } finally {
    masterKey.fill(0);
    if (encKey) encKey.fill(0);
    if (cmtKey) cmtKey.fill(0);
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
  let encKey = null;
  let cmtKey = null;
  const chunks = [];

  try {
    const salt = sealedBuf.subarray(0, 32);
    const hdrCmt = sealedBuf.subarray(32, 64);
    const derived = deriveVspk3V2Subkeys(masterKey, salt, info);
    encKey = derived.encKey;
    cmtKey = derived.cmtKey;
    const expectedHdr = derived.hdrCmt;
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
    if (encKey) encKey.fill(0);
    if (cmtKey) cmtKey.fill(0);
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

const MAGIC_SIGNATURES = [
  Buffer.from("\x00asm", "binary"),
  Buffer.from("glTF", "ascii"),
  Buffer.from("PRIVATE KEY-----", "ascii"),
  Buffer.from("VSPK1", "ascii"),
  Buffer.from("VSPK2", "ascii"),
];
const MAX_MAGIC_OVERLAP = 16;

function readFileHeaderPeek(filePath, maxBytes = STREAM_IO_CHUNK_BYTES) {
  const fd = openRegularFileNoFollow(filePath);
  try {
    const st = fs.fstatSync(fd);
    const want = Math.min(st.size, maxBytes);
    if (want <= 0) return Buffer.alloc(0);
    const buf = Buffer.allocUnsafe(want);
    let offset = 0;
    while (offset < want) {
      const n = fs.readSync(fd, buf, offset, want - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return offset === want ? buf : buf.subarray(0, offset);
  } finally {
    fs.closeSync(fd);
  }
}

function fileStatsAndMagicScan(filePath, { computeSha256 = false } = {}) {
  const hash = computeSha256 ? crypto.createHash("sha256") : null;
  const counts = new Float64Array(256);
  const scanBuf = Buffer.allocUnsafe(MAX_MAGIC_OVERLAP + STREAM_IO_CHUNK_BYTES);
  let totalBytes = 0;
  let hasPlaintextMagic = false;
  let tailLen = 0;
  const fd = openRegularFileNoFollow(filePath);
  try {
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, scanBuf, tailLen, STREAM_IO_CHUNK_BYTES, null)) > 0) {
      const end = tailLen + bytesRead;
      const slice = scanBuf.subarray(tailLen, end);
      if (hash) hash.update(slice);
      for (let i = 0; i < bytesRead; i++) counts[slice[i]]++;
      if (!hasPlaintextMagic) {
        const windowBuf = scanBuf.subarray(0, end);
        for (const sig of MAGIC_SIGNATURES) {
          if (windowBuf.includes(sig)) {
            hasPlaintextMagic = true;
            break;
          }
        }
        if (!hasPlaintextMagic) {
          const keep = Math.min(MAX_MAGIC_OVERLAP, end);
          scanBuf.copyWithin(0, end - keep, end);
          tailLen = keep;
        } else {
          tailLen = 0;
        }
      }
      totalBytes += bytesRead;
    }
  } finally {
    fs.closeSync(fd);
  }
  return {
    bytes: totalBytes,
    sha256: hash ? hash.digest("hex") : null,
    entropyBitsPerByte: shannonEntropyFromCounts(counts, totalBytes),
    noPlaintextMagic: !hasPlaintextMagic,
  };
}

function copyFileAtomicWithStats(
  srcPath,
  destPath,
  { mode = 0o644, expectedSha256 = null, onChunk = null, onFinish = null } = {}
) {
  const enforceSha = expectedSha256 !== null && expectedSha256 !== undefined;
  if (enforceSha && (typeof expectedSha256 !== "string" || !HEX_KEY_64_RE.test(expectedSha256))) {
    throw new Error(`COPY_PUBLIC_INTEGRITY_MISMATCH: invalid expected SHA-256 for ${srcPath}`);
  }
  const absDest = path.resolve(destPath);
  const dir = path.dirname(absDest);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(absDest)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.vstmp`
  );
  const hash = crypto.createHash("sha256");
  const counts = new Float64Array(256);
  const chunk = Buffer.allocUnsafe(STREAM_IO_CHUNK_BYTES);
  let totalBytes = 0;
  let inFd = -1;
  let outFd = -1;
  let renamed = false;
  try {
    inFd = openRegularFileNoFollow(srcPath);
    outFd = fs.openSync(tmp, "wx", 0o600);
    let bytesRead;
    while ((bytesRead = fs.readSync(inFd, chunk, 0, chunk.length, null)) > 0) {
      const slice = chunk.subarray(0, bytesRead);
      if (typeof onChunk === "function") {
        onChunk(slice);
      }
      hash.update(slice);
      for (let i = 0; i < bytesRead; i++) counts[slice[i]]++;
      let written = 0;
      while (written < bytesRead) {
        written += fs.writeSync(outFd, slice, written, bytesRead - written);
      }
      totalBytes += bytesRead;
    }
    if (typeof onFinish === "function") {
      onFinish();
    }
    const sha256 = hash.digest("hex");
    if (enforceSha && sha256 !== expectedSha256.toLowerCase()) {
      throw new Error(`COPY_PUBLIC_INTEGRITY_MISMATCH: SHA-256 mismatch for ${srcPath} -> ${absDest}`);
    }
    fs.fsyncSync(outFd);
    if (process.platform !== "win32" && mode !== 0o600) {
      fs.fchmodSync(outFd, mode);
    }
    fs.closeSync(outFd);
    outFd = -1;
    fs.renameSync(tmp, absDest);
    renamed = true;
    return {
      bytes: totalBytes,
      sha256,
      entropyBitsPerByte: shannonEntropyFromCounts(counts, totalBytes),
    };
  } finally {
    if (inFd !== -1) {
      try {
        fs.closeSync(inFd);
      } catch {}
    }
    if (outFd !== -1) {
      try {
        fs.closeSync(outFd);
      } catch {}
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmp);
      } catch {}
    }
  }
}

function writeAllSync(fd, buf) {
  let written = 0;
  while (written < buf.length) {
    written += fs.writeSync(fd, buf, written, buf.length - written);
  }
}

function readExactSync(fd, buf, targetLen) {
  let got = 0;
  while (got < targetLen) {
    const n = fs.readSync(fd, buf, got, targetLen - got, null);
    if (n <= 0) break;
    got += n;
  }
  return got;
}

function sealVspk3V2StreamFile(masterKeyHex, domain, assetId, context, absIn, absOut) {
  assertValidMasterKeyHex(masterKeyHex);
  const info = encodeVspk3V2Info(domain, assetId, context);
  const masterKey = Buffer.from(masterKeyHex, "hex");
  let encKey = null;
  let cmtKey = null;

  const dir = path.dirname(absOut);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(absOut)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.vstmp`
  );
  let inFd = -1;
  let outFd = -1;
  let renamed = false;
  const curBuf = Buffer.allocUnsafe(VSPK3_V2_CHUNK_PLAIN);
  const nextBuf = Buffer.allocUnsafe(VSPK3_V2_CHUNK_PLAIN);

  try {
    const salt = crypto.randomBytes(32);
    const derived = deriveVspk3V2Subkeys(masterKey, salt, info);
    encKey = derived.encKey;
    cmtKey = derived.cmtKey;
    const hdrCmt = derived.hdrCmt;

    inFd = openRegularFileNoFollow(absIn);
    outFd = fs.openSync(tmp, "wx", 0o600);
    writeAllSync(outFd, salt);
    writeAllSync(outFd, hdrCmt);

    const plainHash = crypto.createHash("sha256");
    let plainBytes = 0;
    let chunkIndex = 0;
    let curLen = readExactSync(inFd, curBuf, VSPK3_V2_CHUNK_PLAIN);
    let active = curBuf;
    let lookahead = nextBuf;

    while (true) {
      let nextLen = 0;
      if (curLen === VSPK3_V2_CHUNK_PLAIN) {
        nextLen = readExactSync(inFd, lookahead, VSPK3_V2_CHUNK_PLAIN);
      }
      if (nextLen > 0) {
        // Strictly more bytes follow -> emit intermediate full 64 KiB chunk
        const slice = active.subarray(0, curLen);
        plainHash.update(slice);
        plainBytes += curLen;
        const nonce = vspk3V2Nonce(chunkIndex, false);
        const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, false, info);
        const cipher = crypto.createCipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
        cipher.setAAD(aad);
        const ct = Buffer.concat([cipher.update(slice), cipher.final()]);
        const tag = cipher.getAuthTag();
        const ctxCmt = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, false, tag);
        writeAllSync(outFd, ct);
        writeAllSync(outFd, tag);
        writeAllSync(outFd, ctxCmt);
        chunkIndex += 1;
        const swap = active;
        active = lookahead;
        lookahead = swap;
        curLen = nextLen;
      } else {
        // Final chunk (0..=65536 plaintext bytes)
        const rem = active.subarray(0, curLen);
        if (curLen > 0) {
          plainHash.update(rem);
          plainBytes += curLen;
        }
        const paddedLen =
          Math.ceil((4 + curLen) / VSPK3_V2_PAD_QUANTUM) * VSPK3_V2_PAD_QUANTUM;
        const finalPlain = Buffer.alloc(paddedLen);
        let ct;
        let tag;
        let nonce;
        try {
          finalPlain.writeUInt32LE(curLen, 0);
          rem.copy(finalPlain, 4);
          nonce = vspk3V2Nonce(chunkIndex, true);
          const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, true, info);
          const cipher = crypto.createCipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
          cipher.setAAD(aad);
          ct = Buffer.concat([cipher.update(finalPlain), cipher.final()]);
          tag = cipher.getAuthTag();
        } finally {
          finalPlain.fill(0);
        }
        const ctxCmt = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, true, tag);
        writeAllSync(outFd, ct);
        writeAllSync(outFd, tag);
        writeAllSync(outFd, ctxCmt);
        break;
      }
    }

    fs.fsyncSync(outFd);
    fs.closeSync(outFd);
    outFd = -1;
    fs.renameSync(tmp, absOut);
    renamed = true;
    return { plainSha256: plainHash.digest("hex"), plainBytes };
  } finally {
    curBuf.fill(0);
    nextBuf.fill(0);
    masterKey.fill(0);
    if (encKey) encKey.fill(0);
    if (cmtKey) cmtKey.fill(0);
    if (inFd !== -1) {
      try {
        fs.closeSync(inFd);
      } catch {}
    }
    if (outFd !== -1) {
      try {
        fs.closeSync(outFd);
      } catch {}
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmp);
      } catch {}
    }
  }
}

function streamAuthenticateVspk3V2File(masterKeyHex, domain, assetId, context, absIn, onPlainChunk) {
  assertValidMasterKeyHex(masterKeyHex);
  const info = encodeVspk3V2Info(domain, assetId, context);
  const masterKey = Buffer.from(masterKeyHex, "hex");
  let encKey = null;
  let cmtKey = null;
  let inFd = -1;
  let callbackErr = null;
  const recBuf = Buffer.allocUnsafe(VSPK3_V2_MAX_FINAL_REC);

  try {
    inFd = openRegularFileNoFollow(absIn);
    const st = fs.fstatSync(inFd, { bigint: true });
    if (!st.isFile()) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    const fileSize = st.size;
    if (fileSize < BigInt(VSPK3_V2_PREFIX_LEN + VSPK3_V2_MIN_FINAL_REC)) {
      throw new Error("VAULT_AUTH_FAILED");
    }

    const prefix = Buffer.allocUnsafe(VSPK3_V2_PREFIX_LEN);
    if (readExactSync(inFd, prefix, VSPK3_V2_PREFIX_LEN) !== VSPK3_V2_PREFIX_LEN) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    const salt = prefix.subarray(0, 32);
    const hdrCmt = prefix.subarray(32, 64);
    const derived = deriveVspk3V2Subkeys(masterKey, salt, info);
    encKey = derived.encKey;
    cmtKey = derived.cmtKey;
    if (!crypto.timingSafeEqual(hdrCmt, derived.hdrCmt)) {
      throw new Error("VAULT_AUTH_FAILED");
    }

    let pos = BigInt(VSPK3_V2_PREFIX_LEN);
    let chunkIndex = 0;
    let plainBytes = 0n;

    while (true) {
      const remBytes = fileSize - pos;
      if (remBytes < BigInt(VSPK3_V2_MIN_FINAL_REC)) {
        throw new Error("VAULT_AUTH_FAILED");
      }
      const isFinal = remBytes <= BigInt(VSPK3_V2_MAX_FINAL_REC);
      if (!isFinal) {
        if (remBytes < BigInt(VSPK3_V2_INTERMEDIATE_REC + VSPK3_V2_MIN_FINAL_REC)) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        if (readExactSync(inFd, recBuf, VSPK3_V2_INTERMEDIATE_REC) !== VSPK3_V2_INTERMEDIATE_REC) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const ct = recBuf.subarray(0, VSPK3_V2_CHUNK_PLAIN);
        const tag = recBuf.subarray(VSPK3_V2_CHUNK_PLAIN, VSPK3_V2_CHUNK_PLAIN + 16);
        const ctxCmt = recBuf.subarray(VSPK3_V2_CHUNK_PLAIN + 16, VSPK3_V2_INTERMEDIATE_REC);
        const nonce = vspk3V2Nonce(chunkIndex, false);
        const expCtx = vspk3V2CtxCommitment(cmtKey, salt, nonce, info, chunkIndex, false, tag);
        if (!crypto.timingSafeEqual(ctxCmt, expCtx)) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const aad = vspk3V2Aad(salt, hdrCmt, chunkIndex, false, info);
        const dec = crypto.createDecipheriv("aes-256-gcm", encKey, nonce, { authTagLength: 16 });
        dec.setAAD(aad);
        dec.setAuthTag(tag);
        const plain = Buffer.concat([dec.update(ct), dec.final()]);
        try {
          try {
            onPlainChunk(plain);
          } catch (cbErr) {
            callbackErr = cbErr;
            throw cbErr;
          }
        } finally {
          plain.fill(0);
        }
        pos += BigInt(VSPK3_V2_INTERMEDIATE_REC);
        plainBytes += BigInt(VSPK3_V2_CHUNK_PLAIN);
        chunkIndex += 1;
      } else {
        const remNum = Number(remBytes);
        const ctLen = remNum - VSPK3_V2_TRAILER_LEN;
        if (ctLen < VSPK3_V2_PAD_QUANTUM || ctLen % VSPK3_V2_PAD_QUANTUM !== 0) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        if (readExactSync(inFd, recBuf, remNum) !== remNum) {
          throw new Error("VAULT_AUTH_FAILED");
        }
        const ct = recBuf.subarray(0, ctLen);
        const tag = recBuf.subarray(ctLen, ctLen + 16);
        const ctxCmt = recBuf.subarray(ctLen + 16, remNum);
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
        try {
          const remPlainLen = plainPadded.readUInt32LE(0);
          if (remPlainLen > VSPK3_V2_CHUNK_PLAIN || 4 + remPlainLen > plainPadded.length) {
            throw new Error("VAULT_AUTH_FAILED");
          }
          let padOr = 0;
          for (let i = 4 + remPlainLen; i < plainPadded.length; i++) {
            padOr |= plainPadded[i];
          }
          if (padOr !== 0) {
            throw new Error("VAULT_AUTH_FAILED");
          }
          try {
            onPlainChunk(plainPadded.subarray(4, 4 + remPlainLen));
          } catch (cbErr) {
            callbackErr = cbErr;
            throw cbErr;
          }
          plainBytes += BigInt(remPlainLen);
          chunkIndex += 1;
        } finally {
          plainPadded.fill(0);
        }
        break;
      }
    }

    // Confirm EOF (no concurrent trailing append)
    const extra = Buffer.allocUnsafe(1);
    if (fs.readSync(inFd, extra, 0, 1, null) !== 0) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    return { chunkCount: chunkIndex, plainBytes: Number(plainBytes) };
  } catch (err) {
    if (callbackErr) throw callbackErr;
    throw new Error("VAULT_AUTH_FAILED");
  } finally {
    recBuf.fill(0);
    masterKey.fill(0);
    if (encKey) encKey.fill(0);
    if (cmtKey) cmtKey.fill(0);
    if (inFd !== -1) {
      try {
        fs.closeSync(inFd);
      } catch {}
    }
  }
}

function unsealVspk3V2StreamFile(masterKeyHex, domain, assetId, context, absIn, absOut, outMode = 0o600) {
  const dir = path.dirname(absOut);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(absOut)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.vstmp`
  );
  let outFd = -1;
  let renamed = false;
  try {
    outFd = fs.openSync(tmp, "wx", 0o600);
    const meta = streamAuthenticateVspk3V2File(masterKeyHex, domain, assetId, context, absIn, (plainSlice) => {
      if (plainSlice.length > 0) writeAllSync(outFd, plainSlice);
    });
    fs.fsyncSync(outFd);
    if (process.platform !== "win32" && outMode !== 0o600) {
      fs.fchmodSync(outFd, outMode);
    }
    fs.closeSync(outFd);
    outFd = -1;
    fs.renameSync(tmp, absOut);
    renamed = true;
    return meta;
  } finally {
    if (outFd !== -1) {
      try {
        fs.closeSync(outFd);
      } catch {}
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmp);
      } catch {}
    }
  }
}

function verifyVspk3V2StreamSha256(masterKeyHex, domain, assetId, context, absIn) {
  const hash = crypto.createHash("sha256");
  const meta = streamAuthenticateVspk3V2File(masterKeyHex, domain, assetId, context, absIn, (plainSlice) => {
    if (plainSlice.length > 0) hash.update(plainSlice);
  });
  return { ...meta, plainSha256: hash.digest("hex") };
}

function tryParseJsonObj(stdout) {
  if (typeof stdout !== "string" || stdout.trim().length === 0) return null;
  try {
    const parsed = JSON.parse(stdout.trim());
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function tryParseJsonOk(stdout) {
  const parsed = tryParseJsonObj(stdout);
  return Boolean(parsed && parsed.ok === true);
}

/**
 * Inspect/authenticate a VSPK3 v2 STREAM file in constant RAM without writing plaintext to disk.
 * When native `vibe-slayer vault inspect` is used, it authenticates the CMT-4 header + terminal chunk
 * in O(1); when falling back to pure JS, every chunk is authenticated streaming via 64 KiB reads.
 */
function inspectVspk3V2File(masterKeyHex, domain, assetId, context, inPath, opts = {}) {
  assertValidMasterKeyHex(masterKeyHex);
  encodeVspk3V2Info(domain, assetId, context);
  const absIn = path.resolve(inPath);
  let lst;
  try {
    lst = fs.lstatSync(absIn);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      throw new Error(`Protected target does not exist: ${absIn}`);
    }
    throw err;
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`NOT_A_REGULAR_FILE: ${absIn}`);
  }
  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!nativeCliBin && opts.requireNative) {
    throw new Error("NATIVE_VAULT_INSPECT_FAILED: native vibe-slayer binary not found");
  }

  if (nativeCliBin) {
    const res = spawnSync(
      nativeCliBin,
      [
        "--json",
        "--no-anim",
        "vault",
        "inspect",
        `--in=${absIn}`,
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
    const parsed = tryParseJsonObj(res.stdout);
    if (!res.error && res.status === 0 && parsed && parsed.ok === true) {
      return {
        ok: true,
        backend: "native-cli",
        binaryPath: nativeCliBin,
        chunkCount: parsed.chunkCount,
        chunkSize: parsed.chunkSize,
      };
    }
    if (!res.error && res.status === 3) {
      throw new Error("VAULT_AUTH_FAILED");
    }
    if (res.error?.code !== "ENOENT" || opts.requireNative) {
      throw new Error(
        `NATIVE_VAULT_INSPECT_FAILED: ${(res.stderr || res.error?.message || `exit ${res.status ?? res.signal}`).trim()}`
      );
    }
  }

  const streamMeta = verifyVspk3V2StreamSha256(masterKeyHex, domain, assetId, context, absIn);
  return {
    ok: true,
    backend: "js-fallback",
    binaryPath: null,
    chunkCount: streamMeta.chunkCount,
    plainBytes: streamMeta.plainBytes,
    plainSha256: streamMeta.plainSha256,
  };
}

/**
 * Seal a file into VSPK3 v2 STREAM (AES-256-GCM), streaming directly from `inPath` into the
 * native `vibe-slayer` binary (key piped via `--key-stdin`, constant ~134 KiB RAM, ZERO `/tmp`
 * plaintext copies) and falling back cleanly to 64 KiB streaming pure-JS when no native binary
 * is available. If an explicit in-memory `opts.plainBuf` is passed, it is sealed purely in memory
 * so plaintext is never spilled to temporary disk files.
 */
function sealVspk3V2File(masterKeyHex, domain, assetId, context, inPath, outPath, opts = {}) {
  assertValidMasterKeyHex(masterKeyHex);
  encodeVspk3V2Info(domain, assetId, context);
  const absIn = path.resolve(inPath);
  const absOut = path.resolve(outPath);
  const hasPlainSnapshot = Buffer.isBuffer(opts.plainBuf);
  if (!hasPlainSnapshot) {
    let lst;
    try {
      lst = fs.lstatSync(absIn);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        throw new Error(`Input path does not exist: ${absIn}`);
      }
      throw err;
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new Error(`NOT_A_REGULAR_FILE: ${absIn}`);
    }
  }
  fs.mkdirSync(path.dirname(absOut), { recursive: true });

  if (hasPlainSnapshot) {
    if (opts.requireNative) {
      throw new Error(
        "NATIVE_VAULT_SEAL_FAILED: opts.plainBuf seals purely in memory to avoid /tmp plaintext copies; omit plainBuf to stream via native CLI"
      );
    }
    const sealed = sealVspk3V2Buffer(masterKeyHex, domain, assetId, context, opts.plainBuf);
    writeAtomicPrivate(absOut, sealed, 0o600);
    return {
      backend: "js-fallback",
      binaryPath: null,
      outputPath: absOut,
      plainSha256: sha256Buf(opts.plainBuf),
      plainBytes: opts.plainBuf.length,
    };
  }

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
    const res = spawnSync(
      nativeCliBin,
      [
        "--json",
        "--no-anim",
        "vault",
        "seal",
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
    const parsed = tryParseJsonObj(res.stdout);
    if (!res.error && res.status === 0 && parsed && parsed.ok === true && fs.existsSync(absOut)) {
      let plainSha256 =
        typeof parsed.plainSha256 === "string" && HEX_KEY_64_RE.test(parsed.plainSha256)
          ? parsed.plainSha256.toLowerCase()
          : null;
      let plainBytes =
        typeof parsed.inputBytes === "number" && Number.isSafeInteger(parsed.inputBytes) && parsed.inputBytes >= 0
          ? parsed.inputBytes
          : null;
      if (plainSha256 === null || plainBytes === null) {
        const verified = verifyVspk3V2StreamSha256(masterKeyHex, domain, assetId, context, absOut);
        plainSha256 = verified.plainSha256;
        plainBytes = verified.plainBytes;
      }
      return {
        backend: "native-cli",
        binaryPath: nativeCliBin,
        outputPath: absOut,
        plainSha256,
        plainBytes,
      };
    }
    if (res.error?.code !== "ENOENT" || opts.requireNative) {
      throw new Error(
        `NATIVE_VAULT_SEAL_FAILED: ${(res.stderr || res.error?.message || `exit ${res.status ?? res.signal}`).trim()}`
      );
    }
  }

  const streamMeta = sealVspk3V2StreamFile(masterKeyHex, domain, assetId, context, absIn, absOut);
  return {
    backend: "js-fallback",
    binaryPath: null,
    outputPath: absOut,
    plainSha256: streamMeta.plainSha256,
    plainBytes: streamMeta.plainBytes,
  };
}

/**
 * Unseal a VSPK3 v2 STREAM (AES-256-GCM) file, preferring the native `vibe-slayer` binary
 * resolved via `ensureNativeBinary()` (key piped via `--key-stdin`, atomic 0600 temp staging)
 * and falling back explicitly to 64 KiB streaming pure-JS (`unsealVspk3V2StreamFile`) when
 * no native binary is available.
 */
function unsealVspk3V2File(masterKeyHex, domain, assetId, context, inPath, outPath, opts = {}) {
  assertValidMasterKeyHex(masterKeyHex);
  encodeVspk3V2Info(domain, assetId, context);
  const absIn = path.resolve(inPath);
  const absOut = path.resolve(outPath);
  let lst;
  try {
    lst = fs.lstatSync(absIn);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      throw new Error(`Protected target does not exist: ${absIn}`);
    }
    throw err;
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`NOT_A_REGULAR_FILE: ${absIn}`);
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

  unsealVspk3V2StreamFile(masterKeyHex, domain, assetId, context, absIn, absOut, outMode);
  return { backend: "js-fallback", binaryPath: null, outputPath: absOut };
}

module.exports = {
  SUITE_ROOT,
  WORKSPACE_ROOT,
  NATIVE_CORE_DIR,
  NATIVE_BIN,
  HEX_KEY_64_RE,
  VSPK3_V2_CHUNK_PLAIN,
  assertRegularFileNoFollow,
  openRegularFileNoFollow,
  sha256Buf,
  sha256AndBytesFile,
  sha256File,
  shannonEntropy,
  readFileHeaderPeek,
  fileStatsSha256AndEntropy,
  fileStatsAndMagicScan,
  copyFileAtomicWithStats,
  writeAtomicPrivate,
  sealVspk3V2Buffer,
  unsealVspk3V2Buffer,
  verifyVspk3V2StreamSha256,
  ensureNativeBinary,
  inspectVspk3V2File,
  sealVspk3V2File,
  unsealVspk3V2File,
};
