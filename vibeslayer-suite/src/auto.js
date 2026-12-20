"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawn, spawnSync } = require("node:child_process");

const {
  CONFIG,
  defineSuitePolicy,
  createLeaseAuthority,
  deriveAssetKey32,
  unpackVspk,
} = require("./core/authority.js");
const nativeProduct = require("./products/native.js");
const spatial3dProduct = require("./products/spatial3d.js");
const { getWindowsCompilerConfig } = require("../scripts/build-native.js");

let _hostNativeVaultCapable = null;
function canBuildNativeVaultOnHost() {
  if (_hostNativeVaultCapable !== null) return _hostNativeVaultCapable;
  try {
    if (process.platform === "linux") {
      _hostNativeVaultCapable = spawnSync("gcc", ["--version"], { stdio: "ignore", timeout: 5000 }).status === 0;
    } else if (process.platform === "darwin") {
      _hostNativeVaultCapable =
        spawnSync("clang", ["--version"], { stdio: "ignore", timeout: 5000 }).status === 0 &&
        spawnSync("codesign", ["--help"], { stdio: "ignore", timeout: 5000 }).status !== null;
    } else if (process.platform === "win32") {
      getWindowsCompilerConfig();
      _hostNativeVaultCapable = true;
    } else {
      _hostNativeVaultCapable = false;
    }
  } catch {
    _hostNativeVaultCapable = false;
  }
  return _hostNativeVaultCapable;
}

function isSameFilesystemTarget(pathA, pathB) {
  const absA = path.resolve(pathA);
  const absB = path.resolve(pathB);
  if (absA === absB) return true;
  try {
    const stA = fs.statSync(absA);
    const stB = fs.statSync(absB);
    if (stA.dev === stB.dev && stA.ino === stB.ino && stA.ino !== 0) return true;
  } catch {
    // Destination does not exist yet
  }
  try {
    const realA = fs.realpathSync(absA);
    let realB = absB;
    try {
      realB = fs.realpathSync(absB);
    } catch {
      realB = path.join(fs.realpathSync(path.dirname(absB)), path.basename(absB));
    }
    return realA === realB;
  } catch {
    return false;
  }
}

function isDirectoryCaseInsensitive(dirPath) {
  const token = `vs_case_probe_${process.pid}_${crypto.randomBytes(4).toString("hex")}`;
  const lower = path.join(dirPath, `${token}_a`);
  const upper = path.join(dirPath, `${token}_A`);
  try {
    fs.writeFileSync(lower, "", { flag: "wx", mode: 0o600 });
    return fs.existsSync(upper);
  } catch {
    return process.platform === "win32";
  } finally {
    try {
      fs.unlinkSync(lower);
    } catch {}
  }
}

const SUITE_ROOT = path.resolve(__dirname, "..");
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

const SKIP_DIRS = new Set([
  ".git",
  ".vibeslayer",
  "node_modules",
  "target",
  "dist_protected",
  "__pycache__",
  ".venv",
  "venv",
  ".next",
  ".cache",
]);

const SKIP_PROTECTED_EXTS = new Set([
  ".vspk",
  ".vspk2",
  ".vspk3",
  ".vsp3",
  ".vs3d",
  ".vsra",
  ".protected",
  ".sealed.elf",
  ".sealed.exe",
  ".sealed.macho",
  ".sealed.bin",
  ".vault.elf",
  ".vault.exe",
  ".vault.macho",
]);

const AI_WEIGHT_EXTS = new Set([
  ".safetensors",
  ".onnx",
  ".pt",
  ".pth",
  ".gguf",
  ".ckpt",
  ".weights",
  ".f32",
  ".npy",
  ".npz",
]);

const CODE_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".py",
  ".go",
  ".rs",
  ".c",
  ".cc",
  ".cpp",
  ".h",
  ".hpp",
  ".java",
  ".cs",
  ".sh",
  ".rb",
  ".php",
  ".sql",
  ".yaml",
  ".yml",
  ".toml",
  ".json",
]);

const SECRET_KEY_EXTS = new Set([".pem", ".key", ".p12", ".pfx"]);
const VAULT_EXTS = new Set([".vault", ".secret"]);

const PUBLIC_SCAFFOLD_BASENAMES = new Set([
  "license",
  "license.md",
  "license.txt",
  "copying",
  ".gitignore",
  ".gitattributes",
  ".editorconfig",
  ".env.example",
  ".env.sample",
  ".env.template",
  "index.html",
  "package.json",
  "package-lock.json",
  "tsconfig.json",
]);

const PUBLIC_SCAFFOLD_EXTS = new Set([
  ".css",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".ico",
  ".webp",
  ".woff2",
  ".woff",
  ".ttf",
]);

const STREAM_IO_CHUNK_BYTES = 65536;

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

const HEX_KEY_64_RE = /^[0-9a-fA-F]{64}$/;
const HKDF_SUFFIX_BYTES = 14; // "|AES256GCM|ENC" / "|AES256GCM|CMT"
const NODE_HKDF_MAX_INFO_BYTES = 1024;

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

// ==================== VAULT & METADATA HELPERS ====================

function resolveRegistryPath(opts = {}) {
  if (opts.registryPath) return path.resolve(opts.registryPath);
  if (process.env.VIBESLAYER_REGISTRY) return path.resolve(process.env.VIBESLAYER_REGISTRY);
  return null;
}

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

function writePrivateJson(filePath, data) {
  writeAtomicPrivate(filePath, Buffer.from(JSON.stringify(data, null, 2), "utf8"), 0o600);
}

function ensureGitignoreLines(dirPath, requiredLines, { createIfMissing = false } = {}) {
  const gitignorePath = path.join(dirPath, ".gitignore");
  const hasGit = fs.existsSync(path.join(dirPath, ".git"));
  const exists = fs.existsSync(gitignorePath);
  if (!exists && !createIfMissing && !hasGit) return false;

  const existing = exists ? fs.readFileSync(gitignorePath, "utf8") : "";
  const existingLines = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
  const toAdd = requiredLines.filter((line) => !existingLines.has(line));
  if (toAdd.length === 0) return false;

  const prefix = existing.length > 0 && !existing.endsWith("\n") ? "\n" : "";
  const header = existing.includes("# Vibe-Slayer automatic key & registry protection")
    ? ""
    : `${prefix}# Vibe-Slayer automatic key & registry protection\n`;
  fs.writeFileSync(gitignorePath, `${existing}${header}${toAdd.join("\n")}\n`, "utf8");
  return true;
}

function loadJsonIfExists(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function createEmptyVault() {
  const kp = crypto.generateKeyPairSync("ed25519");
  return {
    version: CONFIG.VERSION,
    masterKeyHex: crypto.randomBytes(32).toString("hex"),
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    buyers: {},
    artifacts: {},
    byPath: {},
    watermarks: {},
  };
}

function buildAuthorityFromVault(vault) {
  const policy = defineSuitePolicy({
    version: CONFIG.VERSION,
    enabled: true,
    masterKey: Buffer.from(vault.masterKeyHex, "hex"),
    signingPrivateKeyPem: vault.signingPrivateKeyPem,
    signingPublicKeyPem: vault.signingPublicKeyPem,
    actions: {
      "auto.native": { product: "native", params: {} },
      "auto.spatial3d": { product: "spatial-3d", watermark: true, params: {} },
    },
  });
  return createLeaseAuthority(policy);
}

function resolveDefaultKeysPath(inputPath, opts = {}) {
  if (opts.keysFile) return path.resolve(opts.keysFile);
  const absIn = path.resolve(inputPath);
  const baseDir =
    fs.existsSync(absIn) && fs.statSync(absIn).isDirectory()
      ? absIn
      : path.dirname(absIn);
  return path.join(baseDir, ".vibeslayer", "keys.json");
}

function loadOrCreateVault(keysPath, projectRootForGitignore, opts = {}) {
  const existing = loadJsonIfExists(keysPath);
  const vault =
    existing && /^[0-9a-f]{64}$/i.test(existing.masterKeyHex || "")
      ? {
          ...existing,
          buyers: existing.buyers || {},
          artifacts: existing.artifacts || {},
          byPath: existing.byPath || {},
          watermarks: existing.watermarks || {},
        }
      : createEmptyVault();

  writePrivateJson(keysPath, vault);
  if (!opts.noGitignore && projectRootForGitignore) {
    ensureGitignoreLines(
      projectRootForGitignore,
      [".vibeslayer/", "*.vibeslayer.keys.json", ".env"],
      { createIfMissing: Boolean(opts.createGitignore) }
    );
  }
  return vault;
}

function loadWorkspaceRegistry(opts = {}) {
  const regPath = resolveRegistryPath(opts);
  const existing = loadJsonIfExists(regPath);
  return {
    regPath,
    data:
      existing && typeof existing === "object"
        ? {
            artifacts: existing.artifacts || {},
            byPath: existing.byPath || {},
            watermarks: existing.watermarks || {},
          }
        : { artifacts: {}, byPath: {}, watermarks: {} },
  };
}

function saveWorkspaceRegistry(regPath, data) {
  if (!regPath) return;
  writePrivateJson(regPath, data);
}

function recordArtifact(vault, keysPath, registry, meta) {
  const absOut = path.resolve(meta.absOutPath);
  const entry = { ...meta, absOutPath: absOut };
  vault.artifacts[entry.outputSha256] = entry;
  vault.byPath[absOut] = entry.outputSha256;
  writePrivateJson(keysPath, vault);

  if (registry && registry.regPath) {
    const regEntry = {
      keysFile: path.resolve(keysPath),
      outputSha256: entry.outputSha256,
      engine: entry.engine,
      domain: entry.domain,
      assetId: entry.assetId,
      context: entry.context || "",
      standalone: Boolean(entry.standalone),
      relPath: entry.relPath || path.basename(absOut),
      originalName: entry.originalName,
      originalSha256: entry.originalSha256,
      ownerRefPath: entry.ownerRefPath || null,
      coords: entry.coords || null,
    };
    registry.data.artifacts[entry.outputSha256] = regEntry;
    registry.data.byPath[absOut] = entry.outputSha256;
    saveWorkspaceRegistry(registry.regPath, registry.data);
  }
}

function resolveContainedPath(baseDir, relPath) {
  if (typeof relPath !== "string" || relPath.length === 0 || relPath.includes("\0")) {
    throw new Error(`INVALID_MANIFEST_PATH: ${String(relPath)}`);
  }
  if (path.isAbsolute(relPath) || relPath.startsWith("\\")) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: ${relPath}`);
  }
  const baseAbs = path.resolve(baseDir);
  const resolved = path.resolve(baseAbs, relPath);
  const rel = path.relative(baseAbs, resolved);
  if (!rel || rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`PATH_TRAVERSAL_BLOCKED: ${relPath}`);
  }
  // Reject symlinks (including dangling symlinks!) on any existing ancestor or target component inside baseDir.
  const parts = rel.split(path.sep);
  let cur = baseAbs;
  for (const seg of parts) {
    cur = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`SYMLINK_ESCAPE_BLOCKED: ${relPath}`);
    }
  }
  return resolved;
}

function collectAncestorVaultCandidates(startDir, absTarget) {
  const candidateVaults = [];
  let cur = startDir;
  for (let depth = 0; depth < 6; depth++) {
    candidateVaults.push(path.join(cur, ".vibeslayer", "keys.json"));
    const refPath = path.join(cur, ".vibeslayer", "vault-ref.json");
    const refObj = loadJsonIfExists(refPath);
    if (refObj && typeof refObj === "object") {
      if (
        absTarget &&
        refObj.byFile &&
        Object.hasOwn(refObj.byFile, absTarget) &&
        typeof refObj.byFile[absTarget] === "string"
      ) {
        candidateVaults.push(path.resolve(refObj.byFile[absTarget]));
      }
      if (typeof refObj.keysFile === "string") {
        candidateVaults.push(path.resolve(refObj.keysFile));
      }
    }
    if (cur.endsWith("-protected")) {
      candidateVaults.push(path.join(cur.slice(0, -10), ".vibeslayer", "keys.json"));
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return candidateVaults;
}

function ensureExternalVaultReference(outTarget, keysPath, isDirectory) {
  const absKeys = path.resolve(keysPath);
  const absOut = path.resolve(outTarget);
  const probeDir = isDirectory ? absOut : path.dirname(absOut);
  const reachable = collectAncestorVaultCandidates(probeDir, isDirectory ? null : absOut);
  if (reachable.some((p) => path.resolve(p) === absKeys)) {
    return;
  }
  const refDir = path.join(probeDir, ".vibeslayer");
  fs.mkdirSync(refDir, { recursive: true, mode: 0o700 });
  const refPath = path.join(refDir, "vault-ref.json");
  const existing = loadJsonIfExists(refPath);
  const next =
    existing && typeof existing === "object"
      ? { ...existing, byFile: { ...(existing.byFile || {}) } }
      : { keysFile: absKeys, byFile: {} };
  if (isDirectory) {
    next.keysFile = absKeys;
  } else {
    next.byFile[absOut] = absKeys;
    if (!next.keysFile) next.keysFile = absKeys;
  }
  writePrivateJson(refPath, next);
}

function resolveKnownMetadata(targetPath, opts = {}) {
  const absTarget = path.resolve(targetPath);
  const isFileTarget = fs.existsSync(absTarget) && fs.statSync(absTarget).isFile();
  const targetSha = isFileTarget ? sha256File(absTarget) : null;

  const candidateVaults = [];
  if (opts.keysFile) candidateVaults.push(path.resolve(opts.keysFile));
  const dir =
    fs.existsSync(absTarget) && fs.statSync(absTarget).isDirectory()
      ? absTarget
      : path.dirname(absTarget);
  candidateVaults.push(...collectAncestorVaultCandidates(dir, isFileTarget ? absTarget : null));

  let foundVault = null;
  let foundKeysPath = null;
  let foundEntry = null;

  for (const vp of candidateVaults) {
    try {
      if (fs.lstatSync(vp).isSymbolicLink()) continue;
    } catch (err) {
      if (err && err.code !== "ENOENT") continue;
    }
    const v = loadJsonIfExists(vp);
    if (!v || !v.masterKeyHex) continue;
    if (!foundVault) {
      foundVault = v;
      foundKeysPath = vp;
    }
    // Strict SHA-256 match for files: never fall back to path on digest mismatch
    const sha = isFileTarget
      ? targetSha
      : v.byPath && Object.hasOwn(v.byPath, absTarget)
        ? v.byPath[absTarget]
        : null;
    if (sha && v.artifacts && Object.hasOwn(v.artifacts, sha)) {
      foundEntry = v.artifacts[sha];
      foundVault = v;
      foundKeysPath = vp;
      break;
    }
  }

  const registry = loadWorkspaceRegistry(opts);
  const regSha = isFileTarget
    ? targetSha
    : registry.data.byPath && Object.hasOwn(registry.data.byPath, absTarget)
      ? registry.data.byPath[absTarget]
      : null;
  const regEntry =
    regSha && registry.data.artifacts && Object.hasOwn(registry.data.artifacts, regSha)
      ? registry.data.artifacts[regSha]
      : null;
  if (!foundEntry && regEntry) {
    foundEntry = regEntry;
    if (regEntry.keysFile && fs.existsSync(regEntry.keysFile)) {
      const rv = loadJsonIfExists(regEntry.keysFile);
      if (rv && rv.masterKeyHex) {
        foundVault = rv;
        foundKeysPath = regEntry.keysFile;
        if (targetSha && rv.artifacts && Object.hasOwn(rv.artifacts, targetSha)) {
          foundEntry = rv.artifacts[targetSha];
        }
      }
    }
  }

  return {
    absTarget,
    targetSha,
    vault: foundVault,
    keysPath: foundKeysPath,
    entry: foundEntry,
    registry,
  };
}

// ==================== SECRET SCANNER & CLASSIFICATION ====================

function scanSecretsInBuffer(buf, relPath = "") {
  if (!buf || buf.length === 0) return [];
  const sample = buf.subarray(0, Math.min(buf.length, 1024));
  if (sample.includes(0)) return [];

  const text = buf.toString("utf8");
  const lines = text.split(/\r?\n/);
  const findings = [];

  const tokenPatterns = [
    { kind: "OpenAI API Key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
    { kind: "GitHub Token", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
    { kind: "AWS Access Key", re: /\bAKIA[0-9A-Z]{16}\b/g },
    { kind: "Google API Key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { kind: "Private Key Block", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  ];

  const envSecretRe = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.+)$/;
  const secretNameRe = /(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|AUTH_KEY|MASTER_KEY)/i;
  const placeholderRe = /^(?:example|changeme|placeholder|your[_-]|xxx|dummy|test_only|<.+>|""|'')$/i;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const pat of tokenPatterns) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(line);
      if (m) {
        const prefix = m[0].slice(0, 6);
        findings.push({
          relPath,
          line: i + 1,
          kind: pat.kind,
          preview: `${prefix}... (redacted)`,
        });
      }
    }
    const em = envSecretRe.exec(line);
    if (em && secretNameRe.test(em[1])) {
      const rawVal = em[2].replace(/^['"]|['"]$/g, "").trim();
      if (rawVal.length >= 6 && !placeholderRe.test(rawVal) && !rawVal.startsWith("${")) {
        findings.push({
          relPath,
          line: i + 1,
          kind: "Hardcoded Env Secret",
          preview: `${em[1]}=*** (redacted)`,
        });
      }
    }
  }
  return findings;
}

function isRunnableElf64(buf, fileName) {
  if (!buf || buf.length < 64) return false;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return false;
  if (buf[4] !== 2 || buf[5] !== 1) return false;
  const eType = buf.readUInt16LE(16);
  if (eType !== 2 && eType !== 3) return false;
  if (/(\.so(\.[0-9]+)*|\.node|\.o|\.a)$/i.test(fileName)) return false;
  return true;
}

function isNativeBinaryCandidate(buf, fileName) {
  if (!buf || buf.length < 64) return null;
  if (/(\.so(\.[0-9]+)*|\.dll|\.sys|\.dylib|\.bundle|\.node|\.o|\.obj|\.a|\.lib)$/i.test(fileName)) {
    return null;
  }
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return "elf64";
  if (buf[0] === 0x4d && buf[1] === 0x5a) return "pe64";
  const m32 = buf.readUInt32LE(0);
  if (m32 === 0xfeedfacf) return "macho64";
  if (nativeProduct.isFatMachOBuffer(buf)) return "macho-fat";
  return null;
}

function isValidGlbHeader(buf) {
  return buf.length >= 28 && buf.subarray(0, 4).toString("ascii") === "glTF";
}

function isWasmModule(buf, ext) {
  if (buf.length >= 8 && buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) {
    return true;
  }
  return ext === ".wasm";
}

function classifyFile(filePath, relPath, buf, opts = {}) {
  const baseName = path.basename(filePath);
  const lowerBase = baseName.toLowerCase();
  const ext = path.extname(lowerBase);
  const secrets = scanSecretsInBuffer(buf, relPath);
  const wantNativeBin = Boolean(opts.nativeElf || opts.nativeBin);

  if (opts.forceVault || VAULT_EXTS.has(ext)) {
    if (
      (process.platform === "linux" || process.platform === "win32" || process.platform === "darwin") &&
      buf.length >= 1 &&
      buf.length <= 4096 &&
      (opts.forceVault || canBuildNativeVaultOnHost())
    ) {
      return { engine: "native-vault", domain: "vault", secrets };
    }
    return { engine: "vspk3", domain: "secrets", secrets };
  }

  const binKind = isNativeBinaryCandidate(buf, lowerBase);
  if (binKind !== null) {
    if (binKind === "macho-fat") {
      return { engine: "vspk3-exec", domain: "native", secrets };
    }
    const binCheck = nativeProduct.inspectRunnableBinary(buf, {
      checkHostArch: false,
      allowOriginRpath: true,
      allowRelativeDylibs: false,
      checkSize: false,
    });
    if (binCheck.runnable) {
      if (
        wantNativeBin &&
        binCheck.format === "elf64" &&
        process.platform === "linux" &&
        nativeProduct.inspectRunnableElf64(buf).runnable
      ) {
        return { engine: "native-elf", domain: "native", secrets };
      }
      if (
        wantNativeBin &&
        ((binCheck.format === "pe64" &&
          process.platform === "win32" &&
          nativeProduct.inspectRunnablePe64(buf, { checkHostArch: false, expectedMachine: 0x8664 }).runnable) ||
          (binCheck.format === "macho64" &&
            process.platform === "darwin" &&
            nativeProduct.inspectRunnableMachO64(buf, { allowRelativeDylibs: false }).runnable))
      ) {
        return { engine: "native-bin", domain: "native", secrets };
      }
      return { engine: "vspk3-exec", domain: "native", secrets };
    }
    return { engine: "vspk3", domain: "native", secrets };
  }

  if (isValidGlbHeader(buf)) {
    return { engine: "glb-dual", domain: "spatial-3d", secrets };
  }

  if (isWasmModule(buf, ext)) {
    return { engine: "vspk3", domain: "wasm", secrets };
  }

  if (
    AI_WEIGHT_EXTS.has(ext) ||
    (ext === ".bin" && /(^|\/)(models?|weights?|checkpoints?)\//i.test(relPath.replace(/\\/g, "/")))
  ) {
    return { engine: "vspk3", domain: "data-ai", secrets };
  }

  if (
    (lowerBase.startsWith(".env") && !PUBLIC_SCAFFOLD_BASENAMES.has(lowerBase)) ||
    SECRET_KEY_EXTS.has(ext)
  ) {
    return { engine: "vspk3", domain: "secrets", secrets };
  }

  if (opts.isDirectoryMode && !opts.sealAll && secrets.length === 0) {
    if (
      PUBLIC_SCAFFOLD_BASENAMES.has(lowerBase) ||
      lowerBase.startsWith("readme") ||
      PUBLIC_SCAFFOLD_EXTS.has(ext)
    ) {
      return { engine: "copy-public", domain: "public", secrets };
    }
  }

  if (secrets.length > 0) {
    return { engine: "vspk3", domain: "secrets", secrets };
  }

  if (CODE_EXTS.has(ext)) {
    return { engine: "vspk3", domain: "code", secrets };
  }

  return { engine: "vspk3", domain: "asset", secrets };
}

function walkRepoFiles(rootDir, excludedRealPaths) {
  const files = [];
  function visit(curDir, relPrefix) {
    const entries = fs.readdirSync(curDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const fullPath = path.join(curDir, ent.name);
      const lstat = fs.lstatSync(fullPath);
      if (lstat.isSymbolicLink()) continue;

      const relPath = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (lstat.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        const real = fs.realpathSync(fullPath);
        if (excludedRealPaths.has(real)) continue;
        visit(fullPath, relPath);
      } else if (lstat.isFile()) {
        const lower = ent.name.toLowerCase();
        if (lower === "vibeslayer.manifest.json") continue;
        if (Array.from(SKIP_PROTECTED_EXTS).some((s) => lower.endsWith(s))) continue;
        files.push({ fullPath, relPath: relPath.replace(/\\/g, "/"), size: lstat.size });
      }
    }
  }
  visit(rootDir, "");
  return files;
}

function scanTarget(inputPath, opts = {}) {
  const absIn = path.resolve(inputPath);
  if (!fs.existsSync(absIn)) {
    throw new Error(`Input path does not exist: ${absIn}`);
  }
  const st = fs.statSync(absIn);
  const isDir = st.isDirectory();
  const entries = isDir
    ? walkRepoFiles(absIn, new Set())
    : [{ fullPath: absIn, relPath: path.basename(absIn), size: st.size }];

  const items = [];
  const secretWarnings = [];
  for (const ent of entries) {
    const buf = fs.readFileSync(ent.fullPath);
    const cls = classifyFile(ent.fullPath, ent.relPath, buf, {
      isDirectoryMode: isDir,
      sealAll: Boolean(opts.sealAll),
      forceVault: Boolean(opts.forceVault),
      nativeElf: Boolean(opts.nativeElf),
      nativeBin: Boolean(opts.nativeBin),
    });
    items.push({
      relPath: ent.relPath,
      inputBytes: buf.length,
      engine: cls.engine,
      domain: cls.domain,
      secretFindingsCount: cls.secrets.length,
    });
    secretWarnings.push(...cls.secrets);
  }

  return {
    ok: true,
    mode: isDir ? "directory" : "file",
    inputPath: absIn,
    fileCount: items.length,
    secretWarnings,
    items,
  };
}

function deriveAssetId(relPath) {
  return relPath.replace(/\\/g, "/").replace(/^\/+/, "").slice(0, 120) || "asset";
}

function deriveNativeAssetId(relPath) {
  const clean = relPath.replace(/\\/g, "/").replace(/^\/+/, "").replace(/[|\0]/g, "_") || "asset";
  if (Buffer.byteLength(clean, "utf8") <= 63) return clean;
  const digest = sha256Buf(Buffer.from(clean, "utf8")).slice(0, 16);
  const tail = Buffer.from(clean, "utf8").subarray(-44).toString("utf8").replace(/^\uFFFD+/, "");
  return `${digest}-${tail}`.slice(0, 63);
}

function defaultSingleFileOutPath(absIn, engine) {
  if (engine === "vspk3-exec") return `${absIn}.protected`;
  if (engine === "native-elf") return `${absIn}.sealed.elf`;
  if (engine === "native-bin") {
    if (process.platform === "win32") return `${absIn}.sealed.exe`;
    if (process.platform === "darwin") return `${absIn}.sealed.macho`;
    return `${absIn}.sealed.bin`;
  }
  if (engine === "native-vault") {
    const isVaultExt = absIn.toLowerCase().endsWith(".vault");
    if (process.platform === "win32") return isVaultExt ? `${absIn}.exe` : `${absIn}.vault.exe`;
    if (process.platform === "darwin") return isVaultExt ? `${absIn}.macho` : `${absIn}.vault.macho`;
    return isVaultExt ? `${absIn}.elf` : `${absIn}.vault.elf`;
  }
  return `${absIn}.vspk3`;
}

// ==================== PROTECT / TEST / RUN / WATERMARK / UNSEAL ====================

function protectOneFile({
  inFile,
  relPath,
  outPath,
  cls,
  vault,
  authority,
  keysPath,
  registry,
  context,
  standalone,
  hardening,
  snapshotBuf,
  nativeCliBin,
  preferNative,
}) {
  const plainBuf = Buffer.isBuffer(snapshotBuf) ? snapshotBuf : fs.readFileSync(inFile);
  const originalSha = sha256Buf(plainBuf);
  const assetId = deriveAssetId(relPath);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  const common = {
    relPath,
    assetId,
    domain: cls.domain,
    context,
    originalName: path.basename(inFile),
    originalSha256: originalSha,
    inputBytes: plainBuf.length,
    secretWarnings: cls.secrets,
  };

  if (cls.engine === "copy-public") {
    writeAtomicPrivate(outPath, plainBuf, 0o644);
    return {
      ...common,
      engine: "copy-public",
      outRelPath: path.basename(outPath),
      absOutPath: path.resolve(outPath),
      outputBytes: plainBuf.length,
      outputSha256: originalSha,
      entropyBitsPerByte: shannonEntropy(plainBuf),
    };
  }

  if (cls.engine === "native-vault") {
    const outDir = path.dirname(outPath);
    const binName = path.basename(outPath);
    const nativeAssetId = deriveNativeAssetId(relPath);
    const safeBinName =
      /^[a-zA-Z0-9._-]+$/.test(binName) && binName !== "." && binName !== ".."
        ? binName
        : `vs_vault_${process.pid}_${crypto.randomBytes(4).toString("hex")}${path.extname(binName).replace(/[^a-zA-Z0-9.]/g, "")}`;
    const needsRename = safeBinName !== binName;
    const buildDir = needsRename ? fs.mkdtempSync(path.join(os.tmpdir(), "vs-vault-stage-")) : outDir;
    let built;
    let outBinPath;
    try {
      built = nativeProduct.buildProtectedBinary({
        authority,
        outDir: buildDir,
        binaryName: safeBinName,
        assetId: nativeAssetId,
        plainPayload: plainBuf,
        hardening,
      });
      const builtPath = built.binaryPath || built.elfPath;
      if (needsRename) {
        fs.mkdirSync(outDir, { recursive: true });
        const stagedBytes = fs.readFileSync(builtPath);
        writeAtomicPrivate(outPath, stagedBytes, 0o755);
        outBinPath = path.resolve(outPath);
      } else {
        outBinPath = builtPath;
      }
    } finally {
      if (needsRename) {
        fs.rmSync(buildDir, { recursive: true, force: true });
      }
    }
    const leaseKeyHex = nativeProduct.issueNativeLease({
      authority,
      action: "auto.native",
      params: {},
      subject: "vault-owner",
      scopes: [],
      assetId: nativeAssetId,
      textSectionSha256Hex: built.textSectionSha256Hex,
    });
    const outBuf = fs.readFileSync(outBinPath);
    const outputSha = sha256Buf(outBuf);
    const meta = {
      ...common,
      assetId: nativeAssetId,
      engine: "native-vault",
      binaryFormat: built.format || "elf64",
      standalone: false,
      leaseKeyHex,
      rxSha256Hex: built.textSectionSha256Hex,
      rodataSha256Hex: built.rodataSha256Hex,
      hardeningLevel: built.hardening.level,
      bindRodata: built.hardening.bindRodata,
      antiPreload: built.hardening.antiPreload,
      encryptText: built.hardening.encryptText,
      patchableTextFileOffset: built.patchableTextFileOffset,
      patchableRodataFileOffset: built.patchableRodataFileOffset,
      absOutPath: path.resolve(outBinPath),
      outputBytes: outBuf.length,
      outputSha256: outputSha,
      entropyBitsPerByte: shannonEntropy(outBuf),
    };
    recordArtifact(vault, keysPath, registry, meta);
    return meta;
  }

  if (cls.engine === "native-elf" || cls.engine === "native-bin") {
    const nativeAssetId = deriveNativeAssetId(relPath);
    const sealed = nativeProduct.protectBinary({
      authority,
      inputBytes: plainBuf,
      outPath,
      assetId: nativeAssetId,
      hardening,
    });
    const leaseKeyHex = nativeProduct.issueNativeLease({
      authority,
      action: "auto.native",
      params: {},
      subject: "elf-owner",
      scopes: [],
      assetId: nativeAssetId,
      textSectionSha256Hex: sealed.textSectionSha256Hex,
    });
    const outBinPath = sealed.binaryPath || sealed.elfPath;
    const outBuf = fs.readFileSync(outBinPath);
    const outputSha = sha256Buf(outBuf);
    const meta = {
      ...common,
      assetId: nativeAssetId,
      engine: cls.engine,
      binaryFormat: sealed.format || "elf64",
      standalone: false,
      leaseKeyHex,
      rxSha256Hex: sealed.textSectionSha256Hex,
      rodataSha256Hex: sealed.rodataSha256Hex,
      hardeningLevel: sealed.hardening.level,
      bindRodata: sealed.hardening.bindRodata,
      antiPreload: sealed.hardening.antiPreload,
      patchableTextFileOffset: sealed.patchableTextFileOffset,
      patchableRodataFileOffset: sealed.patchableRodataFileOffset,
      patchableCiphertextFileOffset: sealed.patchableCiphertextFileOffset,
      absOutPath: path.resolve(outBinPath),
      outputBytes: outBuf.length,
      outputSha256: outputSha,
      entropyBitsPerByte: shannonEntropy(outBuf),
    };
    recordArtifact(vault, keysPath, registry, meta);
    return meta;
  }

  if (cls.engine === "glb-dual") {
    const vspkOutPath = outPath.endsWith(".vs3d") ? `${outPath}.vspk3` : outPath;
    const vs3dOutPath = outPath.endsWith(".vs3d")
      ? outPath
      : vspkOutPath.endsWith(".vspk3")
        ? `${vspkOutPath.slice(0, -6)}.vs3d`
        : `${vspkOutPath}.vs3d`;

    const glbSealRes = sealVspk3V2File(
      vault.masterKeyHex,
      "spatial-3d",
      assetId,
      context,
      inFile,
      vspkOutPath,
      { nativeCliBin, preferNative, plainBuf }
    );
    const vspkStats = fileStatsSha256AndEntropy(vspkOutPath);
    const vspkMeta = {
      ...common,
      engine: "vspk3",
      vaultBackend: glbSealRes.backend,
      domain: "spatial-3d",
      absOutPath: path.resolve(vspkOutPath),
      outputBytes: vspkStats.bytes,
      outputSha256: vspkStats.sha256,
      entropyBitsPerByte: vspkStats.entropyBitsPerByte,
    };
    recordArtifact(vault, keysPath, registry, vspkMeta);

    const cooked = spatial3dProduct.cookGlbToProtectedStream({
      authority,
      modelId: assetId,
      origin: context,
      glbBytes: plainBuf,
    });
    writeAtomicPrivate(vs3dOutPath, cooked.vspkBytes, 0o600);

    const refDir = path.join(path.dirname(keysPath), "refs");
    fs.mkdirSync(refDir, { recursive: true, mode: 0o700 });
    const assetHash = sha256Buf(Buffer.from(assetId, "utf8")).slice(0, 16);
    const ownerRefPath = path.join(refDir, `${assetHash}.owner_ref.bin`);
    const ownerRefBuf = Buffer.from(
      cooked.ownerReferencePositionsInt16.buffer,
      cooked.ownerReferencePositionsInt16.byteOffset,
      cooked.ownerReferencePositionsInt16.byteLength
    );
    writeAtomicPrivate(ownerRefPath, ownerRefBuf, 0o600);

    const vs3dSha = sha256Buf(cooked.vspkBytes);
    const vs3dMeta = {
      ...common,
      engine: "cook-glb-vs3d",
      domain: "spatial-3d",
      absOutPath: path.resolve(vs3dOutPath),
      outputBytes: cooked.vspkBytes.length,
      coords: cooked.ownerReferencePositionsInt16.length,
      ownerRefPath,
      companionVspk3Path: path.resolve(vspkOutPath),
      outputSha256: vs3dSha,
      entropyBitsPerByte: shannonEntropy(cooked.vspkBytes),
    };
    recordArtifact(vault, keysPath, registry, vs3dMeta);
    return {
      ...vspkMeta,
      companionVs3d: vs3dMeta,
    };
  }

  if (standalone) {
    throw new Error(
      "STANDALONE_UNSUPPORTED: VSPK3 v2 sealed containers require key material at runtime ('vs run'); remove --standalone."
    );
  }
  const sealRes = sealVspk3V2File(
    vault.masterKeyHex,
    cls.domain,
    assetId,
    context,
    inFile,
    outPath,
    { nativeCliBin, preferNative, plainBuf }
  );
  const outStats = fileStatsSha256AndEntropy(outPath);
  const meta = {
    ...common,
    engine: cls.engine === "vspk3-exec" ? "vspk3-exec" : "vspk3",
    vaultBackend: sealRes.backend,
    standalone: false,
    absOutPath: path.resolve(outPath),
    outputBytes: outStats.bytes,
    outputSha256: outStats.sha256,
    entropyBitsPerByte: outStats.entropyBitsPerByte,
  };
  recordArtifact(vault, keysPath, registry, meta);
  return meta;
}

async function protectTarget(inputPath, opts = {}) {
  const absIn = path.resolve(inputPath);
  if (!fs.existsSync(absIn)) {
    throw new Error(`Input path does not exist: ${absIn}`);
  }
  if (Boolean(opts.standalone)) {
    throw new Error(
      "STANDALONE_UNSUPPORTED: VSPK3 v2 sealed executables require key material via 'vs run'; remove --standalone."
    );
  }
  const st = fs.statSync(absIn);
  const isDir = st.isDirectory();
  const context = opts.context !== undefined ? opts.context : "vibeslayer:auto";
  const standalone = false;

  const keysPath = resolveDefaultKeysPath(absIn, opts);
  const projectRoot = isDir ? absIn : path.dirname(absIn);
  const vault = loadOrCreateVault(keysPath, projectRoot, {
    ...opts,
    createGitignore: isDir,
  });
  const authority = buildAuthorityFromVault(vault);
  const registry = loadWorkspaceRegistry(opts);
  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!isDir) {
    const plainBuf = fs.readFileSync(absIn);
    const cls = classifyFile(absIn, path.basename(absIn), plainBuf, {
      isDirectoryMode: false,
      sealAll: true,
      forceVault: Boolean(opts.forceVault),
      nativeElf: Boolean(opts.nativeElf),
      nativeBin: Boolean(opts.nativeBin),
    });
    const outPath = opts.outPath
      ? path.resolve(opts.outPath)
      : defaultSingleFileOutPath(absIn, cls.engine);
    if (isSameFilesystemTarget(absIn, outPath)) {
      throw new Error("Refusing to overwrite input file in-place; choose a different --out path.");
    }
    const res = protectOneFile({
      inFile: absIn,
      relPath: path.basename(absIn),
      outPath,
      cls,
      vault,
      authority,
      keysPath,
      registry,
      context,
      standalone,
      hardening: opts.hardening,
      snapshotBuf: plainBuf,
      nativeCliBin,
      preferNative: opts.preferNative,
    });
    ensureExternalVaultReference(res.absOutPath, keysPath, false);
    if (res.companionVs3d?.absOutPath) {
      ensureExternalVaultReference(res.companionVs3d.absOutPath, keysPath, false);
    }
    const selfCheck = await testProtectedTarget(outPath, {
      keysFile: keysPath,
      registryPath: registry.regPath,
    });
    if (!selfCheck.ok) {
      throw new Error(`Auto-verification failed for ${outPath}`);
    }
    const { leaseKeyHex: _redactedLease, ...publicArtifact } = res;
    void _redactedLease;
    return {
      ok: true,
      mode: "file",
      inputPath: absIn,
      outputPath: outPath,
      companionVs3dPath: res.companionVs3d ? res.companionVs3d.absOutPath : null,
      keysFile: keysPath,
      engine: res.engine,
      domain: res.domain,
      standalone,
      secretWarnings: res.secretWarnings,
      selfCheck,
      artifact: publicArtifact,
    };
  }

  const outDir = opts.outPath ? path.resolve(opts.outPath) : `${absIn}-protected`;
  if (outDir === absIn) {
    throw new Error("Output directory must differ from input directory.");
  }
  fs.mkdirSync(outDir, { recursive: true });
  const excluded = new Set([fs.realpathSync(outDir)]);
  const entries = walkRepoFiles(absIn, excluded);

  const manifestFiles = [];
  const allSecretWarnings = [];
  const counts = {
    total: 0,
    vspk3: 0,
    vspk3Exec: 0,
    nativeElf: 0,
    nativeBin: 0,
    nativeVault: 0,
    vs3d: 0,
    publicCopied: 0,
  };

  /* Plan all directory outputs and verify zero destination or file-vs-directory conflicts BEFORE writing. */
  const foldCase = isDirectoryCaseInsensitive(outDir);
  const normDestKey = (p) => (foldCase ? path.resolve(p).toLowerCase() : path.resolve(p));
  const rootOutKey = normDestKey(outDir);
  const planned = [];
  const fileDestKeys = new Set();
  const dirPrefixKeys = new Set();
  for (const ent of entries) {
    const buf = fs.readFileSync(ent.fullPath);
    const cls = classifyFile(ent.fullPath, ent.relPath, buf, {
      isDirectoryMode: true,
      sealAll: Boolean(opts.sealAll),
      forceVault: false,
      nativeElf: Boolean(opts.nativeElf),
      nativeBin: Boolean(opts.nativeBin),
    });
    allSecretWarnings.push(...cls.secrets);

    let destPath = path.join(outDir, ent.relPath);
    if (cls.engine === "vspk3" || cls.engine === "glb-dual") destPath = `${destPath}.vspk3`;
    else if (cls.engine !== "copy-public") destPath = defaultSingleFileOutPath(destPath, cls.engine);

    const reserveOutputPath = (targetOut) => {
      const destKey = normDestKey(targetOut);
      if (fileDestKeys.has(destKey) || dirPrefixKeys.has(destKey)) {
        throw new Error(`DUPLICATE_OUTPUT_PATH: multiple inputs map to or collide with ${targetOut}`);
      }
      let cur = path.dirname(path.resolve(targetOut));
      while (cur && cur !== path.dirname(cur)) {
        const k = normDestKey(cur);
        if (k === rootOutKey) break;
        if (fileDestKeys.has(k)) {
          throw new Error(`DUPLICATE_OUTPUT_PATH: output directory prefix collides with file ${cur}`);
        }
        dirPrefixKeys.add(k);
        cur = path.dirname(cur);
      }
      fileDestKeys.add(destKey);
    };

    reserveOutputPath(destPath);
    if (cls.engine === "glb-dual") {
      const vs3dDest = destPath.endsWith(".vspk3") ? `${destPath.slice(0, -6)}.vs3d` : `${destPath}.vs3d`;
      reserveOutputPath(vs3dDest);
    }
    planned.push({ ent, buf, cls, destPath });
  }

  for (const { ent, buf, cls, destPath } of planned) {
    const res = protectOneFile({
      inFile: ent.fullPath,
      relPath: ent.relPath,
      outPath: destPath,
      cls,
      vault,
      authority,
      keysPath,
      registry,
      context,
      standalone,
      hardening: opts.hardening,
      snapshotBuf: buf,
      nativeCliBin,
      preferNative: opts.preferNative,
    });

    counts.total++;
    if (res.engine === "copy-public") counts.publicCopied++;
    else if (res.engine === "vspk3-exec") counts.vspk3Exec++;
    else if (res.engine === "native-elf") counts.nativeElf++;
    else if (res.engine === "native-bin") counts.nativeBin++;
    else if (res.engine === "native-vault") counts.nativeVault++;
    else counts.vspk3++;

    manifestFiles.push({
      relPath: ent.relPath,
      outRelPath: path.relative(outDir, res.absOutPath).replace(/\\/g, "/"),
      engine: res.engine,
      domain: res.domain,
      assetId: res.assetId,
      context,
      standalone: Boolean(res.standalone),
      inputBytes: res.inputBytes,
      outputBytes: res.outputBytes,
      outputSha256: res.outputSha256,
      entropyBitsPerByte: res.entropyBitsPerByte,
    });

    if (res.companionVs3d) {
      counts.vs3d++;
      manifestFiles.push({
        relPath: ent.relPath,
        outRelPath: path.relative(outDir, res.companionVs3d.absOutPath).replace(/\\/g, "/"),
        engine: res.companionVs3d.engine,
        domain: res.companionVs3d.domain,
        assetId: res.companionVs3d.assetId,
        context,
        inputBytes: res.companionVs3d.inputBytes,
        outputBytes: res.companionVs3d.outputBytes,
        outputSha256: res.companionVs3d.outputSha256,
        entropyBitsPerByte: res.companionVs3d.entropyBitsPerByte,
      });
    }
  }

  const manifestPath = path.join(outDir, "vibeslayer.manifest.json");
  fs.writeFileSync(
    manifestPath,
    JSON.stringify(
      {
        version: CONFIG.VERSION,
        generatedAt: new Date().toISOString(),
        context,
        standalone,
        counts,
        files: manifestFiles,
      },
      null,
      2
    )
  );

  ensureExternalVaultReference(outDir, keysPath, true);

  const selfCheck = await testProtectedTarget(outDir, {
    keysFile: keysPath,
    registryPath: registry.regPath,
  });
  if (!selfCheck.ok) {
    throw new Error(`Auto-verification failed for directory ${outDir}`);
  }

  return {
    ok: true,
    mode: "directory",
    inputPath: absIn,
    outputDir: outDir,
    manifestPath,
    keysFile: keysPath,
    counts,
    secretWarnings: allSecretWarnings,
    selfCheck,
  };
}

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

function testVspk3File({ buf, entry, vault }) {
  const checks = {
    entropyBitsPerByte: shannonEntropy(buf),
    entropyOk: shannonEntropy(buf) >= 7.0,
    noPlaintextMagic:
      !buf.includes(Buffer.from("\x00asm")) &&
      !buf.includes(Buffer.from("glTF")) &&
      !buf.includes(Buffer.from("PRIVATE KEY-----")) &&
      !buf.includes(Buffer.from("VSPK1")) &&
      !buf.includes(Buffer.from("VSPK2")),
  };

  if (!vault?.masterKeyHex || !entry?.assetId) {
    checks.authenticated = false;
    return { ok: false, type: entry?.engine || "vspk3", checks };
  }

  const tampered = Buffer.from(buf);
  tampered[tampered.length - 1] ^= 0x01;
  let tamperRejected = false;
  try {
    unsealVspk3V2Buffer(
      vault.masterKeyHex,
      entry.domain || "asset",
      entry.assetId,
      entry.context || "",
      tampered
    );
  } catch {
    tamperRejected = true;
  }
  checks.tamperRejected = tamperRejected;

  let wrongAssetRejected = false;
  try {
    unsealVspk3V2Buffer(
      vault.masterKeyHex,
      entry.domain || "asset",
      `${entry.assetId}__wrong`,
      entry.context || "",
      buf
    );
  } catch {
    wrongAssetRejected = true;
  }
  checks.wrongAssetRejected = wrongAssetRejected;

  try {
    const recovered = unsealVspk3V2Buffer(
      vault.masterKeyHex,
      entry.domain || "asset",
      entry.assetId,
      entry.context || "",
      buf
    );
    const recSha = sha256Buf(recovered);
    recovered.fill(0);
    checks.roundTripUnsealOk = !entry.originalSha256 || recSha === entry.originalSha256;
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

async function testProtectedTarget(targetPath, opts = {}) {
  const ctx = resolveKnownMetadata(targetPath, opts);
  const absTarget = ctx.absTarget;
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Protected target does not exist: ${absTarget}`);
  }
  const st = fs.statSync(absTarget);

  if (!st.isDirectory()) {
    const buf = fs.readFileSync(absTarget);
    const regEngine = ctx.entry?.engine || null;
    let report;
    if (regEngine === "native-elf" || regEngine === "native-bin") {
      report = testNativeElf({ filePath: absTarget, buf, entry: ctx.entry });
    } else if (regEngine === "native-vault") {
      report = testNativeVaultElf({ filePath: absTarget, buf, entry: ctx.entry });
    } else if (regEngine === "cook-glb-vs3d" || (!regEngine && absTarget.endsWith(".vs3d"))) {
      report = testVs3dFile({ buf, entry: ctx.entry, vault: ctx.vault });
    } else if (regEngine === "vspk3" || regEngine === "vspk3-exec") {
      report = testVspk3File({ buf, entry: ctx.entry, vault: ctx.vault });
    } else if (
      isRunnableElf64(buf, path.basename(absTarget)) ||
      isNativeBinaryCandidate(buf, path.basename(absTarget)) !== null
    ) {
      report = testNativeVaultElf({ filePath: absTarget, buf, entry: ctx.entry });
    } else {
      report = testVspk3File({ buf, entry: ctx.entry, vault: ctx.vault });
    }
    return { ok: report.ok, mode: "file", targetPath: absTarget, ...report };
  }

  const manifestPath = path.join(absTarget, "vibeslayer.manifest.json");
  const manifest = loadJsonIfExists(manifestPath);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error(`No vibeslayer.manifest.json found in directory: ${absTarget}`);
  }

  const fileReports = [];
  for (const mf of manifest.files) {
    let fPath;
    try {
      fPath = resolveContainedPath(absTarget, mf.outRelPath);
    } catch {
      fileReports.push({ relPath: String(mf?.outRelPath || ""), ok: false, error: "PATH_TRAVERSAL_BLOCKED" });
      continue;
    }
    if (!fs.existsSync(fPath)) {
      fileReports.push({ relPath: mf.outRelPath, ok: false, error: "MISSING_FILE" });
      continue;
    }
    if (mf.engine === "copy-public") {
      fileReports.push({ relPath: mf.outRelPath, ok: true, type: "copy-public" });
      continue;
    }
    const fCtx = resolveKnownMetadata(fPath, opts);
    const buf = fs.readFileSync(fPath);
    let rep;
    if (mf.engine === "native-elf" || mf.engine === "native-bin") {
      rep = testNativeElf({ filePath: fPath, buf, entry: fCtx.entry });
    } else if (mf.engine === "native-vault") {
      rep = testNativeVaultElf({ filePath: fPath, buf, entry: fCtx.entry });
    } else if (mf.engine === "cook-glb-vs3d") {
      rep = testVs3dFile({ buf, entry: fCtx.entry, vault: fCtx.vault });
    } else {
      rep = testVspk3File({ buf, entry: fCtx.entry, vault: fCtx.vault });
    }
    fileReports.push({ relPath: mf.outRelPath, ...rep });
  }

  return {
    ok: fileReports.length > 0 && fileReports.every((r) => r.ok),
    mode: "directory",
    targetPath: absTarget,
    testedCount: fileReports.length,
    files: fileReports,
  };
}

function sanitizeRuntimeEnv(rawEnv) {
  const clean = {};
  for (const [k, v] of Object.entries(rawEnv || {})) {
    const up = k.toUpperCase();
    if (
      up.startsWith("LD_") ||
      up.startsWith("DYLD_") ||
      up === "VS_LEASE_FD" ||
      up === "GCONV_PATH" ||
      up === "GLIBC_TUNABLES" ||
      up === "LOCPATH" ||
      up === "HOSTALIASES" ||
      up === "NODE_OPTIONS" ||
      up === "BASH_ENV" ||
      up === "ENV" ||
      up === "IFS" ||
      up === "CDPATH" ||
      up === "PYTHONPATH" ||
      up === "PERL5OPT" ||
      up === "RUBYOPT" ||
      up === "COR_ENABLE_PROFILING" ||
      up === "CORECLR_ENABLE_PROFILING" ||
      up === "DOTNET_STARTUP_HOOKS" ||
      up === "COMPLUS_ENABLEDIAGNOSTICS" ||
      up === "NLSPATH" ||
      up === "RESOLV_HOST_CONF" ||
      up === "GETCONF_DIR" ||
      up === "PYTHONSTARTUP" ||
      up === "JAVA_TOOL_OPTIONS" ||
      up === "_JAVA_OPTIONS" ||
      up.startsWith("MALLOC")
    ) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

function spawnProtectedAsync(targetPath, passArgs = [], opts = {}) {
  const absFile = path.resolve(targetPath);
  if (!fs.existsSync(absFile)) {
    return Promise.reject(new Error(`Executable not found: ${absFile}`));
  }

  let fileBuf;
  try {
    fileBuf = fs.readFileSync(absFile);
  } catch (err) {
    return Promise.reject(err);
  }
  const actualSha = sha256Buf(fileBuf);

  const ctx = opts.entryOverride
    ? { absTarget: absFile, targetSha: actualSha, entry: opts.entryOverride, vault: opts.vaultOverride || null }
    : resolveKnownMetadata(targetPath, opts);

  if (!ctx.entry || typeof ctx.entry.outputSha256 !== "string" || ctx.entry.outputSha256 !== actualSha) {
    return Promise.reject(
      new Error(
        `ARTIFACT_DIGEST_MISMATCH: ${absFile} does not match any registered protected artifact SHA-256.`
      )
    );
  }

  const cleanEnv = sanitizeRuntimeEnv(opts.env || process.env);

  const spawnVerifiedBufferInPrivateDir = (
    execBytes,
    execName,
    spawnArgs,
    stdinText = null,
    leaseFdText = null
  ) => {
    const runDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-exec-"));
    let handedOff = false;
    const cleanup = () => {
      try {
        fs.rmSync(runDir, { recursive: true, force: true });
      } catch {}
    };
    try {
      fs.chmodSync(runDir, 0o700);
      const rawBase = path.basename(execName || (process.platform === "win32" ? "run.exe" : "run.bin"));
      let safeBase = !rawBase || rawBase === "." || rawBase === ".." || !/^[a-zA-Z0-9._-]+$/.test(rawBase)
        ? (process.platform === "win32" ? "run.exe" : "run.bin")
        : rawBase;
      if (process.platform === "win32" && !safeBase.toLowerCase().endsWith(".exe")) {
        safeBase = `${safeBase}.exe`;
      }
      const binPath = path.join(runDir, safeBase);
      fs.writeFileSync(binPath, execBytes, { mode: 0o700 });
      execBytes.fill(0);

      const hasExtraStdin = opts.stdinInput !== undefined && opts.stdinInput !== null;
      const pipeParentStdin = stdinText !== null && !hasExtraStdin && !opts.capture;
      let stdioCfg;
      if (leaseFdText !== null) {
        stdioCfg = [
          hasExtraStdin ? "pipe" : opts.capture ? "ignore" : "inherit",
          opts.capture ? "pipe" : "inherit",
          opts.capture ? "pipe" : "inherit",
          "pipe",
        ];
      } else if (stdinText !== null || hasExtraStdin) {
        stdioCfg = ["pipe", opts.capture ? "pipe" : "inherit", opts.capture ? "pipe" : "inherit"];
      } else {
        stdioCfg = opts.capture ? ["ignore", "pipe", "pipe"] : "inherit";
      }

      const child = spawn(binPath, spawnArgs, {
        env: cleanEnv,
        stdio: stdioCfg,
      });
      if (leaseFdText !== null && child.stdio[3]) {
        child.stdio[3].on("error", () => {});
        child.stdio[3].end(leaseFdText, "utf8");
        if (hasExtraStdin && child.stdin) {
          child.stdin.on("error", () => {});
          child.stdin.end(opts.stdinInput);
        }
      } else if (stdinText !== null && child.stdin) {
        child.stdin.on("error", () => {});
        child.stdin.write(stdinText, "utf8");
        if (hasExtraStdin) {
          child.stdin.end(opts.stdinInput);
        } else if (pipeParentStdin) {
          process.stdin.pipe(child.stdin);
        } else {
          child.stdin.end();
        }
      } else if (hasExtraStdin && child.stdin) {
        child.stdin.on("error", () => {});
        child.stdin.end(opts.stdinInput);
      }
      handedOff = true;
      return new Promise((resolve, reject) => {
        let stdout = "";
        let stderr = "";
        const unpipeStdin = () => {
          if (pipeParentStdin && child.stdin) {
            try {
              process.stdin.unpipe(child.stdin);
            } catch {}
          }
        };
        if (opts.capture) {
          child.stdout.on("data", (d) => (stdout += d));
          child.stderr.on("data", (d) => (stderr += d));
        }
        child.on("error", (err) => {
          unpipeStdin();
          cleanup();
          reject(err);
        });
        child.on("close", (code, signal) => {
          unpipeStdin();
          cleanup();
          resolve({ status: code ?? 1, signal, stdout, stderr });
        });
      });
    } catch (err) {
      return Promise.reject(err);
    } finally {
      execBytes.fill(0);
      if (!handedOff) {
        cleanup();
      }
    }
  };

  if (ctx.entry.engine === "native-elf" || ctx.entry.engine === "native-bin") {
    if (!ctx.entry.leaseKeyHex) {
      return Promise.reject(new Error(`No lease key found for ${absFile}`));
    }
    if (process.platform === "win32") {
      return spawnVerifiedBufferInPrivateDir(
        Buffer.from(fileBuf),
        ctx.entry.originalName || "sealed.exe",
        ["--stdin", "--", ...passArgs],
        `${ctx.entry.leaseKeyHex}\n`
      );
    }
    return spawnVerifiedBufferInPrivateDir(
      Buffer.from(fileBuf),
      ctx.entry.originalName || "sealed.bin",
      ["--vs-lease-fd", "3", "--", ...passArgs],
      null,
      `${ctx.entry.leaseKeyHex}\n`
    );
  }

  if (ctx.entry.engine === "native-vault") {
    if (!ctx.entry.leaseKeyHex) {
      return Promise.reject(new Error(`No lease key found for ${absFile}`));
    }
    return spawnVerifiedBufferInPrivateDir(
      Buffer.from(fileBuf),
      ctx.entry.originalName || "vault.bin",
      ["--stdin", ...passArgs],
      `${ctx.entry.leaseKeyHex}\n`
    );
  }

  if (!ctx.vault?.masterKeyHex) {
    return Promise.reject(
      new Error(`No keys/metadata found for ${absFile}. Pass --keys <path/to/.vibeslayer/keys.json>.`)
    );
  }

  let plainExe;
  try {
    plainExe = unsealVspk3V2Buffer(
      ctx.vault.masterKeyHex,
      ctx.entry.domain || "native",
      ctx.entry.assetId,
      ctx.entry.context || "",
      fileBuf
    );
    if (ctx.entry.originalSha256 && sha256Buf(plainExe) !== ctx.entry.originalSha256) {
      plainExe.fill(0);
      throw new Error(`Plaintext SHA-256 mismatch for ${absFile}`);
    }
  } catch (err) {
    if (plainExe) plainExe.fill(0);
    return Promise.reject(err);
  }

  return spawnVerifiedBufferInPrivateDir(
    plainExe,
    ctx.entry.originalName || "run.bin",
    passArgs
  );
}

function unsealVerifiedAtomic(masterKeyHex, domain, assetId, context, srcFile, destFile, expectedSha, opts) {
  const absDest = path.resolve(destFile);
  const dir = path.dirname(absDest);
  fs.mkdirSync(dir, { recursive: true });
  const tmpOut = path.join(
    dir,
    `.${path.basename(absDest)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.vsunseal`
  );
  const outMode = opts.mode ?? 0o600;
  let renamed = false;
  try {
    const unsealRes = unsealVspk3V2File(
      masterKeyHex,
      domain,
      assetId,
      context,
      srcFile,
      tmpOut,
      { ...opts, mode: 0o600 }
    );
    const actualSha = sha256File(tmpOut);
    if (expectedSha && actualSha !== expectedSha) {
      throw new Error(`SHA-256 mismatch on unsealed output ${absDest}`);
    }
    if (process.platform !== "win32" && outMode !== 0o600) {
      fs.chmodSync(tmpOut, outMode);
    }
    fs.renameSync(tmpOut, absDest);
    renamed = true;
    return { unsealRes, actualSha };
  } finally {
    if (!renamed) {
      try {
        fs.unlinkSync(tmpOut);
      } catch {}
    }
  }
}

function unsealTarget(targetPath, opts = {}) {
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
    if (!ctx.vault?.masterKeyHex || !ctx.entry) {
      throw new Error(`No keys/metadata found for ${absTarget}. Pass --keys <path/to/.vibeslayer/keys.json>.`);
    }
    if (ctx.entry.engine === "native-vault" || ctx.entry.engine === "native-elf" || ctx.entry.engine === "native-bin") {
      throw new Error(
        `${absTarget} is a hardened native binary (${ctx.entry.engine}). Run it with 'vs run' instead of unsealing to disk.`
      );
    }
    const defaultOut = opts.outPath
      ? path.resolve(opts.outPath)
      : absTarget.endsWith(".vspk3")
        ? `${absTarget.slice(0, -6)}.unsealed`
        : `${absTarget}.unsealed`;
    const outMode = ctx.entry.engine === "vspk3-exec" ? 0o700 : 0o600;
    const { unsealRes, actualSha: restoredSha } = unsealVerifiedAtomic(
      ctx.vault.masterKeyHex,
      ctx.entry.domain || "asset",
      ctx.entry.assetId,
      ctx.entry.context || "",
      absTarget,
      defaultOut,
      ctx.entry.originalSha256,
      { mode: outMode, nativeCliBin, preferNative: opts.preferNative }
    );
    return {
      ok: true,
      mode: "file",
      outputPath: defaultOut,
      vaultBackend: unsealRes.backend,
      sha256: restoredSha,
      verifiedSha256Match: !ctx.entry.originalSha256 || restoredSha === ctx.entry.originalSha256,
    };
  }

  const manifestPath = path.join(absTarget, "vibeslayer.manifest.json");
  const manifest = loadJsonIfExists(manifestPath);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error(`No vibeslayer.manifest.json found in ${absTarget}`);
  }
  if (!ctx.vault?.masterKeyHex) {
    throw new Error(`No keys.json found for ${absTarget}. Pass --keys <path/to/.vibeslayer/keys.json>.`);
  }

  const destDir = opts.outPath
    ? path.resolve(opts.outPath)
    : absTarget.endsWith("-protected")
      ? `${absTarget.slice(0, -10)}-unsealed`
      : `${absTarget}-unsealed`;
  fs.mkdirSync(destDir, { recursive: true });

  const restored = [];
  const skippedExecutables = [];
  for (const mf of manifest.files) {
    const srcFile = resolveContainedPath(absTarget, mf.outRelPath);
    if (mf.engine === "cook-glb-vs3d") {
      continue;
    }
    const dstFile = resolveContainedPath(destDir, mf.relPath);
    fs.mkdirSync(path.dirname(dstFile), { recursive: true });
    if (mf.engine === "copy-public") {
      fs.copyFileSync(srcFile, dstFile);
      restored.push({ relPath: mf.relPath, status: "copied", sha256Match: true });
      continue;
    }
    if (mf.engine === "native-vault" || mf.engine === "native-elf" || mf.engine === "native-bin") {
      skippedExecutables.push({
        relPath: mf.relPath,
        outRelPath: mf.outRelPath,
        engine: mf.engine,
        status: "hardened-executable-kept-protected",
      });
      continue;
    }
    const fCtx = resolveKnownMetadata(srcFile, { ...opts, keysFile: ctx.keysPath || opts.keysFile });
    const outMode = mf.engine === "vspk3-exec" ? 0o700 : 0o600;
    const expectedSha = fCtx.entry?.originalSha256;
    const { actualSha } = unsealVerifiedAtomic(
      ctx.vault.masterKeyHex,
      mf.domain || "asset",
      mf.assetId,
      mf.context || "",
      srcFile,
      dstFile,
      expectedSha,
      { mode: outMode, nativeCliBin, preferNative: opts.preferNative }
    );
    restored.push({
      relPath: mf.relPath,
      status: "unsealed",
      sha256Match: !expectedSha || actualSha === expectedSha,
    });
  }

  return {
    ok: true,
    mode: "directory",
    outputDir: destDir,
    restoredCount: restored.length,
    skippedExecutables,
    restored,
  };
}

function watermarkModel(vs3dPath, opts = {}) {
  const ctx = resolveKnownMetadata(vs3dPath, opts);
  const absModel = ctx.absTarget;
  if (!ctx.vault?.masterKeyHex || !ctx.entry?.assetId) {
    throw new Error(`No keys/metadata found for ${absModel}. Pass --keys <path/to/.vibeslayer/keys.json>.`);
  }
  let wmIdHex = opts.wmIdHex;
  const buyer = opts.buyer || null;
  const masterKey = Buffer.from(ctx.vault.masterKeyHex, "hex");

  try {
    if (!wmIdHex) {
      wmIdHex = buyer
        ? crypto
            .createHmac("sha256", masterKey)
            .update(`VS_BUYER_WM64|${buyer}`)
            .digest("hex")
            .slice(0, 16)
        : crypto.randomBytes(8).toString("hex");
    }
    if (!/^[0-9a-f]{16}$/i.test(wmIdHex)) {
      throw new Error("--id must be 16 hex characters (64-bit watermark ID)");
    }
    wmIdHex = wmIdHex.toLowerCase();

    const vspkBytes = fs.readFileSync(absModel);
    const assetKey = deriveAssetKey32(masterKey, "spatial-3d", ctx.entry.assetId, ctx.entry.context || "");
    let plain;
    try {
      plain = unpackVspk({
        vspkBytes,
        key32: assetKey,
        expectedDomain: "spatial-3d",
        expectedOrigin: ctx.entry.context || "",
      });
    } finally {
      assetKey.fill(0);
    }

    const descLen = plain.readUInt32LE(4);
    const posByteLen = plain.readUInt32LE(8);
    const posStart = 16 + descLen;
    const alignedPos = Buffer.from(plain.subarray(posStart, posStart + posByteLen));
    plain.fill(0);
    const basePositions = new Int16Array(alignedPos.buffer, alignedPos.byteOffset, posByteLen / 2);

    const emb = spatial3dProduct.embedLeaseWatermark64({
      masterKey,
      modelId: ctx.entry.assetId,
      positionsInt16: basePositions,
      watermarkIdHex: wmIdHex,
    });

    const outPositions = opts.outPath
      ? path.resolve(opts.outPath)
      : `${absModel}.${wmIdHex}.positions.bin`;
    const outBuf = Buffer.from(
      emb.positionsInt16.buffer,
      emb.positionsInt16.byteOffset,
      emb.positionsInt16.byteLength
    );
    writeAtomicPrivate(outPositions, outBuf, 0o600);

    if (buyer && ctx.keysPath) {
      ctx.vault.buyers = ctx.vault.buyers || {};
      ctx.vault.buyers[wmIdHex] = buyer;
      const posSha = sha256Buf(outBuf);
      ctx.vault.watermarks = ctx.vault.watermarks || {};
      ctx.vault.watermarks[posSha] = {
        assetId: ctx.entry.assetId,
        ownerRefPath: ctx.entry.ownerRefPath,
        wmIdHex,
        buyer,
        coords: emb.positionsInt16.length,
      };
      writePrivateJson(ctx.keysPath, ctx.vault);
      if (ctx.registry && ctx.registry.regPath) {
        ctx.registry.data.watermarks[posSha] = {
          keysFile: ctx.keysPath,
          assetId: ctx.entry.assetId,
          ownerRefPath: ctx.entry.ownerRefPath,
          wmIdHex,
          buyer,
          coords: emb.positionsInt16.length,
        };
        saveWorkspaceRegistry(ctx.registry.regPath, ctx.registry.data);
      }
    }

    return {
      ok: true,
      modelPath: absModel,
      outPositions,
      wmIdHex,
      buyer,
      coords: emb.positionsInt16.length,
    };
  } finally {
    masterKey.fill(0);
  }
}

function traceLeakedPositions(capturedPath, opts = {}) {
  const absCap = path.resolve(capturedPath);
  if (!fs.existsSync(absCap)) {
    throw new Error(`Captured positions file not found: ${absCap}`);
  }
  const capBuf = fs.readFileSync(absCap);
  if (capBuf.length < 2 || (capBuf.length & 1) !== 0) {
    throw new Error(`Invalid int16 positions capture (byte length ${capBuf.length} must be a positive even number)`);
  }
  const capSha = sha256Buf(capBuf);
  const capCoords = capBuf.length / 2;

  let modelCtx = opts.modelPath ? resolveKnownMetadata(opts.modelPath, opts) : null;
  if ((!modelCtx || !modelCtx.vault || !modelCtx.entry?.ownerRefPath) && opts.keysFile) {
    const absKeys = path.resolve(opts.keysFile);
    const kv = loadJsonIfExists(absKeys);
    if (kv && kv.masterKeyHex) {
      const wmHit = kv.watermarks && Object.hasOwn(kv.watermarks, capSha) ? kv.watermarks[capSha] : null;
      if (wmHit && wmHit.ownerRefPath && fs.existsSync(wmHit.ownerRefPath)) {
        modelCtx = {
          vault: kv,
          keysPath: absKeys,
          entry: { assetId: wmHit.assetId, ownerRefPath: wmHit.ownerRefPath },
          registry: loadWorkspaceRegistry(opts),
        };
      } else {
        const candidates = Object.values(kv.artifacts || {}).filter(
          (a) =>
            a.engine === "cook-glb-vs3d" &&
            a.ownerRefPath &&
            fs.existsSync(a.ownerRefPath) &&
            (!a.coords || a.coords === capCoords)
        );
        if (candidates.length > 0) {
          modelCtx = {
            vault: kv,
            keysPath: absKeys,
            entry: candidates[candidates.length - 1],
            registry: loadWorkspaceRegistry(opts),
          };
        }
      }
    }
  }
  if (!modelCtx || !modelCtx.vault || !modelCtx.entry?.ownerRefPath) {
    const reg = loadWorkspaceRegistry(opts);
    const wmHit = reg.data.watermarks && Object.hasOwn(reg.data.watermarks, capSha) ? reg.data.watermarks[capSha] : null;
    if (wmHit && wmHit.keysFile && wmHit.ownerRefPath) {
      modelCtx = {
        vault: loadJsonIfExists(wmHit.keysFile),
        keysPath: wmHit.keysFile,
        entry: { assetId: wmHit.assetId, ownerRefPath: wmHit.ownerRefPath },
        registry: reg,
      };
    } else {
      const candidates = Object.values(reg.data.artifacts || {}).filter(
        (a) =>
          a.engine === "cook-glb-vs3d" &&
          a.ownerRefPath &&
          fs.existsSync(a.ownerRefPath) &&
          (!a.coords || a.coords === capCoords)
      );
      if (candidates.length > 0) {
        const picked = candidates[candidates.length - 1];
        modelCtx = {
          vault: loadJsonIfExists(picked.keysFile),
          keysPath: picked.keysFile,
          entry: picked,
          registry: reg,
        };
      }
    }
  }

  if (!modelCtx?.vault?.masterKeyHex || !modelCtx?.entry?.ownerRefPath) {
    throw new Error(
      "Could not auto-locate model/owner_ref for this capture. Pass --model <file.vs3d> and --keys <keys.json>."
    );
  }

  const masterKey = Buffer.from(modelCtx.vault.masterKeyHex, "hex");
  try {
    const ownerBuf = fs.readFileSync(modelCtx.entry.ownerRefPath);
    const basePos = new Int16Array(
      ownerBuf.buffer.slice(ownerBuf.byteOffset, ownerBuf.byteOffset + ownerBuf.byteLength)
    );
    const capturedPos = new Int16Array(
      capBuf.buffer.slice(capBuf.byteOffset, capBuf.byteOffset + capBuf.byteLength)
    );
    const dec = spatial3dProduct.decodeLeaseWatermark64O1({
      masterKey,
      modelId: modelCtx.entry.assetId,
      basePositionsInt16: basePos,
      capturedPositionsInt16: capturedPos,
    });
    const buyer =
      dec.detected && modelCtx.vault.buyers && Object.hasOwn(modelCtx.vault.buyers, dec.decodedWatermarkIdHex)
        ? modelCtx.vault.buyers[dec.decodedWatermarkIdHex]
        : null;
    return {
      ok: true,
      detected: dec.detected,
      capturedPath: absCap,
      assetId: modelCtx.entry.assetId,
      decodedWatermarkIdHex: dec.decodedWatermarkIdHex,
      buyer,
      meanChipConfidence: dec.meanChipConfidence,
    };
  } finally {
    masterKey.fill(0);
  }
}

function createSampleGlb() {
  const jsonBuf = Buffer.from(
    JSON.stringify({ asset: { version: "2.0" }, buffers: [{ byteLength: 64 }] }),
    "utf8"
  );
  const jsonPad = (4 - (jsonBuf.length % 4)) % 4;
  const paddedJson = Buffer.concat([jsonBuf, Buffer.alloc(jsonPad, 0x20)]);

  const binBuf = Buffer.alloc(64);
  for (let i = 0; i < 64; i += 4) binBuf.writeFloatLE((i - 32) * 0.25, i);

  const totalLen = 12 + 8 + paddedJson.length + 8 + binBuf.length;
  const out = Buffer.alloc(totalLen);
  out.write("glTF", 0, "ascii");
  out.writeUInt32LE(2, 4);
  out.writeUInt32LE(totalLen, 8);
  out.writeUInt32LE(paddedJson.length, 12);
  out.writeUInt32LE(0x4e4f534a, 16);
  paddedJson.copy(out, 20);
  const binOff = 20 + paddedJson.length;
  out.writeUInt32LE(binBuf.length, binOff);
  out.writeUInt32LE(0x004e4942, binOff + 4);
  binBuf.copy(out, binOff + 8);
  return out;
}

function createSampleWasm() {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
  ]);
}

async function runBeginnerDemo(opts = {}) {
  const baseTmp = opts.dirPath
    ? null
    : fs.mkdtempSync(path.join(os.tmpdir(), "vibeslayer-demo-"));
  if (baseTmp) {
    fs.chmodSync(baseTmp, 0o700);
  }
  const demoDir = opts.dirPath ? path.resolve(opts.dirPath) : path.join(baseTmp, "repo");
  const outDir = opts.outPath
    ? path.resolve(opts.outPath)
    : baseTmp
      ? path.join(baseTmp, "repo-protected")
      : `${demoDir}-protected`;
  const restoredDir = baseTmp ? path.join(baseTmp, "repo-restored") : `${demoDir}-restored`;

  fs.mkdirSync(path.join(demoDir, "src"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "compute"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "models"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "assets"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "bin"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "secrets"), { recursive: true });

  fs.writeFileSync(path.join(demoDir, "README.md"), "# Sample Beginner Repo\nPublic README stays readable.\n");
  fs.writeFileSync(
    path.join(demoDir, "src/pricing.js"),
    "export function computePrice(seats) { return seats * 49; }\n"
  );
  fs.writeFileSync(
    path.join(demoDir, ".env"),
    "STRIPE_SECRET_KEY=sk-proj-demo_0123456789abcdefghijklmnopqrstuvwxyz\n"
  );
  fs.writeFileSync(path.join(demoDir, "secrets/api.vault"), "VAULT_MASTER_SEED_DEMO_2026");
  fs.writeFileSync(path.join(demoDir, "compute/kernel.wasm"), createSampleWasm());
  fs.writeFileSync(path.join(demoDir, "assets/character.glb"), createSampleGlb());

  const weights = Buffer.alloc(1024);
  for (let i = 0; i < weights.length; i += 4) weights.writeFloatLE((i / 4) * 0.125, i);
  fs.writeFileSync(path.join(demoDir, "models/weights.safetensors"), weights);

  const srcC = path.join(demoDir, "bin/license_tool.c");
  const binName = process.platform === "win32" ? "license_tool.exe" : "license_tool";
  const binExe = path.join(demoDir, "bin", binName);
  fs.writeFileSync(
    srcC,
    '#include <stdio.h>\nint main(int argc, char **argv){ printf("DEMO_ELF_OK seats=%s\\n", argc>1?argv[1]:"1"); return 0; }\n'
  );
  if (process.platform === "win32") {
    execFileSync("clang", ["--target=x86_64-pc-windows-msvc", "-O2", "-D_CRT_SECURE_NO_WARNINGS", srcC, "-o", binExe]);
  } else if (process.platform === "darwin") {
    execFileSync("clang", ["-O2", "-fPIE", "-Wl,-pie", srcC, "-o", binExe]);
  } else {
    execFileSync("gcc", ["-O2", "-fPIE", "-pie", srcC, "-o", binExe]);
  }
  fs.unlinkSync(srcC);

  const protectedRes = await protectTarget(demoDir, {
    outPath: outDir,
    registryPath: opts.registryPath,
    noGitignore: opts.noGitignore,
    json: opts.json,
  });

  const runRes = await spawnProtectedAsync(path.join(outDir, "bin", `${binName}.protected`), ["42"], {
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
    capture: true,
  });
  if (runRes.status !== 0 || !runRes.stdout.includes("DEMO_ELF_OK seats=42")) {
    throw new Error(`Demo protected executable failed: status=${runRes.status}`);
  }

  const wmPosPath = path.join(outDir, "alice_positions.bin");
  const wmRes = watermarkModel(path.join(outDir, "assets/character.glb.vs3d"), {
    buyer: "alice@demo.local",
    outPath: wmPosPath,
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
  });
  const traceRes = traceLeakedPositions(wmPosPath, {
    modelPath: path.join(outDir, "assets/character.glb.vs3d"),
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
  });
  if (traceRes.buyer !== "alice@demo.local" || traceRes.decodedWatermarkIdHex !== wmRes.wmIdHex) {
    throw new Error("Demo watermark/trace mismatch");
  }

  const unsealRes = unsealTarget(outDir, {
    outPath: restoredDir,
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
  });
  if (!unsealRes.ok) {
    throw new Error("Demo unseal verification failed");
  }

  return {
    ok: true,
    demoDir,
    protectedDir: outDir,
    restoredDir,
    keysFile: protectedRes.keysFile,
    counts: protectedRes.counts,
    secretWarningsCount: protectedRes.secretWarnings.length,
    selfCheckOk: protectedRes.selfCheck.ok,
    execCheckOutput: runRes.stdout.trim(),
    watermarkBuyer: traceRes.buyer,
    watermarkIdHex: traceRes.decodedWatermarkIdHex,
    unsealedFilesCount: unsealRes.restoredCount,
  };
}

module.exports = {
  WORKSPACE_ROOT,
  NATIVE_BIN,
  ensureNativeBinary,
  sealVspk3V2File,
  unsealVspk3V2File,
  sealVspk3V2Buffer,
  unsealVspk3V2Buffer,
  scanSecretsInBuffer,
  scanTarget,
  protectTarget,
  testProtectedTarget,
  verifyTarget: testProtectedTarget,
  spawnProtectedAsync,
  unsealTarget,
  watermarkModel,
  traceLeakedPositions,
  runBeginnerDemo,
  runDemo: runBeginnerDemo,
  shannonEntropy,
};
