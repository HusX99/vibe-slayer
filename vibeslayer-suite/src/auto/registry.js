"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const {
  CONFIG,
  defineSuitePolicy,
  createLeaseAuthority,
} = require("../core/authority.js");
const { sha256File, writeAtomicPrivate } = require("./vspk3.js");

function resolveRegistryPath(opts = {}) {
  if (opts.registryPath) return path.resolve(opts.registryPath);
  if (process.env.VIBESLAYER_REGISTRY) return path.resolve(process.env.VIBESLAYER_REGISTRY);
  return null;
}

const MANIFEST_SIG_VERSION = "VS_MANIFEST_V1";
const MANIFEST_SIG_PREFIX = `${MANIFEST_SIG_VERSION}|`;
const LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms) {
  Atomics.wait(LOCK_SLEEP_BUF, 0, 0, ms);
}

/**
 * Acquire an atomic `O_CREAT|O_EXCL` (`wx`, `0600`) lockfile beside `keysPath` around a
 * synchronous or async critical section, releasing strictly the lock created by this process.
 */
function withVaultLock(keysPath, fn, opts = {}) {
  const absKeys = path.resolve(keysPath);
  const lockDir = path.dirname(absKeys);
  fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
  const lockPath = `${absKeys}.lock`;
  const timeoutMs = Number.isFinite(opts.lockTimeoutMs) && opts.lockTimeoutMs >= 0 ? opts.lockTimeoutMs : 2000;
  const deadline = Date.now() + timeoutMs;
  const lockToken = `${process.pid}:${crypto.randomBytes(12).toString("hex")}`;

  let acquired = false;
  let createdStat = null;
  while (true) {
    let fd = -1;
    let created = false;
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      created = true;
      createdStat = fs.fstatSync(fd);
      fs.writeFileSync(
        fd,
        JSON.stringify({ token: lockToken, pid: process.pid, acquiredAt: new Date().toISOString() }) + "\n",
        "utf8"
      );
      fs.closeSync(fd);
      fd = -1;
      acquired = true;
      break;
    } catch (err) {
      if (fd !== -1) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
      if (created) {
        try {
          fs.unlinkSync(lockPath);
        } catch {}
      }
      if (err && err.code === "EEXIST" && Date.now() < deadline) {
        sleepSyncMs(25);
        continue;
      }
      if (err && err.code === "EEXIST") {
        throw new Error(
          `VAULT_LOCKED: lockfile already held at ${lockPath} (if no other VibeSlayer process is running, inspect and remove the stale lockfile)`
        );
      }
      throw err;
    }
  }

  const release = () => {
    if (!acquired) return;
    acquired = false;
    let rfd = -1;
    try {
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
      rfd = fs.openSync(lockPath, flags);
      const st = fs.fstatSync(rfd);
      if (
        !st.isFile() ||
        st.size > 4096 ||
        (createdStat && createdStat.ino !== 0 && (st.dev !== createdStat.dev || st.ino !== createdStat.ino))
      ) {
        return;
      }
      const buf = Buffer.allocUnsafe(st.size);
      let off = 0;
      while (off < st.size) {
        const n = fs.readSync(rfd, buf, off, st.size - off, off);
        if (n <= 0) break;
        off += n;
      }
      fs.closeSync(rfd);
      rfd = -1;
      const parsed = JSON.parse(buf.subarray(0, off).toString("utf8"));
      if (parsed && typeof parsed === "object" && parsed.token === lockToken) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // Lockfile already released or replaced by another process
    } finally {
      if (rfd !== -1) {
        try {
          fs.closeSync(rfd);
        } catch {}
      }
    }
  };

  try {
    const res = fn();
    if (res && typeof res.then === "function") {
      return res.finally(release);
    }
    release();
    return res;
  } catch (err) {
    release();
    throw err;
  }
}

function canonicalizeJson(value) {
  if (value !== null && typeof value === "object" && typeof value.toJSON === "function") {
    value = value.toJSON();
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("MANIFEST_CANONICAL_ERROR: non-finite number is not allowed in signed manifests");
    }
    return JSON.stringify(value);
  }
  if (t === "string" || t === "boolean") {
    return JSON.stringify(value);
  }
  if (t !== "object") {
    throw new Error(`MANIFEST_CANONICAL_ERROR: unsupported value type '${t}' in signed manifest`);
  }
  if (Array.isArray(value)) {
    return `[${value.map((el) => (el === undefined ? "null" : canonicalizeJson(el))).join(",")}]`;
  }
  if (Object.hasOwn(value, "__proto__")) {
    throw new Error("MANIFEST_CANONICAL_ERROR: forbidden '__proto__' key in signed manifest");
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}

function manifestSigningInput(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("MANIFEST_INVALID_OBJECT: manifest must be a plain object");
  }
  if (Object.hasOwn(manifest, "__proto__")) {
    throw new Error("MANIFEST_CANONICAL_ERROR: forbidden '__proto__' key in signed manifest");
  }
  const payload = Object.create(null);
  for (const [k, v] of Object.entries(manifest)) {
    if (k === "signature" || k === "signatureAlg" || k === "signatureVersion" || v === undefined) continue;
    payload[k] = v;
  }
  return Buffer.concat([
    Buffer.from(MANIFEST_SIG_PREFIX, "ascii"),
    Buffer.from(canonicalizeJson(payload), "utf8"),
  ]);
}

function signManifestEd25519(manifest, signingPrivateKeyPem) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("MANIFEST_INVALID_OBJECT: manifest must be a plain object");
  }
  if (typeof signingPrivateKeyPem !== "string" || !signingPrivateKeyPem.includes("PRIVATE KEY")) {
    throw new Error("MANIFEST_SIGNING_KEY_MISSING: vault lacks Ed25519 signingPrivateKeyPem");
  }
  let privKeyObj;
  try {
    privKeyObj = crypto.createPrivateKey(signingPrivateKeyPem);
  } catch {
    throw new Error("MANIFEST_SIGNING_KEY_INVALID: invalid Ed25519 signingPrivateKeyPem");
  }
  if (privKeyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `MANIFEST_SIGNING_KEY_INVALID: expected ed25519 private key, got ${privKeyObj.asymmetricKeyType || "unknown"}`
    );
  }
  const input = manifestSigningInput(manifest);
  const sig = crypto.sign(null, input, privKeyObj);
  const clean = {};
  for (const [k, v] of Object.entries(manifest)) {
    if (k === "signature" || k === "signatureAlg" || k === "signatureVersion") continue;
    clean[k] = v;
  }
  return {
    ...clean,
    signatureVersion: MANIFEST_SIG_VERSION,
    signatureAlg: "ed25519",
    signature: sig.toString("base64"),
  };
}

function verifyManifestEd25519(manifest, signingPublicKeyPem) {
  if (
    !manifest ||
    typeof manifest !== "object" ||
    Array.isArray(manifest) ||
    Object.hasOwn(manifest, "__proto__")
  ) {
    return { valid: false, error: "MANIFEST_INVALID_OBJECT" };
  }
  if (typeof signingPublicKeyPem !== "string" || !signingPublicKeyPem.includes("PUBLIC KEY")) {
    return { valid: false, error: "MANIFEST_SIGNING_PUBKEY_MISSING" };
  }
  let pubKeyObj;
  try {
    pubKeyObj = crypto.createPublicKey(signingPublicKeyPem);
  } catch {
    return { valid: false, error: "MANIFEST_SIGNING_PUBKEY_INVALID" };
  }
  if (pubKeyObj.asymmetricKeyType !== "ed25519") {
    return { valid: false, error: "MANIFEST_SIGNING_PUBKEY_INVALID" };
  }
  if (
    !Object.hasOwn(manifest, "signatureVersion") ||
    !Object.hasOwn(manifest, "signatureAlg") ||
    !Object.hasOwn(manifest, "signature") ||
    manifest.signatureVersion !== MANIFEST_SIG_VERSION ||
    manifest.signatureAlg !== "ed25519"
  ) {
    return { valid: false, error: "MANIFEST_SIGNATURE_MISSING_OR_UNSUPPORTED" };
  }
  if (typeof manifest.signature !== "string" || !/^[A-Za-z0-9+/]+=*$/.test(manifest.signature)) {
    return { valid: false, error: "MANIFEST_SIGNATURE_MALFORMED" };
  }
  const sigBuf = Buffer.from(manifest.signature, "base64");
  if (sigBuf.length !== 64 || sigBuf.toString("base64") !== manifest.signature) {
    return { valid: false, error: "MANIFEST_SIGNATURE_MALFORMED" };
  }
  try {
    const input = manifestSigningInput(manifest);
    const ok = crypto.verify(null, input, pubKeyObj, sigBuf);
    return ok ? { valid: true } : { valid: false, error: "MANIFEST_SIGNATURE_MISMATCH" };
  } catch {
    return { valid: false, error: "MANIFEST_SIGNATURE_VERIFY_ERROR" };
  }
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
    : "# Vibe-Slayer automatic key & registry protection\n";
  fs.writeFileSync(gitignorePath, `${existing}${prefix}${header}${toAdd.join("\n")}\n`, "utf8");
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

function loadRegularJsonIfExists(filePath) {
  if (!filePath) return null;
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch {
    return null;
  }
  if (lst.isSymbolicLink() || !lst.isFile()) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function loadOrCreateVault(keysPath, projectRootForGitignore, opts = {}) {
  let vault;
  let keysLst = null;
  try {
    keysLst = fs.lstatSync(keysPath);
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      throw new Error(`INVALID_VAULT_FILE: cannot inspect vault at ${keysPath}`);
    }
  }
  if (keysLst) {
    if (keysLst.isSymbolicLink() || !keysLst.isFile()) {
      throw new Error(`INVALID_VAULT_FILE: refusing to follow symlink or non-regular vault at ${keysPath}`);
    }
    const existing = loadJsonIfExists(keysPath);
    if (!existing || typeof existing !== "object" || !/^[0-9a-f]{64}$/i.test(existing.masterKeyHex || "")) {
      throw new Error(`INVALID_VAULT_FILE: refusing to overwrite corrupt or malformed vault at ${keysPath}`);
    }
    vault = {
      ...existing,
      buyers: existing.buyers || {},
      artifacts: existing.artifacts || {},
      byPath: existing.byPath || {},
      watermarks: existing.watermarks || {},
    };
  } else {
    vault = createEmptyVault();
  }

  // Always persist a newly created vault before any outputs can be written; existing vaults may defer flushing.
  if (!keysLst || !opts.deferSave) {
    writePrivateJson(keysPath, vault);
  }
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
  const existing = loadRegularJsonIfExists(regPath);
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

function flushVaultAndRegistry(vault, keysPath, registry, opts = {}) {
  writePrivateJson(keysPath, vault);
  if (registry && registry.regPath) {
    const absReg = path.resolve(registry.regPath);
    const absKeys = path.resolve(keysPath);
    const writeMerged = () => {
      const latest = loadRegularJsonIfExists(absReg);
      const merged = {
        artifacts: { ...(latest?.artifacts || {}), ...(registry.data.artifacts || {}) },
        byPath: { ...(latest?.byPath || {}), ...(registry.data.byPath || {}) },
        watermarks: { ...(latest?.watermarks || {}), ...(registry.data.watermarks || {}) },
      };
      registry.data = merged;
      saveWorkspaceRegistry(absReg, merged);
    };
    if (absReg !== absKeys) {
      withVaultLock(absReg, writeMerged, opts);
    } else {
      writeMerged();
    }
  }
}

function recordArtifact(vault, keysPath, registry, meta, opts = {}) {
  const absOut = path.resolve(meta.absOutPath);
  const entry = { ...meta, absOutPath: absOut };
  vault.artifacts[entry.outputSha256] = entry;
  vault.byPath[absOut] = entry.outputSha256;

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
  }

  if (!opts.deferSave) {
    withVaultLock(
      keysPath,
      () => {
        flushVaultAndRegistry(vault, keysPath, registry, opts);
      },
      opts
    );
  }
}

function isInsideDir(candidatePath, dirPath) {
  const absCand = path.resolve(candidatePath);
  const absDir = path.resolve(dirPath);
  return absCand === absDir || absCand.startsWith(absDir + path.sep);
}

function collectAncestorVaultCandidates(startDir, absTarget) {
  const candidateVaults = [];
  let cur = path.resolve(startDir);
  for (let depth = 0; depth < 6; depth++) {
    let isProtectedDir = false;
    try {
      fs.lstatSync(path.join(cur, "vibeslayer.manifest.json"));
      isProtectedDir = true;
    } catch {
      // Not a protected output directory
    }
    // Honor explicit external vault references (never pointing inside a protected output dir)
    // BEFORE falling back to a sibling owner vault (<repo>/.vibeslayer/keys.json), and NEVER
    // auto-load keys.json placed inside a protected output directory itself.
    const metaDir = path.join(cur, ".vibeslayer");
    let metaIsRealDir = false;
    try {
      const mlst = fs.lstatSync(metaDir);
      metaIsRealDir = !mlst.isSymbolicLink() && mlst.isDirectory();
    } catch {
      metaIsRealDir = false;
    }
    const refPath = path.join(metaDir, "vault-ref.json");
    const refObj = metaIsRealDir ? loadRegularJsonIfExists(refPath) : null;
    if (refObj && typeof refObj === "object") {
      if (
        absTarget &&
        refObj.byFile &&
        Object.hasOwn(refObj.byFile, absTarget) &&
        typeof refObj.byFile[absTarget] === "string"
      ) {
        const refTarget = path.resolve(refObj.byFile[absTarget]);
        if (!isProtectedDir || !isInsideDir(refTarget, cur)) {
          candidateVaults.push(refTarget);
        }
      }
      if (typeof refObj.keysFile === "string") {
        const refKeys = path.resolve(refObj.keysFile);
        if (!isProtectedDir || !isInsideDir(refKeys, cur)) {
          candidateVaults.push(refKeys);
        }
      }
    }
    if (cur.endsWith("-protected")) {
      candidateVaults.push(path.join(cur.slice(0, -10), ".vibeslayer", "keys.json"));
    }
    if (!isProtectedDir) {
      candidateVaults.push(path.join(cur, ".vibeslayer", "keys.json"));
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
  const existing = loadRegularJsonIfExists(refPath);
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
  let targetLst = null;
  try {
    targetLst = fs.lstatSync(absTarget);
  } catch {
    // Target does not exist yet
  }
  const isFileTarget = Boolean(targetLst && !targetLst.isSymbolicLink() && targetLst.isFile());
  const isDirTarget = Boolean(targetLst && !targetLst.isSymbolicLink() && targetLst.isDirectory());
  const targetSha = isFileTarget ? sha256File(absTarget) : null;

  // Fast O(1) path for directory iteration when vault & registry are already loaded in memory.
  if (opts.preloaded && opts.preloaded.vault) {
    const v = opts.preloaded.vault;
    const registry = opts.preloaded.registry || loadWorkspaceRegistry(opts);
    const sha = isFileTarget
      ? targetSha
      : v.byPath && Object.hasOwn(v.byPath, absTarget)
        ? v.byPath[absTarget]
        : null;
    const foundEntry =
      sha && v.artifacts && Object.hasOwn(v.artifacts, sha) ? v.artifacts[sha] : null;
    return {
      absTarget,
      targetSha,
      vault: v,
      keysPath: opts.preloaded.keysPath || null,
      entry: foundEntry,
      registry,
    };
  }

  const explicitKeys = Boolean(opts.keysFile);
  const candidateVaults = [];
  if (explicitKeys) {
    candidateVaults.push(path.resolve(opts.keysFile));
  } else {
    const dir = isDirTarget ? absTarget : path.dirname(absTarget);
    candidateVaults.push(...collectAncestorVaultCandidates(dir, isFileTarget ? absTarget : null));
  }

  const dirManifest = isDirTarget ? loadRegularJsonIfExists(path.join(absTarget, "vibeslayer.manifest.json")) : null;
  let foundVault = null;
  let foundKeysPath = null;
  let foundEntry = null;

  for (const vp of candidateVaults) {
    const v = loadRegularJsonIfExists(vp);
    if (!v || !v.masterKeyHex) continue;
    if (!foundVault) {
      foundVault = v;
      foundKeysPath = vp;
    }
    if (dirManifest && v.signingPublicKeyPem) {
      if (verifyManifestEd25519(dirManifest, v.signingPublicKeyPem).valid) {
        foundVault = v;
        foundKeysPath = vp;
        break;
      }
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
  if (!explicitKeys) {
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
      if (regEntry.keysFile) {
        const rv = loadRegularJsonIfExists(regEntry.keysFile);
        if (rv && rv.masterKeyHex) {
          foundVault = rv;
          foundKeysPath = regEntry.keysFile;
          if (targetSha && rv.artifacts && Object.hasOwn(rv.artifacts, targetSha)) {
            foundEntry = rv.artifacts[targetSha];
          }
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

module.exports = {
  MANIFEST_SIG_VERSION,
  resolveRegistryPath,
  withVaultLock,
  canonicalizeJson,
  signManifestEd25519,
  verifyManifestEd25519,
  writePrivateJson,
  ensureGitignoreLines,
  loadJsonIfExists,
  loadRegularJsonIfExists,
  createEmptyVault,
  buildAuthorityFromVault,
  resolveDefaultKeysPath,
  loadOrCreateVault,
  loadWorkspaceRegistry,
  saveWorkspaceRegistry,
  flushVaultAndRegistry,
  recordArtifact,
  collectAncestorVaultCandidates,
  ensureExternalVaultReference,
  resolveKnownMetadata,
};
