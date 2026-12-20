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

function loadOrCreateVault(keysPath, projectRootForGitignore, opts = {}) {
  let vault;
  if (fs.existsSync(keysPath)) {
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
  // shortcut: single-writer CLI assumption (no cross-process file lock); upgrade to an advisory lockfile if concurrent multi-process vault writes are added.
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

module.exports = {
  resolveRegistryPath,
  writePrivateJson,
  ensureGitignoreLines,
  loadJsonIfExists,
  createEmptyVault,
  buildAuthorityFromVault,
  resolveDefaultKeysPath,
  loadOrCreateVault,
  loadWorkspaceRegistry,
  saveWorkspaceRegistry,
  recordArtifact,
  collectAncestorVaultCandidates,
  ensureExternalVaultReference,
  resolveKnownMetadata,
};
