"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const nativeProduct = require("../products/native.js");
const { getWindowsCompilerConfig } = require("../../scripts/build-native.js");
const { sha256Buf } = require("./vspk3.js");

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

module.exports = {
  canBuildNativeVaultOnHost,
  isSameFilesystemTarget,
  isDirectoryCaseInsensitive,
  resolveContainedPath,
  scanSecretsInBuffer,
  isRunnableElf64,
  isNativeBinaryCandidate,
  isValidGlbHeader,
  isWasmModule,
  classifyFile,
  walkRepoFiles,
  scanTarget,
  deriveAssetId,
  deriveNativeAssetId,
  defaultSingleFileOutPath,
};
