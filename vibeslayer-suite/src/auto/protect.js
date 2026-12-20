"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { CONFIG } = require("../core/authority.js");
const nativeProduct = require("../products/native.js");
const spatial3dProduct = require("../products/spatial3d.js");
const {
  copyFileAtomicWithStats,
  ensureNativeBinary,
  fileStatsSha256AndEntropy,
  readFileHeaderPeek,
  sealVspk3V2File,
  sha256Buf,
  shannonEntropy,
  writeAtomicPrivate,
} = require("./vspk3.js");
const {
  buildAuthorityFromVault,
  ensureExternalVaultReference,
  flushVaultAndRegistry,
  loadOrCreateVault,
  loadWorkspaceRegistry,
  recordArtifact,
  resolveDefaultKeysPath,
  signManifestEd25519,
  withVaultLock,
} = require("./registry.js");
const {
  classifyFile,
  createStreamingSecretScanner,
  defaultSingleFileOutPath,
  deriveAssetId,
  deriveNativeAssetId,
  isDirectoryCaseInsensitive,
  isNativeBinaryCandidate,
  isSameFilesystemTarget,
  scanSecretsInFileStreaming,
  walkRepoFiles,
} = require("./scanner.js");
const { testProtectedTarget } = require("./verify.js");

const MAX_TEXT_SECRET_SCAN_BYTES = 2 * 1024 * 1024;
const MAX_NATIVE_BIN_CLASSIFY_BYTES = 256 * 1024 * 1024;

/**
 * Classify a file using a bounded 64 KiB header peek so arbitrarily large (>2 GiB) AI weights
 * and archives never hit Node's 2 GiB Buffer cap or OOM during directory planning.
 * Full-file reads occur transiently ONLY for small text files (<= 2 MiB) or native binaries.
 */
function classifyFileStreaming(filePath, relPath, fileSize, opts) {
  const peek = readFileHeaderPeek(filePath, 65536);
  const baseName = path.basename(filePath);
  let sample = peek;
  if (
    fileSize > peek.length &&
    isNativeBinaryCandidate(peek, baseName.toLowerCase()) !== null &&
    fileSize <= MAX_NATIVE_BIN_CLASSIFY_BYTES
  ) {
    sample = fs.readFileSync(filePath);
  } else if (
    fileSize > peek.length &&
    fileSize <= MAX_TEXT_SECRET_SCAN_BYTES &&
    !peek.subarray(0, Math.min(peek.length, 1024)).includes(0)
  ) {
    sample = fs.readFileSync(filePath);
  }
  const classifyOpts =
    fileSize > MAX_NATIVE_BIN_CLASSIFY_BYTES
      ? { ...opts, nativeElf: false, nativeBin: false }
      : opts;
  const cls = classifyFile(filePath, relPath, sample, classifyOpts);
  // Fail-closed: never publish a large (>2 MiB) text-like file verbatim as `copy-public`
  // without streaming-scanning the full file for embedded secrets past the 64 KiB peek.
  if (
    cls.engine === "copy-public" &&
    fileSize > sample.length &&
    !peek.subarray(0, Math.min(peek.length, 1024)).includes(0)
  ) {
    const streamSecrets = scanSecretsInFileStreaming(filePath, relPath);
    if (streamSecrets.length > 0) {
      return { engine: "vspk3", domain: "secrets", secrets: streamSecrets };
    }
  }
  return cls;
}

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
  nativeCliBin,
  preferNative,
  deferSave = false,
}) {
  const assetId = deriveAssetId(relPath);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  if (cls.engine === "copy-public") {
    // Revalidate streamed bytes inline before atomic rename so a concurrent edit cannot inject
    // a secret into a public-scaffold file between planning and copy.
    const liveScan = createStreamingSecretScanner(relPath, { maxFindings: 1 });
    const stats = copyFileAtomicWithStats(inFile, outPath, {
      mode: 0o644,
      onChunk(slice) {
        if (liveScan.feed(slice) > 0) {
          throw new Error(
            `COPY_PUBLIC_SECRET_DETECTED: ${relPath} was modified to contain secret material during copy`
          );
        }
      },
      onFinish() {
        if (liveScan.finish().length > 0) {
          throw new Error(
            `COPY_PUBLIC_SECRET_DETECTED: ${relPath} was modified to contain secret material during copy`
          );
        }
      },
    });
    return {
      relPath,
      assetId,
      domain: cls.domain,
      context,
      originalName: path.basename(inFile),
      originalSha256: stats.sha256,
      inputBytes: stats.bytes,
      secretWarnings: cls.secrets,
      engine: "copy-public",
      outRelPath: path.basename(outPath),
      absOutPath: path.resolve(outPath),
      outputBytes: stats.bytes,
      outputSha256: stats.sha256,
      entropyBitsPerByte: stats.entropyBitsPerByte,
    };
  }

  const needsInMemoryPlain =
    cls.engine === "native-vault" ||
    cls.engine === "native-elf" ||
    cls.engine === "native-bin" ||
    cls.engine === "glb-dual";
  const plainBuf = needsInMemoryPlain ? fs.readFileSync(inFile) : null;
  let originalSha = plainBuf ? sha256Buf(plainBuf) : null;
  let inputBytes = plainBuf ? plainBuf.length : null;

  const common = {
    relPath,
    assetId,
    domain: cls.domain,
    context,
    originalName: path.basename(inFile),
    originalSha256: originalSha,
    inputBytes,
    secretWarnings: cls.secrets,
  };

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
    recordArtifact(vault, keysPath, registry, meta, { deferSave });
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
    recordArtifact(vault, keysPath, registry, meta, { deferSave });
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
      { plainBuf }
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
    recordArtifact(vault, keysPath, registry, vspkMeta, { deferSave });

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
    recordArtifact(vault, keysPath, registry, vs3dMeta, { deferSave });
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
    { nativeCliBin, preferNative }
  );
  const outStats = fileStatsSha256AndEntropy(outPath);
  const meta = {
    ...common,
    originalSha256: sealRes.plainSha256,
    inputBytes: sealRes.plainBytes,
    engine: cls.engine === "vspk3-exec" ? "vspk3-exec" : "vspk3",
    vaultBackend: sealRes.backend,
    standalone: false,
    absOutPath: path.resolve(outPath),
    outputBytes: outStats.bytes,
    outputSha256: outStats.sha256,
    entropyBitsPerByte: outStats.entropyBitsPerByte,
  };
  recordArtifact(vault, keysPath, registry, meta, { deferSave });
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
  let st;
  try {
    st = fs.lstatSync(absIn);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      throw new Error(`Input path does not exist: ${absIn}`);
    }
    throw err;
  }
  if (st.isSymbolicLink() || (!st.isDirectory() && !st.isFile())) {
    throw new Error(`NOT_A_REGULAR_FILE: ${absIn}`);
  }
  const isDir = st.isDirectory();
  const context = opts.context !== undefined ? opts.context : "vibeslayer:auto";
  const standalone = false;

  const keysPath = resolveDefaultKeysPath(absIn, opts);
  const projectRoot = isDir ? absIn : path.dirname(absIn);
  const nativeCliBin =
    opts.preferNative === false
      ? null
      : opts.nativeCliBin !== undefined
        ? opts.nativeCliBin
        : ensureNativeBinary(opts);

  if (!isDir) {
    const { res, outPath, registry } = withVaultLock(
      keysPath,
      () => {
        const vault = loadOrCreateVault(keysPath, projectRoot, {
          ...opts,
          createGitignore: false,
          deferSave: true,
        });
        const authority = buildAuthorityFromVault(vault);
        const registry = loadWorkspaceRegistry(opts);
        const cls = classifyFileStreaming(absIn, path.basename(absIn), st.size, {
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
        const initialArtifactsCount = Object.keys(vault.artifacts || {}).length;
        let flushed = false;
        let res;
        try {
          res = protectOneFile({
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
            nativeCliBin,
            preferNative: opts.preferNative,
            deferSave: true,
          });
          flushVaultAndRegistry(vault, keysPath, registry, opts);
          flushed = true;
        } finally {
          if (!flushed && Object.keys(vault.artifacts || {}).length > initialArtifactsCount) {
            try {
              flushVaultAndRegistry(vault, keysPath, registry, opts);
            } catch {}
          }
        }
        ensureExternalVaultReference(res.absOutPath, keysPath, false);
        if (res.companionVs3d?.absOutPath) {
          ensureExternalVaultReference(res.companionVs3d.absOutPath, keysPath, false);
        }
        return { res, outPath, registry };
      },
      opts
    );

    const selfCheck = await testProtectedTarget(outPath, {
      keysFile: keysPath,
      registryPath: registry.regPath,
      nativeCliBin,
      preferNative: opts.preferNative,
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

  const { manifestPath, counts, allSecretWarnings, registry } = withVaultLock(
    keysPath,
    () => {
      const vault = loadOrCreateVault(keysPath, projectRoot, {
        ...opts,
        createGitignore: true,
        deferSave: true,
      });
      const authority = buildAuthorityFromVault(vault);
      const registry = loadWorkspaceRegistry(opts);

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

      /* Plan all directory outputs via bounded 64 KiB header peek and verify zero conflicts BEFORE writing. */
      const foldCase = isDirectoryCaseInsensitive(outDir);
      const normDestKey = (p) => (foldCase ? path.resolve(p).toLowerCase() : path.resolve(p));
      const rootOutKey = normDestKey(outDir);
      const planned = [];
      const fileDestKeys = new Set();
      const dirPrefixKeys = new Set();
      for (const ent of entries) {
        const cls = classifyFileStreaming(ent.fullPath, ent.relPath, ent.size, {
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
        planned.push({ ent, cls, destPath });
      }

      const initialArtifactsCount = Object.keys(vault.artifacts || {}).length;
      let flushed = false;
      try {
        for (const { ent, cls, destPath } of planned) {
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
            nativeCliBin,
            preferNative: opts.preferNative,
            deferSave: true,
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

        // Single batched atomic flush of keys.json & workspace registry for the entire directory run.
        flushVaultAndRegistry(vault, keysPath, registry, opts);
        flushed = true;
      } finally {
        // Persist recovery state for any completed outputs if a later file fails mid-directory.
        if (!flushed && Object.keys(vault.artifacts || {}).length > initialArtifactsCount) {
          try {
            flushVaultAndRegistry(vault, keysPath, registry, opts);
            ensureExternalVaultReference(outDir, keysPath, true);
          } catch {}
        }
      }

      const manifestPath = path.join(outDir, "vibeslayer.manifest.json");
      const signedManifest = signManifestEd25519(
        {
          version: CONFIG.VERSION,
          generatedAt: new Date().toISOString(),
          context,
          standalone,
          counts,
          files: manifestFiles,
        },
        vault.signingPrivateKeyPem
      );
      writeAtomicPrivate(manifestPath, Buffer.from(JSON.stringify(signedManifest, null, 2), "utf8"), 0o644);
      ensureExternalVaultReference(outDir, keysPath, true);

      return { manifestPath, counts, allSecretWarnings, registry };
    },
    opts
  );

  const selfCheck = await testProtectedTarget(outDir, {
    keysFile: keysPath,
    registryPath: registry.regPath,
    nativeCliBin,
    preferNative: opts.preferNative,
  });
  if (!selfCheck.ok) {
    const failedSummary = selfCheck.error
      ? selfCheck.error
      : (selfCheck.files || [])
          .filter((f) => !f.ok)
          .slice(0, 5)
          .map((f) => `${f.relPath}: ${f.error || "failed"}`)
          .join("; ");
    throw new Error(
      `Auto-verification failed for directory ${outDir}${failedSummary ? ` (${failedSummary})` : ""}`
    );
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

module.exports = {
  protectOneFile,
  protectTarget,
};
