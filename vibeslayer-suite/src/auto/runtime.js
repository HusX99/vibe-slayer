"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const { deriveAssetKey32, unpackVspk } = require("../core/authority.js");
const spatial3dProduct = require("../products/spatial3d.js");
const {
  HEX_KEY_64_RE,
  copyFileAtomicWithStats,
  ensureNativeBinary,
  sha256Buf,
  sha256File,
  unsealVspk3V2Buffer,
  unsealVspk3V2File,
  writeAtomicPrivate,
} = require("./vspk3.js");
const {
  flushVaultAndRegistry,
  loadJsonIfExists,
  loadRegularJsonIfExists,
  loadWorkspaceRegistry,
  resolveKnownMetadata,
  verifyManifestEd25519,
  withVaultLock,
} = require("./registry.js");
const { resolveContainedPath } = require("./scanner.js");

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
  let manifestLst = null;
  try {
    manifestLst = fs.lstatSync(manifestPath);
  } catch {
    manifestLst = null;
  }
  if (!manifestLst) {
    throw new Error(`No vibeslayer.manifest.json found in ${absTarget}`);
  }
  if (manifestLst.isSymbolicLink() || !manifestLst.isFile()) {
    throw new Error("MANIFEST_SIGNATURE_INVALID: MANIFEST_SYMLINK_OR_NON_REGULAR");
  }
  const manifest = loadRegularJsonIfExists(manifestPath);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error(`No vibeslayer.manifest.json found in ${absTarget}`);
  }
  if (!ctx.vault?.masterKeyHex) {
    throw new Error(`No keys.json found for ${absTarget}. Pass --keys <path/to/.vibeslayer/keys.json>.`);
  }
  const sigCheck = verifyManifestEd25519(manifest, ctx.vault.signingPublicKeyPem);
  if (!sigCheck.valid) {
    throw new Error(`MANIFEST_SIGNATURE_INVALID: ${sigCheck.error}`);
  }

  const destDir = opts.outPath
    ? path.resolve(opts.outPath)
    : absTarget.endsWith("-protected")
      ? `${absTarget.slice(0, -10)}-unsealed`
      : `${absTarget}-unsealed`;
  fs.mkdirSync(destDir, { recursive: true });

  const preloaded = { vault: ctx.vault, keysPath: ctx.keysPath, registry: ctx.registry };
  const restored = [];
  const skippedExecutables = [];
  for (const mf of manifest.files) {
    const srcFile = resolveContainedPath(absTarget, mf.outRelPath);
    if (mf.engine === "cook-glb-vs3d") {
      continue;
    }
    const dstFile = resolveContainedPath(destDir, mf.relPath);
    if (mf.engine === "copy-public") {
      if (typeof mf.outputSha256 !== "string" || !HEX_KEY_64_RE.test(mf.outputSha256)) {
        throw new Error(`COPY_PUBLIC_DIGEST_MISSING: missing valid outputSha256 for ${mf.relPath}`);
      }
      fs.mkdirSync(path.dirname(dstFile), { recursive: true });
      copyFileAtomicWithStats(srcFile, dstFile, {
        mode: 0o644,
        expectedSha256: mf.outputSha256,
      });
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
    fs.mkdirSync(path.dirname(dstFile), { recursive: true });
    const fCtx = resolveKnownMetadata(srcFile, {
      ...opts,
      keysFile: ctx.keysPath || opts.keysFile,
      preloaded,
    });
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
      withVaultLock(ctx.keysPath, () => {
        const latestVault = loadRegularJsonIfExists(ctx.keysPath) || ctx.vault;
        latestVault.buyers = latestVault.buyers || {};
        latestVault.buyers[wmIdHex] = buyer;
        const posSha = sha256Buf(outBuf);
        latestVault.watermarks = latestVault.watermarks || {};
        latestVault.watermarks[posSha] = {
          assetId: ctx.entry.assetId,
          ownerRefPath: ctx.entry.ownerRefPath,
          wmIdHex,
          buyer,
          coords: emb.positionsInt16.length,
        };
        if (ctx.registry && ctx.registry.regPath) {
          ctx.registry.data.watermarks[posSha] = {
            keysFile: ctx.keysPath,
            assetId: ctx.entry.assetId,
            ownerRefPath: ctx.entry.ownerRefPath,
            wmIdHex,
            buyer,
            coords: emb.positionsInt16.length,
          };
        }
        flushVaultAndRegistry(latestVault, ctx.keysPath, ctx.registry, opts);
      }, opts);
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

module.exports = {
  sanitizeRuntimeEnv,
  spawnProtectedAsync,
  unsealTarget,
  watermarkModel,
  traceLeakedPositions,
};
