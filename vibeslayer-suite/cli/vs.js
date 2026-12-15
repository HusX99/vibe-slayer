#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const {
  CONFIG,
  deriveAssetKey32,
  packVspk,
  parseVspkHeader,
  unpackVspk,
} = require("../src/core/authority.js");
const auto = require("../src/auto.js");
const nativeProduct = require("../src/products/native.js");

const KNOWN_COMMANDS = new Set([
  "init-keys",
  "pack",
  "verify",
  "protect",
  "auto",
  "scan",
  "test",
  "verify-auto",
  "audit-elf",
  "audit-bin",
  "run",
  "unseal",
  "watermark",
  "trace",
  "demo",
  "help",
  "--help",
  "-h",
]);

function argVal(args, flag, fallback = undefined) {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
}

function parseAutoFlags(args) {
  const opts = {
    outPath: undefined,
    keysFile: undefined,
    registryPath: undefined,
    context: undefined,
    buyer: undefined,
    wmIdHex: undefined,
    modelPath: undefined,
    dirPath: undefined,
    standalone: false,
    sealAll: false,
    forceVault: false,
    nativeElf: false,
    nativeBin: false,
    hardening: undefined,
    noGitignore: false,
    json: false,
  };
  const hardeningPatch = {};
  let hasHardening = false;
  const setHardening = (key, val) => {
    hardeningPatch[key] = val;
    hasHardening = true;
  };
  const VALUE_AUTO_FLAGS = new Set([
    "-o", "--out", "--keys", "--registry", "--context", "--buyer", "--id", "--model", "--dir",
    "--level", "--timing-budget-ms",
  ]);
  const PRESENCE_AUTO_FLAGS = new Set([
    "--native-elf", "--native-bin", "--encrypt-text", "--no-encrypt-text",
    "--obfuscate-strings", "--no-obfuscate-strings", "--bind-rodata", "--no-bind-rodata",
    "--anti-debug", "--no-anti-debug", "--anti-preload", "--no-anti-preload",
    "--anti-frida", "--no-anti-frida", "--anti-instrumentation", "--no-anti-instrumentation",
    "--timing-guard", "--no-timing-guard", "--strip-sections", "--no-strip-sections",
    "--stdin-only", "--no-stdin-only", "--direct-syscalls", "--no-direct-syscalls",
    "--standalone", "--seal-all", "--vault", "--no-gitignore", "--json",
  ]);
  const KNOWN_AUTO_FLAGS = new Set([...VALUE_AUTO_FLAGS, ...PRESENCE_AUTO_FLAGS]);
  const parseKnownOptionName = (token) => {
    const eq = token.startsWith("--") ? token.indexOf("=") : -1;
    const candidate = eq > 2 ? token.slice(0, eq) : token;
    return KNOWN_AUTO_FLAGS.has(candidate) ? { name: candidate, hasInline: eq > 2, inlineVal: eq > 2 ? token.slice(eq + 1) : null } : null;
  };
  const positionals = [];
  const nextVal = (flag, idx) => {
    if (idx + 1 >= args.length || parseKnownOptionName(args[idx + 1]) !== null) {
      const longFlag = flag === "-o" ? "--out" : flag;
      throw new Error(`Missing value for flag ${flag} (use ${longFlag}=<value> if the value matches a flag name)`);
    }
    return args[idx + 1];
  };
  for (let i = 0; i < args.length; i++) {
    const raw = args[i];
    const parsedOpt = parseKnownOptionName(raw);
    if (!parsedOpt) {
      positionals.push(raw);
      continue;
    }
    const a = parsedOpt.name;
    if (PRESENCE_AUTO_FLAGS.has(a) && parsedOpt.hasInline) {
      throw new Error(`Flag ${a} does not accept a value`);
    }
    const inlineVal = parsedOpt.inlineVal;
    const takeVal = (flag) => {
      if (inlineVal !== null) {
        if (inlineVal.length === 0) throw new Error(`Missing value for flag ${flag}`);
        return inlineVal;
      }
      return nextVal(flag, i++);
    };

    if (a === "-o" || a === "--out") {
      opts.outPath = takeVal(a);
    } else if (a === "--keys") {
      opts.keysFile = takeVal(a);
    } else if (a === "--registry") {
      opts.registryPath = takeVal(a);
    } else if (a === "--context") {
      opts.context = takeVal(a);
    } else if (a === "--buyer") {
      opts.buyer = takeVal(a);
    } else if (a === "--id") {
      opts.wmIdHex = takeVal(a);
    } else if (a === "--model") {
      opts.modelPath = takeVal(a);
    } else if (a === "--dir") {
      opts.dirPath = takeVal(a);
    } else if (a === "--level") {
      const lvl = takeVal(a);
      if (!Object.prototype.hasOwnProperty.call(nativeProduct.NATIVE_HARDENING_PROFILES, lvl)) {
        throw new Error(`Invalid --level '${lvl}' (expected standard|hardened|paranoid|fortress)`);
      }
      setHardening("level", lvl);
    } else if (a === "--timing-budget-ms") {
      const rawMs = takeVal(a);
      if (!/^\d+$/.test(rawMs)) {
        throw new Error(`Invalid --timing-budget-ms '${rawMs}' (expected integer 0..600000)`);
      }
      const ms = Number(rawMs);
      if (!Number.isFinite(ms) || !Number.isInteger(ms) || ms < 0 || ms > 600000) {
        throw new Error(`Invalid --timing-budget-ms '${rawMs}' (expected integer 0..600000)`);
      }
      setHardening("timingBudgetMs", ms);
    } else if (a === "--native-elf") {
      opts.nativeElf = true;
    } else if (a === "--native-bin") {
      opts.nativeBin = true;
      opts.nativeElf = true;
    } else if (a === "--encrypt-text") {
      setHardening("encryptText", true);
    } else if (a === "--no-encrypt-text") {
      setHardening("encryptText", false);
    } else if (a === "--obfuscate-strings") {
      setHardening("obfuscateStrings", true);
    } else if (a === "--no-obfuscate-strings") {
      setHardening("obfuscateStrings", false);
    } else if (a === "--bind-rodata") {
      setHardening("bindRodata", true);
    } else if (a === "--no-bind-rodata") {
      setHardening("bindRodata", false);
    } else if (a === "--anti-debug") {
      setHardening("antiDebug", true);
    } else if (a === "--no-anti-debug") {
      setHardening("antiDebug", false);
    } else if (a === "--anti-preload") {
      setHardening("antiPreload", true);
    } else if (a === "--no-anti-preload") {
      setHardening("antiPreload", false);
    } else if (a === "--anti-frida" || a === "--anti-instrumentation") {
      setHardening("antiInstrumentation", true);
    } else if (a === "--no-anti-frida" || a === "--no-anti-instrumentation") {
      setHardening("antiInstrumentation", false);
    } else if (a === "--timing-guard") {
      setHardening("timingGuard", true);
    } else if (a === "--no-timing-guard") {
      setHardening("timingGuard", false);
    } else if (a === "--strip-sections") {
      setHardening("stripSectionHeaders", true);
    } else if (a === "--no-strip-sections") {
      setHardening("stripSectionHeaders", false);
    } else if (a === "--stdin-only") {
      setHardening("requireStdinLease", true);
    } else if (a === "--no-stdin-only") {
      setHardening("requireStdinLease", false);
    } else if (a === "--direct-syscalls") {
      setHardening("directSyscalls", true);
    } else if (a === "--no-direct-syscalls") {
      setHardening("directSyscalls", false);
    } else if (a === "--standalone") {
      opts.standalone = true;
    } else if (a === "--seal-all") {
      opts.sealAll = true;
    } else if (a === "--vault") {
      opts.forceVault = true;
    } else if (a === "--no-gitignore") {
      opts.noGitignore = true;
    } else if (a === "--json") {
      opts.json = true;
    }
  }
  if (hasHardening) {
    opts.hardening = hardeningPatch;
  }
  return { opts, positionals };
}

function parseRunArgs(args) {
  const opts = { keysFile: undefined, registryPath: undefined };
  const dashIdx = args.indexOf("--");
  const head = dashIdx >= 0 ? args.slice(0, dashIdx) : args;
  const tail = dashIdx >= 0 ? args.slice(dashIdx + 1) : [];

  let targetPath = null;
  const headPass = [];
  for (let i = 0; i < head.length; i++) {
    const a = head[i];
    if (a === "--keys" && i + 1 < head.length) {
      opts.keysFile = head[++i];
    } else if (a === "--registry" && i + 1 < head.length) {
      opts.registryPath = head[++i];
    } else if (!targetPath) {
      targetPath = a;
    } else {
      headPass.push(a);
    }
  }
  return { targetPath, passArgs: [...headPass, ...tail], opts };
}

function printHelp() {
  console.log(`vibeslayer-suite CLI (v${CONFIG.VERSION})

Protect a file or an entire repo in one command:
  vs <file-or-folder> [-o <output>] [--seal-all] [--vault]

Everyday commands:
  vs demo                       Build, protect, test, run, watermark, and unseal a sample repo
  vs scan <dir>                 Dry-run audit: see file classifications & secret warnings
  vs <dir>                      Protect repo into <dir>-protected + auto-verify every output
  vs <file>                     Auto-protect file (.protected, .vspk3, .vs3d, or .vault.elf)
  vs test <protected>           Verify encryption, tamper rejection, ptrace rejection & CET
  vs audit-bin <bin-path>       Deterministic ELF64 / PE64 (.exe) / Mach-O64 hardening & leak audit
  vs audit-elf <elf-path>       Deterministic ELF64 hardening, W^X, section & leak audit
  vs run <protected-bin> [-- args...]   Run a protected executable safely (authenticated runtime)
  vs unseal <protected> [-o <dest>]     Restore original files and check every SHA-256
  vs watermark <file.vs3d> --buyer "alice@co" [-o pos.bin]
  vs trace <pos.bin> [--model <file.vs3d>]

Common options:
  --seal-all         In repo mode, encrypt public files (README, CSS, etc.) too
  --vault            Force small secrets (<=4096B) into encrypted-.text native vault (Linux/Windows/macOS)
  --native-bin       Seal Linux ELF64, Windows PE64 (.exe), or macOS Mach-O64 executables with self-verifying loaders
  --native-elf       Alias for Linux ELF64 native binary sealing
  --level <preset>   Native hardening preset: standard | hardened (default) | paranoid | fortress
  --anti-debug / --no-anti-debug, --anti-preload, --anti-frida, --timing-guard, --strip-sections, --stdin-only
  --keys <file>      Use a custom keys.json instead of auto .vibeslayer/keys.json
  --json             Machine-readable JSON output`);
}

function printWarnings(warnings) {
  if (!warnings || warnings.length === 0) return;
  console.log(`\n[!] Secret Scanner Warnings (${warnings.length} found — sealed in protected output):`);
  for (const w of warnings.slice(0, 15)) {
    console.log(`    - ${w.relPath}:${w.line} [${w.kind}] ${w.preview}`);
  }
  if (warnings.length > 15) {
    console.log(`    ... and ${warnings.length - 15} more`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    printHelp();
    return;
  }

  const first = args[0];
  if (first === "help" || first === "--help" || first === "-h") {
    printHelp();
    return;
  }

  // Backward-compatible legacy commands used by manual keyfile workflows & tests
  if (first === "init-keys") {
    const outDir = argVal(args, "--out", process.cwd());
    fs.mkdirSync(outDir, { recursive: true });
    const kp = crypto.generateKeyPairSync("ed25519");
    const keyFile = path.join(outDir, "vibeslayer.keys.json");
    fs.writeFileSync(
      keyFile,
      JSON.stringify(
        {
          version: CONFIG.VERSION,
          masterKeyHex: crypto.randomBytes(32).toString("hex"),
          signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
          signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
        },
        null,
        2
      ),
      { mode: 0o600 }
    );
    console.log(JSON.stringify({ ok: true, keyFile }));
    return;
  }

  if (first === "pack" && argVal(args, "--keyfile")) {
    const keys = JSON.parse(fs.readFileSync(argVal(args, "--keyfile"), "utf8"));
    const inPath = argVal(args, "--in");
    const outPath = argVal(args, "--out");
    const domain = argVal(args, "--domain", "web");
    const assetId = argVal(args, "--asset-id");
    const origin = argVal(args, "--origin", "");
    const plain = fs.readFileSync(inPath);
    const key32 = deriveAssetKey32(Buffer.from(keys.masterKeyHex, "hex"), domain, assetId, origin);
    const vspk = packVspk({ key32, domain, assetId, origin, cipher: "aes-256-gcm", plainBytes: plain });
    key32.fill(0);
    fs.writeFileSync(outPath, vspk);
    console.log(
      JSON.stringify({
        ok: true,
        domain,
        assetId,
        inputBytes: plain.length,
        outputBytes: vspk.length,
        sha256: crypto.createHash("sha256").update(vspk).digest("hex"),
      })
    );
    return;
  }

  if (first === "verify" && argVal(args, "--keyfile")) {
    const keys = JSON.parse(fs.readFileSync(argVal(args, "--keyfile"), "utf8"));
    const inPath = argVal(args, "--in");
    const domain = argVal(args, "--domain", "web");
    const assetId = argVal(args, "--asset-id");
    const origin = argVal(args, "--origin", "");
    const vspk = fs.readFileSync(inPath);
    const hdr = parseVspkHeader(vspk);
    const key32 = deriveAssetKey32(Buffer.from(keys.masterKeyHex, "hex"), domain, assetId, origin);
    const plain = unpackVspk({ vspkBytes: vspk, key32, expectedDomain: domain, expectedOrigin: origin });
    key32.fill(0);
    const plainSha256 = crypto.createHash("sha256").update(plain).digest("hex");
    const plainBytes = plain.length;
    plain.fill(0);
    console.log(
      JSON.stringify({
        ok: true,
        aeadVerified: true,
        header: hdr.header,
        decryptedBytes: plainBytes,
        plainSha256,
      })
    );
    return;
  }

  const isExplicitCmd = KNOWN_COMMANDS.has(first);
  const cmd = isExplicitCmd ? first : "protect";
  const rest = isExplicitCmd ? args.slice(1) : args;

  if (cmd === "run") {
    const { targetPath, passArgs, opts } = parseRunArgs(rest);
    if (!targetPath) {
      throw new Error("Usage: vs run <protected-executable> [-- args...]");
    }
    const res = await auto.spawnProtectedAsync(targetPath, passArgs, opts);
    process.exitCode = res.status;
    return;
  }

  const { opts, positionals } = parseAutoFlags(rest);
  const target = positionals[0];

  if (cmd === "protect" || cmd === "auto") {
    if (!target) {
      throw new Error("Usage: vs <file-or-dir> [-o <output>] [--seal-all] [--vault]");
    }
    const res = await auto.protectTarget(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (res.mode === "file") {
      console.log(`[+] Protected (${res.engine}, ${res.domain}): ${res.outputPath}`);
      if (res.companionVs3dPath) {
        console.log(`[+] Watermarkable 3D stream: ${res.companionVs3dPath}`);
      }
      console.log(`[+] Keys saved (0600, gitignored): ${res.keysFile}`);
      console.log(`[+] Self-test verified: PASS (entropy ${res.selfCheck.checks.entropyBitsPerByte} bits/B)`);
      printWarnings(res.secretWarnings);
      console.log("\nNext commands you can run:");
      console.log(`  vs test ${JSON.stringify(res.outputPath)}`);
      if (
        res.engine === "native-vault" ||
        res.engine === "native-elf" ||
        res.engine === "native-bin" ||
        res.engine === "vspk3-exec"
      ) {
        console.log(`  vs run ${JSON.stringify(res.outputPath)}`);
      } else {
        console.log(`  vs unseal ${JSON.stringify(res.outputPath)}`);
      }
      if (res.companionVs3dPath) {
        console.log(`  vs watermark ${JSON.stringify(res.companionVs3dPath)} --buyer "alice"`);
      }
    } else {
      console.log(`[+] Protected repo (${res.counts.total} files): ${res.outputDir}`);
      console.log(
        `    Engines: vspk3=${res.counts.vspk3}, vspk3-exec=${res.counts.vspk3Exec}, native-elf=${res.counts.nativeElf || 0}, native-bin=${res.counts.nativeBin || 0}, vault=${res.counts.nativeVault}, vs3d=${res.counts.vs3d}, public=${res.counts.publicCopied}`
      );
      console.log(`[+] Manifest (no secrets): ${res.manifestPath}`);
      console.log(`[+] Keys saved (0600, gitignored): ${res.keysFile}`);
      console.log(`[+] Auto-verification across ${res.selfCheck.testedCount} outputs: PASS`);
      printWarnings(res.secretWarnings);
      console.log("\nNext commands you can run:");
      console.log(`  vs test ${JSON.stringify(res.outputDir)}`);
      console.log(`  vs unseal ${JSON.stringify(res.outputDir)}`);
    }
    return;
  }

  if (cmd === "scan") {
    if (!target) throw new Error("Usage: vs scan <file-or-dir>");
    const res = auto.scanTarget(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`[+] Scan (${res.mode}): ${res.inputPath} (${res.fileCount} files)`);
    for (const item of res.items.slice(0, 25)) {
      console.log(`    - ${item.relPath} (${item.inputBytes} B) -> ${item.engine} [${item.domain}]`);
    }
    if (res.items.length > 25) console.log(`    ... and ${res.items.length - 25} more`);
    printWarnings(res.secretWarnings);
    return;
  }

  if (cmd === "audit-elf" || cmd === "audit-bin") {
    if (!target) throw new Error(`Usage: vs ${cmd} <binary-path> [--json]`);
    const rep =
      cmd === "audit-elf"
        ? nativeProduct.auditProtectedElf(target)
        : nativeProduct.auditProtectedBinary(target);
    if (opts.json) {
      console.log(JSON.stringify(rep, null, 2));
      return;
    }
    if (rep.format === "pe64") {
      console.log(`[+] PE32+ Audit: ${path.resolve(target)} (score ${rep.hardeningScore}/100)`);
      console.log(
        `    ASLR=${rep.hasAslr} HighEntropyVA=${rep.hasHighEntropyVa} NX=${rep.hasNxCompat} CFG=${rep.hasGuardCf} W^X=${!rep.hasRwxSection} DebugDir=${rep.hasDebugDir} RichHdr=${rep.hasRichHeader}`
      );
      console.log(
        `    PathLeaks=${rep.leakedBuildPaths.length} ProtocolStringLeaks=${rep.leakedProtocolStrings.length} Entropy=${rep.entropyBitsPerByte} bits/B`
      );
      return;
    }
    if (rep.format === "macho64") {
      console.log(`[+] Mach-O 64 Audit: ${path.resolve(target)} (score ${rep.hardeningScore}/100)`);
      console.log(
        `    PIE=${rep.isPie} NX=${rep.hasNxStack} W^X=${!rep.hasRwxSegment} Restrict=${rep.hasRestrictSegment} CodeSigned=${rep.hasCodeSignature} LocalSyms=${rep.hasLocalSymbols}`
      );
      console.log(
        `    PathLeaks=${rep.leakedBuildPaths.length} ProtocolStringLeaks=${rep.leakedProtocolStrings.length} Entropy=${rep.entropyBitsPerByte} bits/B`
      );
      return;
    }
    const wxLabel = rep.loadSegmentCount > 0 ? String(!rep.hasRwxSegment) : "N/A";
    console.log(`[+] ELF64 Audit: ${path.resolve(target)} (score ${rep.hardeningScore}/100)`);
    console.log(`    PIE=${rep.isPie} NX=${rep.hasNxStack} W^X=${wxLabel} RELRO=${rep.hasRelro && rep.hasBindNow} Sections=${rep.sectionCount} Symtab=${rep.hasSymtab}`);
    console.log(`    PathLeaks=${rep.leakedBuildPaths.length} ProtocolStringLeaks=${rep.leakedProtocolStrings.length} Entropy=${rep.entropyBitsPerByte} bits/B`);
    return;
  }

  if (cmd === "test" || cmd === "verify-auto") {
    if (!target) throw new Error("Usage: vs test <protected-file-or-dir>");
    const res = await auto.testProtectedTarget(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.mode === "file") {
      console.log(`[${res.ok ? "PASS" : "FAIL"}] ${res.targetPath} (${res.type})`);
      for (const [k, v] of Object.entries(res.checks || {})) {
        console.log(`    - ${k}: ${v}`);
      }
    } else {
      console.log(`[${res.ok ? "PASS" : "FAIL"}] ${res.targetPath} (${res.testedCount} files verified)`);
      for (const f of res.files) {
        console.log(`    - ${f.ok ? "PASS" : "FAIL"} ${f.relPath} (${f.type})`);
      }
    }
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (cmd === "unseal") {
    if (!target) throw new Error("Usage: vs unseal <protected-file-or-dir> [-o <dest>]");
    const res = auto.unsealTarget(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (res.mode === "file") {
      console.log(`[+] Unsealed & SHA-256 verified: ${res.outputPath}`);
    } else {
      console.log(`[+] Unsealed ${res.restoredCount} files into: ${res.outputDir}`);
      if (res.skippedExecutables.length > 0) {
        console.log(`    Note: ${res.skippedExecutables.length} hardened executable(s) kept protected (use 'vs run <file>')`);
      }
    }
    return;
  }

  if (cmd === "watermark") {
    if (!target) throw new Error("Usage: vs watermark <model.vs3d> [--buyer <name> | --id <16hex>]");
    const res = auto.watermarkModel(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`[+] Embedded 64-bit WM64 watermark (${res.wmIdHex}${res.buyer ? ` / buyer=${res.buyer}` : ""})`);
    console.log(`[+] Output positions: ${res.outPositions}`);
    console.log(`    Test trace: vs trace ${JSON.stringify(res.outPositions)}`);
    return;
  }

  if (cmd === "trace") {
    if (!target) throw new Error("Usage: vs trace <positions.bin> [--model <file.vs3d>]");
    const res = auto.traceLeakedPositions(target, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`[+] Traced WM64 ID: ${res.decodedWatermarkIdHex}${res.buyer ? ` (buyer: ${res.buyer})` : ""}`);
    console.log(`    Mean chip confidence: ${res.meanChipConfidence}`);
    return;
  }

  if (cmd === "demo") {
    const res = await auto.runBeginnerDemo(opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`[+] Sample beginner repo created:   ${res.demoDir}`);
    console.log(`[+] Protected repo output:          ${res.protectedDir}`);
    console.log(`[+] Restored (unsealed) repo copy:  ${res.restoredDir}`);
    console.log(`[+] Keys saved (0600, gitignored):  ${res.keysFile}`);
    console.log(
      `[+] Verified end-to-end: test=PASS, exec=${JSON.stringify(res.execCheckOutput)}, watermark=${res.watermarkBuyer} (${res.watermarkIdHex}), unsealed=${res.unsealedFilesCount} files`
    );
    console.log("\nTry inspecting the protected files yourself:");
    console.log(`  vs test ${JSON.stringify(res.protectedDir)}`);
    console.log(`  vs run ${JSON.stringify(path.join(res.protectedDir, "bin/license_tool.protected"))} 99`);
    return;
  }

  console.error(`Unknown command: ${first}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(`[error] ${err && err.message ? err.message : String(err)}`);
  process.exitCode = 1;
});
