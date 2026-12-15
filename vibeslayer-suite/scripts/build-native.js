"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(ROOT, "..");
const SRC = path.join(ROOT, "native_src");
const OUT = path.join(ROOT, "dist_bin");

const _gccFlagSupportCache = new Map();

function gccSupportsFlag(flag) {
  if (process.platform !== "linux") return false;
  if (_gccFlagSupportCache.has(flag)) return _gccFlagSupportCache.get(flag);
  let supported = false;
  try {
    const res = spawnSync("gcc", ["-x", "c", "-c", flag, "-o", "/dev/null", "-"], {
      input: "int vs_probe(void) { return 0; }\n",
      stdio: ["pipe", "ignore", "ignore"],
    });
    supported = res.status === 0;
  } catch {
    supported = false;
  }
  _gccFlagSupportCache.set(flag, supported);
  return supported;
}

function getPathRemapEntries() {
  const homeDir = os.homedir();
  const cargoHome = process.env.CARGO_HOME || path.join(homeDir, ".cargo");
  const rustupHome = process.env.RUSTUP_HOME || path.join(homeDir, ".rustup");
  const regSrc = path.join(cargoHome, "registry", "src");
  const seen = new Set();
  const entries = [];
  const add = (from, to) => {
    if (!from || seen.has(from)) return;
    seen.add(from);
    entries.push([from, to]);
  };

  /* Put least-specific prefix first and most-specific last (rustc & gcc use last-match-wins). */
  add(homeDir, "/b");
  add(cargoHome, "/c");
  add(regSrc, "/c");
  try {
    if (fs.existsSync(regSrc)) {
      for (const name of fs.readdirSync(regSrc)) {
        add(path.join(regSrc, name), "/c");
      }
    }
  } catch {
    // ignore unreadable registry dir
  }
  add(rustupHome, "/r");
  try {
    const tcDir = path.join(rustupHome, "toolchains");
    if (fs.existsSync(tcDir)) {
      for (const tc of fs.readdirSync(tcDir)) {
        add(path.join(tcDir, tc, "lib", "rustlib", "src"), "/r");
      }
    }
  } catch {
    // ignore unreadable rustup dir
  }
  add(REPO_ROOT, "/v");
  add("crates", "/v");
  return entries;
}

function getLinuxCompilerFlags(opts = {}) {
  const isLinux = process.platform === "linux";
  const isLinuxX64 = isLinux && process.arch === "x64";
  const stripMetadata = opts.stripMetadata !== false;
  const stripUnwindTables = opts.stripUnwindTables === true;
  const zeroCallUsedRegs = opts.zeroCallUsedRegs === true;
  const noPlt = opts.noPlt === true;

  const cetCflags = isLinuxX64 ? ["-fcf-protection=full"] : [];
  /* Note: do not pass -z,ibt,-z,shstk when linking Rust/ring objects without CET endbr64 notes. */
  const hardeningLdflags = isLinux
    ? ["-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack", "-Wl,-z,separate-code"]
    : [];

  const extraCflags = [];
  const extraLdflags = [];

  if (isLinux) {
    extraCflags.push("-fvisibility=hidden");
    if (noPlt && gccSupportsFlag("-fno-plt")) {
      extraCflags.push("-fno-plt");
    }
    if (gccSupportsFlag("-fstack-clash-protection")) {
      extraCflags.push("-fstack-clash-protection");
    }
    if (stripMetadata) {
      extraCflags.push("-fno-ident");
      if (gccSupportsFlag("-ffile-prefix-map=/a=/b")) {
        for (const [from, to] of getPathRemapEntries()) {
          extraCflags.push(`-ffile-prefix-map=${from}=${to}`);
        }
      }
      extraLdflags.push("-Wl,--build-id=none");
    }
    if (stripUnwindTables) {
      extraCflags.push("-fno-asynchronous-unwind-tables", "-fno-unwind-tables");
      extraLdflags.push("-Wl,--no-eh-frame-hdr");
    }
    if (zeroCallUsedRegs && gccSupportsFlag("-fzero-call-used-regs=used-gpr")) {
      extraCflags.push("-fzero-call-used-regs=used-gpr");
    }
    extraLdflags.push("-Wl,--exclude-libs,ALL");
  }

  return { cetCflags, hardeningLdflags, extraCflags, extraLdflags };
}

function stripElfComments(filePath) {
  if (process.platform !== "linux") return;
  try {
    execFileSync("objcopy", ["--remove-section=.comment", filePath], { stdio: "ignore" });
  } catch {
    // objcopy optional
  }
}

/*
 * Zero out DWARF/ARM unwind section payloads (.eh_frame, .eh_frame_hdr, .ARM.exidx, .ARM.extab)
 * in-place and set their sh_size=0 without running GNU objcopy --remove-section on SHF_ALLOC
 * sections (which rebuilds program headers and silently drops PT_GNU_RELRO).
 */
function stripElfUnwindSections(filePath) {
  if (process.platform !== "linux") return;
  try {
    const buf = fs.readFileSync(filePath);
    if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return;
    if (buf[4] !== 2 || buf[5] !== 1) return; // ELF64 little-endian
    const eShoff = Number(buf.readBigUInt64LE(40));
    const eShentsize = buf.readUInt16LE(58);
    let eShnum = buf.readUInt16LE(60);
    let eShstrndx = buf.readUInt16LE(62);
    if (eShnum === 0 && eShoff > 0 && eShentsize >= 64 && Number.isSafeInteger(eShoff) && eShoff + eShentsize <= buf.length) {
      eShnum = Number(buf.readBigUInt64LE(eShoff + 32));
    }
    if (eShnum === 0 || eShentsize < 64 || !Number.isSafeInteger(eShoff) || eShoff + eShnum * eShentsize > buf.length) {
      return;
    }
    if (eShstrndx === 0xffff) {
      eShstrndx = buf.readUInt32LE(eShoff + 40);
    }
    if (eShstrndx >= eShnum) return;
    const strOff = Number(buf.readBigUInt64LE(eShoff + eShstrndx * eShentsize + 24));
    const strSz = Number(buf.readBigUInt64LE(eShoff + eShstrndx * eShentsize + 32));
    if (!Number.isSafeInteger(strOff) || !Number.isSafeInteger(strSz) || strOff + strSz > buf.length) return;
    const strTab = buf.subarray(strOff, strOff + strSz);
    let modified = false;
    for (let i = 0; i < eShnum; i++) {
      const so = eShoff + i * eShentsize;
      const nameIdx = buf.readUInt32LE(so);
      const shType = buf.readUInt32LE(so + 4);
      if (shType === 8 || nameIdx >= strTab.length) continue; // skip SHT_NOBITS
      let end = nameIdx;
      while (end < strTab.length && strTab[end] !== 0) end++;
      const name = strTab.subarray(nameIdx, end).toString("ascii");
      if (name === ".eh_frame" || name === ".eh_frame_hdr" || name === ".ARM.exidx" || name === ".ARM.extab") {
        const fOff = Number(buf.readBigUInt64LE(so + 24));
        const fSz = Number(buf.readBigUInt64LE(so + 32));
        if (fSz > 0 && Number.isSafeInteger(fOff) && Number.isSafeInteger(fSz) && fOff + fSz <= buf.length) {
          buf.fill(0, fOff, fOff + fSz);
          buf.writeBigUInt64LE(0n, so + 32);
          modified = true;
        }
      }
    }
    if (modified) {
      const origMode = fs.statSync(filePath).mode & 0o777;
      const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try {
        fs.writeFileSync(tmpPath, buf, { flag: "wx", mode: origMode || 0o755 });
        fs.renameSync(tmpPath, filePath);
      } catch {
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore cleanup failure
        }
      }
    }
  } catch {
    // non-fatal best-effort
  }
}

let _cachedHostTriple;
function getRustHostTriple() {
  if (_cachedHostTriple !== undefined) return _cachedHostTriple;
  try {
    const out = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
    const m = /^host:\s*(\S+)/m.exec(out);
    _cachedHostTriple = m ? m[1] : "";
  } catch {
    _cachedHostTriple = "";
  }
  return _cachedHostTriple;
}

function normalizeCargoTargetEnvKey(triple) {
  return triple.toUpperCase().replace(/[^A-Z0-9]/g, "_");
}

function parseTomlQuotedString(rhs) {
  const trimmed = rhs.trim();
  if (trimmed.length >= 2 && trimmed[0] === '"' && trimmed[trimmed.length - 1] === '"') {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  if (trimmed.length >= 2 && trimmed[0] === "'" && trimmed[trimmed.length - 1] === "'") {
    return trimmed.slice(1, -1);
  }
  return null;
}

function cargoCfgMatchesTarget(cfgExpr, activeTarget) {
  const s = cfgExpr.trim().replace(/^['"]|['"]$/g, "");
  if (s === "cfg(all())") return true;
  if (!activeTarget) return false;
  const isWindows = /-windows-/i.test(activeTarget);
  const isMacos = /-apple-darwin/i.test(activeTarget);
  const isLinux = /-linux-/i.test(activeTarget);
  const isUnix = isLinux || isMacos || /-(freebsd|netbsd|openbsd|dragonfly|solaris|illumos|android)/i.test(activeTarget);
  if (/^cfg\(\s*windows\s*\)$/.test(s)) return isWindows;
  if (/^cfg\(\s*unix\s*\)$/.test(s)) return isUnix;
  const osMatch = /^cfg\(\s*target_os\s*=\s*"([^"]+)"\s*\)$/.exec(s);
  if (osMatch) {
    const osName = osMatch[1];
    if (osName === "linux") return isLinux;
    if (osName === "windows") return isWindows;
    if (osName === "macos") return isMacos;
    return activeTarget.includes(`-${osName}`);
  }
  const archMatch = /^cfg\(\s*target_arch\s*=\s*"([^"]+)"\s*\)$/.exec(s);
  if (archMatch) {
    return activeTarget.startsWith(`${archMatch[1]}-`);
  }
  /* Conservative fallback for complex cfg() predicates: treat as matching only if it does not clearly target another OS. */
  if (/\bwindows\b/.test(s) && !isWindows) return false;
  if (/\bmacos\b|\bios\b/.test(s) && !isMacos) return false;
  return true;
}

function inspectCargoRustflagsConfig(startDir, env, explicitTarget) {
  const candidates = [];
  let dir = path.resolve(startDir);
  while (true) {
    /* Cargo prefers `config` over `config.toml` when both exist in the same directory. */
    candidates.push(path.join(dir, ".cargo", "config"), path.join(dir, ".cargo", "config.toml"));
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  const cargoHome = env.CARGO_HOME || path.join(os.homedir(), ".cargo");
  if (cargoHome) {
    candidates.push(path.join(cargoHome, "config"), path.join(cargoHome, "config.toml"));
  }

  let configBuildTarget = env.CARGO_BUILD_TARGET || explicitTarget || "";
  const parsedFiles = [];
  for (const cfgPath of candidates) {
    try {
      if (!fs.existsSync(cfgPath)) continue;
      const text = fs.readFileSync(cfgPath, "utf8");
      parsedFiles.push(text);
      if (!configBuildTarget) {
        let inBuild = false;
        for (const rawLine of text.split(/\r?\n/)) {
          const line = rawLine.replace(/#.*$/, "").trim();
          if (!line) continue;
          if (line.startsWith("[")) {
            inBuild = line === "[build]";
            continue;
          }
          const m = inBuild ? /^target\s*=\s*(.+)$/.exec(line) : /^build\.target\s*=\s*(.+)$/.exec(line);
          if (m) {
            const val = parseTomlQuotedString(m[1]);
            if (val) {
              configBuildTarget = val;
              break;
            }
          }
        }
      }
    } catch {
      // ignore unreadable config
    }
  }

  const activeTarget = configBuildTarget || getRustHostTriple();
  const activeTargetEnvVar = activeTarget ? `CARGO_TARGET_${normalizeCargoTargetEnvKey(activeTarget)}_RUSTFLAGS` : "";
  let hasActiveTargetRustflags =
    Boolean(activeTargetEnvVar && Object.prototype.hasOwnProperty.call(env, activeTargetEnvVar));
  let buildRustflagsString = null;

  for (const text of parsedFiles) {
    let section = "";
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, "").trim();
      if (!line) continue;
      if (line.startsWith("[")) {
        section = line;
        continue;
      }
      const isBuildSection = section === "[build]";
      const targetMatch = /^\[target\.(.+)\]$/.exec(section);
      const isMatchingTargetSection = Boolean(
        targetMatch &&
          ((activeTarget && targetMatch[1].replace(/^['"]|['"]$/g, "") === activeTarget) ||
            (/cfg\(/.test(targetMatch[1]) && cargoCfgMatchesTarget(targetMatch[1], activeTarget)))
      );
      if (isMatchingTargetSection && /^rustflags\s*=/.test(line)) {
        hasActiveTargetRustflags = true;
      } else {
        const dottedTarget = /^target\.([^=]+)\.rustflags\s*=/.exec(line);
        if (
          dottedTarget &&
          ((activeTarget && dottedTarget[1].replace(/^['"]|['"]$/g, "") === activeTarget) ||
            (/cfg\(/.test(dottedTarget[1]) && cargoCfgMatchesTarget(dottedTarget[1], activeTarget)))
        ) {
          hasActiveTargetRustflags = true;
        }
      }
      if (buildRustflagsString === null) {
        const buildRf = isBuildSection ? /^rustflags\s*=\s*(.+)$/.exec(line) : /^build\.rustflags\s*=\s*(.+)$/.exec(line);
        if (buildRf) {
          const strVal = parseTomlQuotedString(buildRf[1]);
          if (strVal !== null) {
            buildRustflagsString = strVal;
          }
        }
      }
    }
  }

  return { activeTarget, hasActiveTargetRustflags, buildRustflagsString };
}

function buildCargoRustflagsInvocation(baseEnv, generatedFlags, startDir = REPO_ROOT, explicitTarget = "") {
  const cargoEnv = { ...baseEnv };
  const extraCargoArgs = [];
  if (Object.prototype.hasOwnProperty.call(baseEnv, "CARGO_ENCODED_RUSTFLAGS")) {
    const existing = baseEnv.CARGO_ENCODED_RUSTFLAGS
      ? baseEnv.CARGO_ENCODED_RUSTFLAGS.split("\x1f").filter(Boolean)
      : [];
    cargoEnv.CARGO_ENCODED_RUSTFLAGS = [...existing, ...generatedFlags].join("\x1f");
  } else if (Object.prototype.hasOwnProperty.call(baseEnv, "RUSTFLAGS")) {
    const existing = baseEnv.RUSTFLAGS ? baseEnv.RUSTFLAGS.trim().split(/\s+/).filter(Boolean) : [];
    delete cargoEnv.RUSTFLAGS;
    cargoEnv.CARGO_ENCODED_RUSTFLAGS = [...existing, ...generatedFlags].join("\x1f");
  } else {
    const cfg = inspectCargoRustflagsConfig(startDir, baseEnv, explicitTarget);
    if (!cfg.hasActiveTargetRustflags && cfg.buildRustflagsString !== null) {
      /* String-valued [build] rustflags cannot merge with an array --config; promote cleanly via CARGO_ENCODED_RUSTFLAGS. */
      const existing = cfg.buildRustflagsString.trim().split(/\s+/).filter(Boolean);
      cargoEnv.CARGO_ENCODED_RUSTFLAGS = [...existing, ...generatedFlags].join("\x1f");
    } else {
      const tomlArr = `[${generatedFlags.map((f) => JSON.stringify(f)).join(",")}]`;
      const cfgKey = cfg.hasActiveTargetRustflags ? 'target."cfg(all())".rustflags' : "build.rustflags";
      extraCargoArgs.push("--config", `${cfgKey}=${tomlArr}`);
    }
  }
  return { cargoEnv, extraCargoArgs };
}

/**
 * Resolve the single-source-of-truth Rust `vs-ffi` static library (`libvibeslayer.a`, backed by `ring`)
 * and `vibeslayer.h` header. Builds `vs-ffi` automatically with path-prefix remapping (and optional
 * `panic=abort` + `force-unwind-tables=no` when `opts.noUnwind` is enabled) inside the Cargo workspace.
 */
function ensureVibeslayerFfi(opts = {}) {
  const noUnwind = opts.noUnwind === true && process.platform === "linux";
  const baseTargetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
  const targetDir = noUnwind ? path.join(baseTargetDir, "vs-ffi-nounwind") : baseTargetDir;

  const includeCandidates = [
    process.env.VIBESLAYER_FFI_INCLUDE,
    path.join(REPO_ROOT, "vibeslayer-native-core", "sdk_c"),
    SRC,
    "/usr/include",
  ].filter(Boolean);
  const includeDir = includeCandidates.find((d) => fs.existsSync(path.join(d, "vibeslayer.h")));
  if (!includeDir) {
    throw new Error(
      "VIBESLAYER_FFI_HEADER_MISSING: could not locate vibeslayer.h (set VIBESLAYER_FFI_INCLUDE and VIBESLAYER_FFI_LIB when building native kits outside the Cargo workspace)"
    );
  }

  let staticLib = process.env.VIBESLAYER_FFI_LIB && fs.existsSync(process.env.VIBESLAYER_FFI_LIB)
    ? process.env.VIBESLAYER_FFI_LIB
    : null;

  const manifest = path.join(REPO_ROOT, "Cargo.toml");
  if (!staticLib && fs.existsSync(manifest)) {
    const cargoArgs = [
      "build",
      "--release",
      "--manifest-path",
      manifest,
      "--target-dir",
      targetDir,
      "-p",
      "vs-ffi",
      "--message-format=json-render-diagnostics",
    ];
    if (fs.existsSync(path.join(REPO_ROOT, "Cargo.lock"))) {
      cargoArgs.splice(1, 0, "--locked");
    }
    /*
     * Preserve Cargo's rustflags precedence (CARGO_ENCODED_RUSTFLAGS including empty "",
     * RUSTFLAGS, active target.<triple>.rustflags / CARGO_TARGET_<TRIPLE>_RUSTFLAGS, and
     * build.rustflags including string-valued entries) with cwd pinned to REPO_ROOT.
     */
    const generatedFlags = [];
    if (noUnwind) {
      generatedFlags.push("-C", "panic=abort", "-C", "force-unwind-tables=no");
    }
    for (const [from, to] of getPathRemapEntries()) {
      generatedFlags.push(`--remap-path-prefix=${from}=${to}`);
    }
    const { cargoEnv, extraCargoArgs } = buildCargoRustflagsInvocation(process.env, generatedFlags, REPO_ROOT);
    cargoArgs.push(...extraCargoArgs);
    if (noUnwind) {
      cargoEnv.CARGO_PROFILE_RELEASE_PANIC = "abort";
      cargoEnv.CARGO_PROFILE_RELEASE_LTO = "thin";
    }
    if (process.platform === "linux" && gccSupportsFlag("-ffile-prefix-map=/a=/b")) {
      const cflagParts = [];
      if (process.env.CFLAGS) cflagParts.push(process.env.CFLAGS);
      if (noUnwind) cflagParts.push("-fno-asynchronous-unwind-tables", "-fno-unwind-tables");
      for (const [from, to] of getPathRemapEntries()) {
        if (!from.includes(" ") && !to.includes(" ")) {
          cflagParts.push(`-ffile-prefix-map=${from}=${to}`);
        }
      }
      cargoEnv.CFLAGS = cflagParts.join(" ").trim();
    }
    const cargoOut = execFileSync("cargo", cargoArgs, {
      cwd: REPO_ROOT,
      env: cargoEnv,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "inherit"],
    });
    for (const line of cargoOut.split(/\r?\n/)) {
      if (!line.startsWith("{")) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.reason === "compiler-artifact" && msg.target && msg.target.name === "vibeslayer" && Array.isArray(msg.filenames)) {
          const libPath = msg.filenames.find((f) => typeof f === "string" && (f.endsWith("libvibeslayer.a") || f.endsWith("vibeslayer.lib")));
          if (libPath && fs.existsSync(libPath)) {
            staticLib = libPath;
          }
        }
      } catch {
        // ignore non-JSON lines
      }
    }
    if (!staticLib) {
      const built = path.join(targetDir, "release", "libvibeslayer.a");
      if (fs.existsSync(built)) staticLib = built;
    }
  }
  if (!staticLib && !noUnwind) {
    const staticCandidates = [
      path.join(REPO_ROOT, "vibeslayer-native-core", "bin", "libvibeslayer.a"),
      path.join(targetDir, "release", "libvibeslayer.a"),
      path.join(baseTargetDir, "release", "libvibeslayer.a"),
      path.join(baseTargetDir, "debug", "libvibeslayer.a"),
      path.join(REPO_ROOT, "target", "release", "libvibeslayer.a"),
      path.join(REPO_ROOT, "target", "debug", "libvibeslayer.a"),
    ].filter(Boolean);
    staticLib = staticCandidates.find((p) => fs.existsSync(p));
  }
  if (!staticLib) {
    throw new Error(
      "VIBESLAYER_FFI_LIB_MISSING: build Rust `vs-ffi` (`cargo build --release -p vs-ffi`) or set VIBESLAYER_FFI_LIB"
    );
  }

  const sysLibs = process.platform === "linux" ? ["-lpthread", "-ldl", "-lm"] : ["-lm"];
  return {
    includeDir,
    staticLib,
    gcFlags: process.platform === "linux" ? ["-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"] : [],
    sysLibs,
  };
}

function buildNativeArtifacts() {
  fs.mkdirSync(OUT, { recursive: true });

  const soPath = path.join(OUT, "libvsmobile.so");
  const mobileRunnerPath = path.join(OUT, "vs_mobile_runner");
  const enclaveElfPath = path.join(OUT, "vs_desktop_enclave");
  const enclaveWinPath = path.join(OUT, "vs_desktop_enclave_win64.exe");
  const { cetCflags, hardeningLdflags, extraCflags, extraLdflags } = getLinuxCompilerFlags({
    stripMetadata: true,
    stripUnwindTables: true,
    zeroCallUsedRegs: true,
  });
  const ffi = ensureVibeslayerFfi({ noUnwind: true });

  execFileSync("gcc", [
    "-O3", "-fPIC", "-shared",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...extraCflags,
    ...ffi.gcFlags,
    ...hardeningLdflags,
    ...extraLdflags,
    "-Wall", "-Wextra",
    `-I${ffi.includeDir}`,
    path.join(SRC, "vs_mobile_jni.c"),
    ffi.staticLib,
    ...ffi.sysLibs,
    "-o", soPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["--strip-unneeded", soPath], { stdio: "inherit" });
  stripElfComments(soPath);
  stripElfUnwindSections(soPath);

  execFileSync("gcc", [
    "-O3", "-fPIE", "-pie",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...extraCflags,
    ...hardeningLdflags,
    ...extraLdflags,
    "-Wall", "-Wextra",
    path.join(SRC, "vs_mobile_runner.c"),
    "-ldl",
    "-o", mobileRunnerPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["-s", mobileRunnerPath], { stdio: "inherit" });
  stripElfComments(mobileRunnerPath);
  stripElfUnwindSections(mobileRunnerPath);

  execFileSync("gcc", [
    "-O3", "-s", "-fPIE", "-pie",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...extraCflags,
    ...ffi.gcFlags,
    ...hardeningLdflags,
    ...extraLdflags,
    "-Wall", "-Wextra",
    `-I${ffi.includeDir}`,
    path.join(SRC, "vs_desktop_enclave.c"),
    ffi.staticLib,
    ...ffi.sysLibs,
    "-o", enclaveElfPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["-s", enclaveElfPath], { stdio: "inherit" });
  stripElfComments(enclaveElfPath);
  stripElfUnwindSections(enclaveElfPath);

  const winStaticLib = path.join(REPO_ROOT, "target", "x86_64-pc-windows-gnu", "release", "libvibeslayer.a");
  if (fs.existsSync(winStaticLib)) {
    try {
      execFileSync("x86_64-w64-mingw32-gcc", [
        "-O3", "-s", "-Wall", "-Wextra",
        `-I${ffi.includeDir}`,
        path.join(SRC, "vs_desktop_enclave.c"),
        winStaticLib,
        "-lws2_32", "-luserenv", "-lbcrypt", "-lntdll",
        "-o", enclaveWinPath,
      ], { stdio: "inherit" });
    } catch {
      // Optional cross-compiler
    }
  }

  return {
    soPath,
    mobileRunnerPath,
    enclaveElfPath,
    enclaveWinExists: fs.existsSync(enclaveWinPath),
    enclaveWinPath,
  };
}

if (require.main === module) {
  console.log(JSON.stringify(buildNativeArtifacts(), null, 2));
}

module.exports = {
  buildCargoRustflagsInvocation,
  buildNativeArtifacts,
  ensureVibeslayerFfi,
  gccSupportsFlag,
  getLinuxCompilerFlags,
  getPathRemapEntries,
  stripElfComments,
  stripElfUnwindSections,
};
