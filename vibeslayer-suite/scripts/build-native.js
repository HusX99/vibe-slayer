"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(ROOT, "..");
const SRC = path.join(ROOT, "native_src");
const OUT = path.join(ROOT, "dist_bin");

function getLinuxCompilerFlags() {
  const isLinux = process.platform === "linux";
  const isLinuxX64 = isLinux && process.arch === "x64";
  const cetCflags = isLinuxX64 ? ["-fcf-protection=full"] : [];
  /* Note: do not pass -z,ibt,-z,shstk when linking Rust/ring objects without CET endbr64 notes. */
  const hardeningLdflags = isLinux ? ["-Wl,-z,relro,-z,now"] : [];
  return { cetCflags, hardeningLdflags };
}

/**
 * Resolve the single-source-of-truth Rust `vs-ffi` static library (`libvibeslayer.a`, backed by `ring`)
 * and `vibeslayer.h` header. Builds `vs-ffi` automatically when running inside the Cargo workspace.
 */
function ensureVibeslayerFfi() {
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

  const targetDir = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, "target");
  let staticLib = process.env.VIBESLAYER_FFI_LIB && fs.existsSync(process.env.VIBESLAYER_FFI_LIB)
    ? process.env.VIBESLAYER_FFI_LIB
    : null;

  const manifest = path.join(REPO_ROOT, "Cargo.toml");
  if (!staticLib && fs.existsSync(manifest)) {
    const cargoArgs = ["build", "--release", "--manifest-path", manifest, "--target-dir", targetDir, "-p", "vs-ffi"];
    if (fs.existsSync(path.join(REPO_ROOT, "Cargo.lock"))) {
      cargoArgs.splice(1, 0, "--locked");
    }
    execFileSync("cargo", cargoArgs, { stdio: "inherit" });
    const built = path.join(targetDir, "release", "libvibeslayer.a");
    if (fs.existsSync(built)) staticLib = built;
  }
  if (!staticLib) {
    const staticCandidates = [
      path.join(REPO_ROOT, "vibeslayer-native-core", "bin", "libvibeslayer.a"),
      path.join(targetDir, "release", "libvibeslayer.a"),
      path.join(targetDir, "debug", "libvibeslayer.a"),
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
  const { cetCflags, hardeningLdflags } = getLinuxCompilerFlags();
  const ffi = ensureVibeslayerFfi();

  const excludeLibsFlags = process.platform === "linux" ? ["-Wl,--exclude-libs,ALL"] : [];
  execFileSync("gcc", [
    "-O3", "-fPIC", "-shared", "-fvisibility=hidden",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...ffi.gcFlags,
    ...hardeningLdflags,
    ...excludeLibsFlags,
    "-Wall", "-Wextra",
    `-I${ffi.includeDir}`,
    path.join(SRC, "vs_mobile_jni.c"),
    ffi.staticLib,
    ...ffi.sysLibs,
    "-o", soPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["--strip-unneeded", soPath], { stdio: "inherit" });

  execFileSync("gcc", [
    "-O3", "-fPIE", "-pie",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...hardeningLdflags,
    "-Wall", "-Wextra",
    path.join(SRC, "vs_mobile_runner.c"),
    "-ldl",
    "-o", mobileRunnerPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["-s", mobileRunnerPath], { stdio: "inherit" });

  execFileSync("gcc", [
    "-O3", "-s", "-fPIE", "-pie",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...ffi.gcFlags,
    ...hardeningLdflags,
    "-Wall", "-Wextra",
    `-I${ffi.includeDir}`,
    path.join(SRC, "vs_desktop_enclave.c"),
    ffi.staticLib,
    ...ffi.sysLibs,
    "-o", enclaveElfPath,
  ], { stdio: "inherit" });
  execFileSync("strip", ["-s", enclaveElfPath], { stdio: "inherit" });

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

module.exports = { buildNativeArtifacts, ensureVibeslayerFfi, getLinuxCompilerFlags };
