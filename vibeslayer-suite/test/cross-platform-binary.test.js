"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const {
  defineSuitePolicy,
  createLeaseAuthority,
  nativeProduct,
  autoProtect,
} = require("../src/index.js");

const VS_CLI = path.resolve(__dirname, "../cli/vs.js");

function makeAuthority() {
  const kp = crypto.generateKeyPairSync("ed25519");
  const policy = defineSuitePolicy({
    enabled: true,
    masterKey: crypto.randomBytes(32),
    signingPrivateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }),
    signingPublicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }),
    actions: {
      "native.vault.exec": {
        product: "native",
        requiredScopes: ["native:exec"],
        ttlMs: 30_000,
        maxUses: 16,
        params: {
          profile: { type: "enum", values: ["xplat-v25"] },
        },
      },
    },
  });
  return createLeaseAuthority(policy);
}

/* Freestanding PIC Feistel kernel identical across Linux ELF64, Windows PE64, and macOS Mach-O64. */
const CUSTOM_FEISTEL_KERNEL_C = `
#include <stddef.h>
#include <stdint.h>
#ifndef _WIN32
__attribute__((visibility("default")))
#endif
int vs_protected_kernel(const uint8_t *buf, size_t len) {
    uint32_t l = 0x517cc1b7U;
    uint32_t r = 0x27d4eb2dU;
    for (size_t i = 0; i < len; i++) {
        uint32_t f = ((r ^ (uint32_t)buf[i]) * 0x165667b1U);
        f ^= (f >> 13);
        uint32_t nl = r;
        r = l ^ f;
        l = nl;
    }
    return (int)((l ^ r) & 0x7fffffffU);
}
`;

function computeExpectedFeistelTag(buf) {
  let l = 0x517cc1b7 >>> 0;
  let r = 0x27d4eb2d >>> 0;
  for (let i = 0; i < buf.length; i++) {
    let f = Math.imul((r ^ buf[i]) >>> 0, 0x165667b1) >>> 0;
    f = (f ^ (f >>> 13)) >>> 0;
    const nl = r;
    r = (l ^ f) >>> 0;
    l = nl;
  }
  return ((l ^ r) & 0x7fffffff) | 0;
}

function computeExpectedFnv1aTag(buf) {
  let acc = 2166136261 >>> 0;
  for (let i = 0; i < buf.length; i++) {
    acc = (acc ^ buf[i]) >>> 0;
    acc = Math.imul(acc, 16777619) >>> 0;
  }
  return (acc & 0x7fffffff) | 0;
}

function makeCleanEnv(extra = {}) {
  const base = {};
  for (const k of [
    "PATH",
    "Path",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "COMSPEC",
    "ComSpec",
  ]) {
    if (process.env[k] !== undefined) base[k] = process.env[k];
  }
  return { ...base, ...extra };
}

function resignMacosTestBinary(filePath, allowJit, tmpDir) {
  const args = ["--force", "--sign", "-", "--options", "runtime"];
  if (allowJit) {
    const entPath = path.join(tmpDir, "tamper_ent.plist");
    if (!fs.existsSync(entPath)) {
      fs.writeFileSync(
        entPath,
        [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
          '<plist version="1.0"><dict>',
          "  <key>com.apple.security.cs.allow-jit</key><true/>",
          "</dict></plist>",
          "",
        ].join("\n"),
        { mode: 0o600 }
      );
    }
    args.push("--entitlements", entPath);
  }
  args.push(filePath);
  execFileSync("codesign", args, { stdio: "pipe", timeout: 30000 });
}

test("XPLAT-1. Cross-platform binary parser, Fat Mach-O, PE DLL, and short-buffer fail-closed invariants", () => {
  /* 0..3 byte Buffers must throw vsError UNSUPPORTED_BINARY (never raw RangeError). */
  for (const tiny of [Buffer.alloc(0), Buffer.from([0x4d]), Buffer.from("MZ"), Buffer.from([0x7f, 0x45, 0x4c])]) {
    assert.throws(() => nativeProduct.auditProtectedBinary(tiny), /UNSUPPORTED_BINARY/);
    const chk = nativeProduct.inspectRunnableBinary(tiny);
    assert.equal(chk.runnable, false);
    assert.equal(chk.code, "UNSUPPORTED_BINARY");
  }

  /* Universal/Fat Mach-O binaries with valid arch headers must fail closed with FAT_MACHO_UNSUPPORTED. */
  for (const [magic, isBe, is64] of [
    [0xbebafeca, true, false],
    [0xcafebabe, false, false],
    [0xbfbafeca, true, true],
    [0xcafebabf, false, true],
  ]) {
    const fatBuf = Buffer.alloc(128);
    fatBuf.writeUInt32LE(magic, 0);
    if (isBe) fatBuf.writeUInt32BE(1, 4);
    else fatBuf.writeUInt32LE(1, 4);
    if (is64) {
      if (isBe) {
        fatBuf.writeUInt32BE(0x0100000c, 8);
        fatBuf.writeBigUInt64BE(64n, 16);
        fatBuf.writeBigUInt64BE(64n, 24);
      } else {
        fatBuf.writeUInt32LE(0x0100000c, 8);
        fatBuf.writeBigUInt64LE(64n, 16);
        fatBuf.writeBigUInt64LE(64n, 24);
      }
    } else if (isBe) {
      fatBuf.writeUInt32BE(0x0100000c, 8);
      fatBuf.writeUInt32BE(64, 16);
      fatBuf.writeUInt32BE(64, 20);
    } else {
      fatBuf.writeUInt32LE(0x0100000c, 8);
      fatBuf.writeUInt32LE(64, 16);
      fatBuf.writeUInt32LE(64, 20);
    }
    const chk = nativeProduct.inspectRunnableBinary(fatBuf);
    assert.equal(chk.runnable, false);
    assert.equal(chk.code, "FAT_MACHO_UNSUPPORTED");
    assert.throws(() => nativeProduct.auditProtectedBinary(fatBuf), /FAT_MACHO_UNSUPPORTED/);
  }

  /* Java .class files start with big-endian 0xCAFEBABE + major_version (e.g. 65); must NOT be misclassified as Fat Mach-O. */
  const javaClass = Buffer.alloc(128);
  javaClass.writeUInt32BE(0xcafebabe, 0);
  javaClass.writeUInt16BE(0, 4);
  javaClass.writeUInt16BE(65, 6);
  assert.equal(nativeProduct.isFatMachOBuffer(javaClass), false);
  const javaChk = nativeProduct.inspectRunnableBinary(javaClass);
  assert.equal(javaChk.runnable, false);
  assert.equal(javaChk.code, "UNSUPPORTED_BINARY");

  /* Truncated Mach-O 64-bit header with MH_EXECUTE + LC_MAIN but no __TEXT segment must fail closed. */
  const fakeMachO = Buffer.alloc(128);
  fakeMachO.writeUInt32LE(0xfeedfacf, 0);
  fakeMachO.writeUInt32LE(0x0100000c, 4); // ARM64
  fakeMachO.writeUInt32LE(2, 12);         // MH_EXECUTE
  fakeMachO.writeUInt32LE(1, 16);         // ncmds = 1
  fakeMachO.writeUInt32LE(24, 20);        // sizeofcmds = 24
  fakeMachO.writeUInt32LE(0x80000028, 32); // LC_MAIN
  fakeMachO.writeUInt32LE(24, 36);         // cmdsize = 24
  fakeMachO.writeBigUInt64LE(0x100n, 40);
  const fakeMoCheck = nativeProduct.inspectRunnableMachO64(fakeMachO, { checkHostArch: false });
  assert.equal(fakeMoCheck.runnable, false);
  assert.equal(fakeMoCheck.code, "NOT_RUNNABLE_MACHO64");

  /* Synthetic PE32+ image: runnable when DLL flag is clear + CUI subsystem; rejected for DLL flag or EFI subsystem. */
  const makeSyntheticPe = ({ characteristics, subsystem }) => {
    const pe = Buffer.alloc(1024);
    pe.write("MZ", 0, "ascii");
    pe.writeUInt32LE(0x80, 60);
    pe.write("PE\0\0", 0x80, "ascii");
    pe.writeUInt16LE(0x8664, 0x80 + 4);            // AMD64
    pe.writeUInt16LE(1, 0x80 + 6);                 // 1 section
    pe.writeUInt16LE(240, 0x80 + 20);              // optHdrSz
    pe.writeUInt16LE(characteristics, 0x80 + 22);
    pe.writeUInt16LE(0x020b, 0x80 + 24);           // PE32+
    pe.writeUInt32LE(0x1000, 0x80 + 24 + 16);      // AddressOfEntryPoint
    pe.writeUInt32LE(0x1000, 0x80 + 24 + 32);      // SectionAlignment
    pe.writeUInt32LE(0x200, 0x80 + 24 + 36);       // FileAlignment
    pe.writeUInt32LE(0x2000, 0x80 + 24 + 56);      // SizeOfImage
    pe.writeUInt32LE(0x200, 0x80 + 24 + 60);       // SizeOfHeaders
    pe.writeUInt16LE(subsystem, 0x80 + 24 + 68);   // Subsystem
    const secOff = 0x80 + 24 + 240;
    pe.write(".text\0\0\0", secOff, "ascii");
    pe.writeUInt32LE(0x200, secOff + 8);           // VirtualSize
    pe.writeUInt32LE(0x1000, secOff + 12);         // VirtualAddress
    pe.writeUInt32LE(0x200, secOff + 16);          // SizeOfRawData
    pe.writeUInt32LE(0x200, secOff + 20);          // PointerToRawData
    pe.writeUInt32LE(0x60000020, secOff + 36);     // CODE | EXECUTE | READ
    return pe;
  };
  assert.equal(
    nativeProduct.inspectRunnablePe64(makeSyntheticPe({ characteristics: 0x0022, subsystem: 3 }), {
      checkHostArch: false,
    }).runnable,
    true
  );
  const dllCheck = nativeProduct.inspectRunnablePe64(
    makeSyntheticPe({ characteristics: 0x2022, subsystem: 3 }),
    { checkHostArch: false }
  );
  assert.equal(dllCheck.runnable, false);
  assert.equal(dllCheck.code, "NOT_RUNNABLE_PE64");
  const efiCheck = nativeProduct.inspectRunnablePe64(
    makeSyntheticPe({ characteristics: 0x0022, subsystem: 10 }),
    { checkHostArch: false }
  );
  assert.equal(efiCheck.runnable, false);
  assert.equal(efiCheck.code, "NOT_RUNNABLE_PE64");

  /* ELF, PE, and Mach-O inspection honor caller opts.maxBytes including explicit 0. */
  const oversizedElf = Buffer.alloc(256);
  oversizedElf[0] = 0x7f;
  oversizedElf[1] = 0x45;
  oversizedElf[2] = 0x4c;
  oversizedElf[3] = 0x46;
  const elfCapCheck = nativeProduct.inspectRunnableBinary(oversizedElf, { maxBytes: 128 });
  assert.equal(elfCapCheck.runnable, false);
  assert.equal(elfCapCheck.code, "TARGET_ELF_BOUNDS");
  assert.equal(
    nativeProduct.inspectRunnablePe64(makeSyntheticPe({ characteristics: 0x0022, subsystem: 3 }), {
      checkHostArch: false,
      maxBytes: 0,
    }).code,
    "TARGET_PE_BOUNDS"
  );

  /* Unsupported targetPlatform throws UNSUPPORTED_PLATFORM. */
  const authority = makeAuthority();
  assert.throws(
    () =>
      nativeProduct.buildProtectedBinary({
        authority,
        outDir: os.tmpdir(),
        assetId: "bad-plat",
        plainPayload: Buffer.from("x"),
        targetPlatform: "freebsd",
      }),
    /UNSUPPORTED_PLATFORM/
  );
});

test("XPLAT-2. Native host buildProtectedBinary + protectBinary + auditProtectedBinary + CLI end-to-end", async (t) => {
  if (!["linux", "win32", "darwin"].includes(process.platform)) {
    t.skip(`Unsupported host platform '${process.platform}'`);
    return;
  }

  const authority = makeAuthority();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-xplat-host-"));
  const secretPayload = Buffer.from("VIBESLAYER_XPLAT_V25_VAULT_SECRET_2026_OK", "utf8");
  const expectedFeistel = computeExpectedFeistelTag(secretPayload);
  const expectedFnv1a = computeExpectedFnv1aTag(secretPayload);
  const expectedPayloadSha = crypto.createHash("sha256").update(secretPayload).digest("hex");
  const cleanEnv = makeCleanEnv();
  const exeExt = process.platform === "win32" ? ".exe" : "";

  try {
    /* 1. Build FORTRESS native vault with custom encrypted PIC Feistel .text kernel */
    const vaultFortress = nativeProduct.buildProtectedBinary({
      authority,
      outDir: tmpDir,
      binaryName: `vault_fortress${exeExt}`,
      assetId: "xplat-fortress-v25",
      plainPayload: secretPayload,
      hardening: "fortress",
      kernelSource: CUSTOM_FEISTEL_KERNEL_C,
    });
    const vfBuf = fs.readFileSync(vaultFortress.binaryPath);

    /* Zero plaintext payload, zero assetId, and zero Feistel constants on disk */
    assert.equal(vfBuf.includes(Buffer.from("XPLAT_V25_VAULT")), false);
    assert.equal(vfBuf.includes(Buffer.from("xplat-fortress-v25")), false);
    for (const c32 of [0x517cc1b7, 0x27d4eb2d, 0x165667b1]) {
      const le = Buffer.alloc(4);
      le.writeUInt32LE(c32, 0);
      assert.equal(vfBuf.includes(le), false, `Feistel constant 0x${c32.toString(16)} leaked on disk`);
    }

    const vfAudit = nativeProduct.auditProtectedBinary(vaultFortress.binaryPath);
    assert.deepEqual(vfAudit.leakedBuildPaths, []);
    assert.deepEqual(vfAudit.leakedProtocolStrings, []);
    if (process.platform === "linux") {
      assert.equal(vfAudit.format, "elf64");
      assert.equal(vfAudit.hardeningScore, 95);
    } else if (process.platform === "win32") {
      assert.equal(vfAudit.format, "pe64");
      assert.equal(vfAudit.hasAslr, true);
      assert.equal(vfAudit.hasHighEntropyVa, true);
      assert.equal(vfAudit.hasNxCompat, true);
      assert.equal(vfAudit.hasRwxSection, false);
      assert.equal(vfAudit.hasDebugDir, false);
      assert.equal(vfAudit.hasRichHeader, false);
      assert.deepEqual(vfAudit.leakedRuntimeDlls, []);
      assert.ok(vfAudit.hardeningScore >= 95, `Expected PE64 score >= 95, got ${vfAudit.hardeningScore}`);
    } else if (process.platform === "darwin") {
      assert.equal(vfAudit.format, "macho64");
      assert.equal(vfAudit.isPie, true);
      assert.equal(vfAudit.hasNxStack, true);
      assert.equal(vfAudit.hasRwxSegment, false);
      assert.equal(vfAudit.hasRestrictSegment, true);
      assert.equal(vfAudit.hasCodeSignature, true);
      assert.equal(vfAudit.hasLocalSymbols, false);
      assert.equal(vfAudit.hardeningScore, 100);
      execFileSync("codesign", ["--verify", "--deep", "--strict", vaultFortress.binaryPath], { stdio: "pipe" });
    }

    /* CLI `vs audit-bin --json` parity */
    const cliAudit = spawnSync(process.execPath, [VS_CLI, "audit-bin", vaultFortress.binaryPath, "--json"], {
      encoding: "utf8",
      env: cleanEnv,
      timeout: 30000,
    });
    assert.equal(cliAudit.status, 0, `vs audit-bin failed: ${cliAudit.stderr}`);
    assert.equal(JSON.parse(cliAudit.stdout).hardeningScore, vfAudit.hardeningScore);

    const vfLease = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "xplat-v25" },
      subject: "xplat-eng",
      scopes: ["native:exec"],
      assetId: "xplat-fortress-v25",
      textSectionSha256Hex: vaultFortress.textSectionSha256Hex,
    });

    /* Execute FORTRESS vault via --stdin and prove encrypted PIC .text W^X Feistel kernel ran */
    const vfRun = spawnSync(vaultFortress.binaryPath, ["--stdin"], {
      input: `${vfLease}\n`,
      encoding: "utf8",
      env: cleanEnv,
      timeout: 30000,
    });
    assert.equal(vfRun.status, 0, `Fortress vault failed (status=${vfRun.status}): ${vfRun.stderr}`);
    const vfOut = JSON.parse(vfRun.stdout.trim());
    assert.equal(vfOut.ok, true);
    assert.equal(vfOut.dumpable, 0);
    assert.equal(vfOut.textProtected, 1);
    assert.equal(vfOut.kernelTag, expectedFeistel);
    assert.equal(vfOut.payloadSha256, expectedPayloadSha);

    /* Reject missing key, argv key (stdin-only), and wrong key */
    assert.equal(spawnSync(vaultFortress.binaryPath, [], { env: cleanEnv, timeout: 30000 }).status, 2);
    assert.equal(spawnSync(vaultFortress.binaryPath, [vfLease], { env: cleanEnv, timeout: 30000 }).status, 2);
    assert.equal(
      spawnSync(vaultFortress.binaryPath, ["--stdin"], {
        input: `${"0".repeat(64)}\n`,
        env: cleanEnv,
        timeout: 30000,
      }).status,
      3
    );

    /*
     * Reject hostile loader/profiler env var with exit 4.
     * Note: on macOS Hardened Runtime + __RESTRICT, dyld strips DYLD_* before constructors execute,
     * so we verify constructor/guard rejection with MallocStackLogging=1 (which dyld does NOT strip)
     * and verify DYLD_INSERT_LIBRARIES cannot inject a library.
     */
    const hostileEnv =
      process.platform === "win32"
        ? { COR_ENABLE_PROFILING: "1" }
        : process.platform === "darwin"
          ? { MallocStackLogging: "1" }
          : { GLIBC_TUNABLES: "glibc.malloc.check=0" };
    const vfHostile = spawnSync(vaultFortress.binaryPath, ["--stdin"], {
      input: `${vfLease}\n`,
      env: makeCleanEnv(hostileEnv),
      timeout: 30000,
    });
    assert.equal(vfHostile.status, 4, `Expected hostile env rejection (4), got ${vfHostile.status}`);
    if (process.platform === "darwin") {
      /* Verify nonexistent DYLD_INSERT_LIBRARIES path either gets stripped by dyld (0) or rejected by guard (4). */
      const dyldAttempt = spawnSync(vaultFortress.binaryPath, ["--stdin"], {
        input: `${vfLease}\n`,
        env: makeCleanEnv({ DYLD_INSERT_LIBRARIES: "/tmp/nonexistent_vs_evil.dylib" }),
        timeout: 30000,
      });
      assert.ok(
        dyldAttempt.status === 0 || dyldAttempt.status === 4,
        `Expected dyld-stripped (0) or guard-rejected (4) status on DYLD_INSERT_LIBRARIES, got ${dyldAttempt.status}`
      );
      /* Unmodified re-signed control proves re-signing alone still exits 0 before testing tamper -> exit 3. */
      const resignedControl = path.join(tmpDir, "vf_resigned_control");
      fs.writeFileSync(resignedControl, vfBuf, { mode: 0o755 });
      resignMacosTestBinary(resignedControl, true, tmpDir);
      const rcRun = spawnSync(resignedControl, ["--stdin"], {
        input: `${vfLease}\n`,
        encoding: "utf8",
        env: cleanEnv,
        timeout: 30000,
      });
      assert.equal(rcRun.status, 0, `Unmodified re-signed vault control failed (status=${rcRun.status})`);
    }

    /* Tamper .text (dead anchor), .rodata/__const, code_entry_offset, reserved, encrypted code_ct -> ALL exit 3! */
    assert.ok(vaultFortress.patchableTextFileOffset > 0, "Expected valid patchableTextFileOffset > 0");
    assert.ok(vaultFortress.patchableRodataFileOffset > 0, "Expected valid patchableRodataFileOffset > 0");
    for (const [label, offset] of [
      ["text", vaultFortress.patchableTextFileOffset],
      ["rodata", vaultFortress.patchableRodataFileOffset],
      ["code_entry_offset", vaultFortress.blobFileOffset + 20],
      ["reserved", vaultFortress.blobFileOffset + 145],
      ["encrypted_code_ct", vaultFortress.blobFileOffset + 4256],
    ]) {
      const mod = Buffer.from(vfBuf);
      mod[offset] ^= 0x01;
      const p = path.join(tmpDir, `vf_tamper_${label}${exeExt}`);
      fs.writeFileSync(p, mod, { mode: 0o755 });
      if (process.platform === "darwin") {
        resignMacosTestBinary(p, true, tmpDir);
      }
      const tr = spawnSync(p, ["--stdin"], {
        input: `${vfLease}\n`,
        encoding: "utf8",
        env: cleanEnv,
        timeout: 30000,
      });
      assert.equal(tr.status, 3, `Tampering ${label} must fail with exit 3 (got status=${tr.status}, signal=${tr.signal})`);
    }

    /* 2. Build STANDARD vault with encryptText: false -> verify FNV-1a fallback tag + argv lease works */
    const vaultStd = nativeProduct.buildProtectedBinary({
      authority,
      outDir: tmpDir,
      binaryName: `vault_std${exeExt}`,
      assetId: "xplat-std-v25",
      plainPayload: secretPayload,
      hardening: { level: "standard", encryptText: false },
    });
    const stdLease = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "xplat-v25" },
      subject: "xplat-eng",
      scopes: ["native:exec"],
      assetId: "xplat-std-v25",
      textSectionSha256Hex: vaultStd.textSectionSha256Hex,
    });
    const stdRun = spawnSync(vaultStd.binaryPath, [stdLease], { encoding: "utf8", env: cleanEnv, timeout: 30000 });
    assert.equal(stdRun.status, 0, `Standard vault failed: ${stdRun.stderr}`);
    const stdOut = JSON.parse(stdRun.stdout.trim());
    assert.equal(stdOut.textProtected, 0);
    assert.equal(stdOut.kernelTag, expectedFnv1a);
    assert.equal(stdOut.payloadSha256, expectedPayloadSha);

    /* 3. Compile real target executable and seal it with protectBinary (`fortress`) */
    const appC = path.join(tmpDir, "secret_xplat_app.c");
    const appBin = path.join(tmpDir, `secret_xplat_app${exeExt}`);
    fs.writeFileSync(
      appC,
      [
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "int main(int argc, char **argv) {",
        "  char buf[64] = {0};",
        "  if (fgets(buf, sizeof(buf), stdin)) {",
        "    size_t n = strlen(buf);",
        "    while (n > 0 && (buf[n-1] == '\\n' || buf[n-1] == '\\r')) buf[--n] = '\\0';",
        "  }",
        '  const char *no = getenv("NODE_OPTIONS");',
        '  printf("XPLAT_SECRET_FORMULA_2026:%s:%s:NO=%s\\n", argc > 1 ? argv[1] : "NONE", buf, no ? no : "NONE");',
        "  return 42;",
        "}",
        "",
      ].join("\n")
    );
    if (process.platform === "win32") {
      execFileSync("clang", ["--target=x86_64-pc-windows-msvc", "-O2", "-D_CRT_SECURE_NO_WARNINGS", appC, "-o", appBin]);
    } else if (process.platform === "darwin") {
      execFileSync("clang", ["-O2", "-fPIE", "-Wl,-pie", appC, "-o", appBin]);
    } else {
      execFileSync("gcc", ["-O2", "-fPIE", "-pie", appC, "-o", appBin]);
    }

    const sealedApp = nativeProduct.protectBinary({
      authority,
      inputPath: appBin,
      outDir: tmpDir,
      binaryName: `secret_xplat_app.sealed${exeExt}`,
      assetId: "xplat-app-v25",
      hardening: "fortress",
    });
    const saBuf = fs.readFileSync(sealedApp.binaryPath);
    assert.equal(saBuf.includes(Buffer.from("XPLAT_SECRET_FORMULA_2026")), false);
    assert.equal(saBuf.includes(Buffer.from("xplat-app-v25")), false);

    const saAudit = nativeProduct.auditProtectedBinary(sealedApp.binaryPath);
    assert.deepEqual(saAudit.leakedBuildPaths, []);
    assert.deepEqual(saAudit.leakedProtocolStrings, []);
    if (process.platform === "win32") {
      assert.deepEqual(saAudit.leakedRuntimeDlls, []);
      assert.ok(saAudit.hardeningScore >= 95);
    } else if (process.platform === "darwin") {
      assert.equal(saAudit.hardeningScore, 100);
      execFileSync("codesign", ["--verify", "--deep", "--strict", sealedApp.binaryPath], { stdio: "pipe" });
    }

    const saLease = nativeProduct.issueNativeLease({
      authority,
      action: "native.vault.exec",
      params: { profile: "xplat-v25" },
      subject: "xplat-eng",
      scopes: ["native:exec"],
      assetId: "xplat-app-v25",
      textSectionSha256Hex: sealedApp.textSectionSha256Hex,
    });

    /* --vs-verify-only authenticates strictly in RAM without executing the wrapped app */
    const saVerify = spawnSync(sealedApp.binaryPath, ["--vs-verify-only", "--stdin"], {
      input: `${saLease}\n`,
      encoding: "utf8",
      env: cleanEnv,
      timeout: 30000,
    });
    assert.equal(saVerify.status, 0, `--vs-verify-only failed: ${saVerify.stderr}`);
    assert.equal(saVerify.stdout.includes("XPLAT_SECRET_FORMULA_2026"), false);

    /* Live execution forwards CLI arg + user stdin + exit code 42 while keeping env clean */
    const saRun = spawnSync(sealedApp.binaryPath, ["--stdin", "--", "arg_xplat_ok"], {
      input: `${saLease}\nuser_xplat_stdin\n`,
      encoding: "utf8",
      env: cleanEnv,
      timeout: 30000,
    });
    assert.equal(saRun.status, 42, `Sealed binary failed (status=${saRun.status}): ${saRun.stderr}`);
    assert.equal(saRun.stdout.trim(), "XPLAT_SECRET_FORMULA_2026:arg_xplat_ok:user_xplat_stdin:NO=NONE");

    if (process.platform === "darwin") {
      const saControl = path.join(tmpDir, "sa_resigned_control");
      fs.writeFileSync(saControl, saBuf, { mode: 0o755 });
      resignMacosTestBinary(saControl, false, tmpDir);
      const scRun = spawnSync(saControl, ["--vs-verify-only", "--stdin"], {
        input: `${saLease}\n`,
        encoding: "utf8",
        env: cleanEnv,
        timeout: 30000,
      });
      assert.equal(scRun.status, 0, `Unmodified re-signed sealed app control failed (status=${scRun.status})`);
    }

    /* Tamper .text, .rodata/__const, and ciphertext -> ALL exit 3 */
    assert.ok(sealedApp.patchableTextFileOffset > 0);
    assert.ok(sealedApp.patchableRodataFileOffset > 0);
    assert.ok(sealedApp.patchableCiphertextFileOffset > 0);
    for (const [label, offset] of [
      ["text", sealedApp.patchableTextFileOffset],
      ["rodata", sealedApp.patchableRodataFileOffset],
      ["ciphertext", sealedApp.patchableCiphertextFileOffset],
    ]) {
      const mod = Buffer.from(saBuf);
      mod[offset] ^= 0x01;
      const p = path.join(tmpDir, `sa_tamper_${label}${exeExt}`);
      fs.writeFileSync(p, mod, { mode: 0o755 });
      if (process.platform === "darwin") {
        resignMacosTestBinary(p, false, tmpDir);
      }
      const tr = spawnSync(p, ["--vs-verify-only", "--stdin"], {
        input: `${saLease}\n`,
        encoding: "utf8",
        env: cleanEnv,
        timeout: 30000,
      });
      assert.equal(tr.status, 3, `Sealed app ${label} tamper must fail with exit 3 (got status=${tr.status}, signal=${tr.signal})`);
    }

    /* 4. End-to-end auto-protector (`autoProtect.protectTarget` + `testProtectedTarget` + `spawnProtectedAsync`) */
    const keysFile = path.join(tmpDir, "keys.json");
    const regFile = path.join(tmpDir, "registry.json");
    const autoSealed = await autoProtect.protectTarget(appBin, {
      nativeBin: true,
      hardening: "fortress",
      keysFile,
      registryPath: regFile,
    });
    assert.equal(autoSealed.ok, true);
    assert.equal(autoSealed.selfCheck.ok, true);
    assert.equal(autoSealed.engine, process.platform === "linux" ? "native-elf" : "native-bin");

    /* Actively pass NODE_OPTIONS into spawnProtectedAsync env to prove runtime env scrubbing strips it. */
    const autoRun = await autoProtect.spawnProtectedAsync(autoSealed.outputPath, ["via_vs_run"], {
      keysFile,
      registryPath: regFile,
      capture: true,
      env: makeCleanEnv({ NODE_OPTIONS: "--title=vs-scrub-probe" }),
      stdinInput: "piped_via_vs_run\n",
    });
    assert.equal(autoRun.status, 42);
    assert.equal(autoRun.stdout.trim(), "XPLAT_SECRET_FORMULA_2026:via_vs_run:piped_via_vs_run:NO=NONE");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("XPLAT-3. Linux->Windows MinGW cross-compiled PE64 fortress vault & sealed loader audit", (t) => {
  if (process.platform !== "linux") {
    t.skip("Linux-only MinGW cross-compile audit");
    return;
  }
  const hasMingw = spawnSync("x86_64-w64-mingw32-gcc", ["--version"], { stdio: "ignore", timeout: 5000 }).status === 0;
  const hasRustWinGnu = (() => {
    const r = spawnSync("rustup", ["target", "list", "--installed"], { encoding: "utf8", timeout: 5000 });
    return r.status === 0 && r.stdout.includes("x86_64-pc-windows-gnu");
  })();
  if (!hasMingw || !hasRustWinGnu) {
    t.skip("x86_64-w64-mingw32-gcc or rustup target x86_64-pc-windows-gnu not installed");
    return;
  }

  const authority = makeAuthority();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-xplat-mingw-"));
  try {
    const vault = nativeProduct.buildProtectedPe({
      authority,
      outDir: tmpDir,
      binaryName: "cross_vault.exe",
      assetId: "cross-win-vault",
      plainPayload: Buffer.from("CROSS_WIN_SECRET_PAYLOAD_2026"),
      hardening: "fortress",
      kernelSource: CUSTOM_FEISTEL_KERNEL_C,
    });
    const vBuf = fs.readFileSync(vault.binaryPath);
    assert.equal(vBuf.includes(Buffer.from("CROSS_WIN_SECRET_PAYLOAD_2026")), false);
    assert.ok(vault.patchableTextFileOffset > 0);
    assert.ok(vault.patchableRodataFileOffset > 0);
    const vAudit = nativeProduct.auditProtectedBinary(vault.binaryPath);
    assert.equal(vAudit.format, "pe64");
    assert.equal(vAudit.hardeningScore, 95);
    assert.deepEqual(vAudit.leakedRuntimeDlls, []);
    assert.deepEqual(vAudit.leakedBuildPaths, []);
    assert.deepEqual(vAudit.leakedProtocolStrings, []);

    const sampleC = path.join(tmpDir, "win_app.c");
    const sampleExe = path.join(tmpDir, "win_app.exe");
    fs.writeFileSync(sampleC, '#include <stdio.h>\nint main(void){ puts("CROSS_WIN_APP_SECRET"); return 0; }\n');
    execFileSync("x86_64-w64-mingw32-gcc", ["-O2", "-static-libgcc", sampleC, "-o", sampleExe]);
    const sealed = nativeProduct.protectPeBinary({
      authority,
      inputPath: sampleExe,
      outDir: tmpDir,
      binaryName: "win_app.sealed.exe",
      assetId: "cross-win-app",
      hardening: "fortress",
    });
    const sBuf = fs.readFileSync(sealed.binaryPath);
    assert.equal(sBuf.includes(Buffer.from("CROSS_WIN_APP_SECRET")), false);
    const sAudit = nativeProduct.auditProtectedBinary(sealed.binaryPath);
    assert.equal(sAudit.format, "pe64");
    assert.equal(sAudit.hardeningScore, 95);
    assert.deepEqual(sAudit.leakedRuntimeDlls, []);
    assert.deepEqual(sAudit.leakedBuildPaths, []);
    assert.deepEqual(sAudit.leakedProtocolStrings, []);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
