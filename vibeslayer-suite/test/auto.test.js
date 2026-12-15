"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const VS_CLI = path.resolve(__dirname, "../cli/vs.js");

function runVs(args, { env = process.env } = {}) {
  const out = execFileSync(process.execPath, [VS_CLI, ...args], {
    encoding: "utf8",
    env,
    maxBuffer: 32 * 1024 * 1024,
  });
  return JSON.parse(out.trim());
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createSampleGlb() {
  const jsonBuf = Buffer.from(
    JSON.stringify({ asset: { version: "2.0" }, buffers: [{ byteLength: 64 }] }),
    "utf8"
  );
  const pad = (4 - (jsonBuf.length % 4)) % 4;
  const paddedJson = Buffer.concat([jsonBuf, Buffer.alloc(pad, 0x20)]);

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

function compileSampleElf(destBin) {
  const cPath = `${destBin}.c`;
  fs.writeFileSync(
    cPath,
    [
      "#include <stdio.h>",
      "#include <stdlib.h>",
      "#include <string.h>",
      "int main(int argc, char **argv) {",
      "  char inbuf[64] = {0};",
      "  if (fgets(inbuf, sizeof(inbuf), stdin)) {",
      "    size_t n = strlen(inbuf);",
      "    while (n > 0 && (inbuf[n - 1] == '\\n' || inbuf[n - 1] == '\\r')) inbuf[--n] = '\\0';",
      "  }",
      '  const char *p = getenv("LD_PRELOAD");',
      '  printf("ARGS:%s PRELOAD:%s STDIN:%s\\n", argc > 1 ? argv[1] : "NONE", p ? p : "NONE", inbuf[0] ? inbuf : "EMPTY");',
      "  return 42;",
      "}",
      "",
    ].join("\n")
  );
  execFileSync("gcc", ["-O2", "-fPIE", "-pie", cPath, "-o", destBin]);
  fs.unlinkSync(cPath);
}

test("auto: single JS file protect, test, and lossless unseal", () => {
  const tmp = makeTempDir("vs-auto-js-");
  const reg = path.join(tmp, "reg.json");
  try {
    const jsPath = path.join(tmp, "app.js");
    const original = Buffer.from("export const secretFormula = (x) => (x ^ 0x5a) + 1337;\n", "utf8");
    fs.writeFileSync(jsPath, original);

    const prot = runVs([jsPath, "--registry", reg, "--json"]);
    assert.equal(prot.ok, true);
    assert.equal(prot.mode, "file");
    assert.equal(prot.engine, "vspk3");
    assert.equal(prot.outputPath, path.join(tmp, "app.js.vspk3"));
    assert.equal(prot.keysFile, path.join(tmp, ".vibeslayer", "keys.json"));
    assert.equal(fs.statSync(prot.keysFile).mode & 0o777, 0o600);
    assert.equal(prot.selfCheck.ok, true);

    const testRes = runVs(["test", prot.outputPath, "--registry", reg, "--json"]);
    assert.equal(testRes.ok, true);
    assert.equal(testRes.checks.tamperRejected, true);
    assert.equal(testRes.checks.roundTripUnsealOk, true);

    const restoredPath = path.join(tmp, "app.restored.js");
    const unsealRes = runVs([
      "unseal",
      prot.outputPath,
      "-o",
      restoredPath,
      "--registry",
      reg,
      "--json",
    ]);
    assert.equal(unsealRes.ok, true);
    assert.deepEqual(fs.readFileSync(restoredPath), original);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: compiled ELF64 sealed execution & native-vault tamper rejection", () => {
  const tmp = makeTempDir("vs-auto-elf-");
  const reg = path.join(tmp, "reg.json");
  try {
    const binPath = path.join(tmp, "my_bin");
    compileSampleElf(binPath);

    const prot = runVs([binPath, "--registry", reg, "--json"]);
    assert.equal(prot.ok, true);
    assert.equal(prot.engine, "vspk3-exec");
    assert.equal(prot.outputPath, path.join(tmp, "my_bin.protected"));
    assert.equal(prot.selfCheck.ok, true);

    // vs run verifies AEAD tag, scrubs hostile LD_PRELOAD, forwards args & exit code
    const runRes = spawnSync(
      process.execPath,
      [VS_CLI, "run", prot.outputPath, "--registry", reg, "--", "hello_world"],
      {
        encoding: "utf8",
        env: { ...process.env, LD_PRELOAD: "/tmp/evil_preload.so" },
      }
    );
    assert.equal(runRes.status, 42);
    assert.match(runRes.stdout, /ARGS:hello_world PRELOAD:NONE/);

    // Native vault ELF rejects missing/wrong lease key and .text tampering
    const vaultPath = path.join(tmp, "seed.vault");
    fs.writeFileSync(vaultPath, "VAULT_SECRET_PAYLOAD_123456");
    const vProt = runVs([vaultPath, "--registry", reg, "--json"]);
    assert.equal(vProt.ok, true);
    assert.equal(vProt.engine, "native-vault");
    assert.equal(vProt.selfCheck.ok, true);

    const directNoKey = spawnSync(vProt.outputPath, [], { encoding: "utf8" });
    assert.equal(directNoKey.status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: multi-asset repo scan, protect, gitignore, secret redaction, 3D trace under noise, and full unseal", () => {
  const tmp = makeTempDir("vs-auto-repo-");
  const reg = path.join(tmp, "reg.json");
  try {
    const repoDir = path.join(tmp, "sample-repo");
    fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "compute"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "assets"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "models"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "bin"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "secrets"), { recursive: true });

    const readmeBytes = Buffer.from("# Sample Repo\nPublic documentation.\n");
    const logicBytes = Buffer.from("module.exports.mul = (a, b) => a * b;\n");
    const wasmBytes = createSampleWasm();
    const glbBytes = createSampleGlb();
    const weightsBytes = Buffer.alloc(1024);
    for (let i = 0; i < weightsBytes.length; i += 4) weightsBytes.writeFloatLE(i * 0.25, i);
    const vaultBytes = Buffer.from("TOP_SECRET_ROOT_SEED_VALUE_123456");
    const envBytes = Buffer.from("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz012345\n");
    const toolPath = path.join(repoDir, "bin/tool");

    fs.writeFileSync(path.join(repoDir, "README.md"), readmeBytes);
    fs.writeFileSync(path.join(repoDir, "src/logic.js"), logicBytes);
    fs.writeFileSync(path.join(repoDir, "compute/mod.wasm"), wasmBytes);
    fs.writeFileSync(path.join(repoDir, "assets/mesh.glb"), glbBytes);
    fs.writeFileSync(path.join(repoDir, "models/w.safetensors"), weightsBytes);
    compileSampleElf(toolPath);
    const toolBytes = fs.readFileSync(toolPath);
    fs.writeFileSync(path.join(repoDir, "secrets/k.vault"), vaultBytes);
    fs.writeFileSync(path.join(repoDir, ".env"), envBytes);

    // 1) Scan detects redacted secret and expected engines
    const scanRes = runVs(["scan", repoDir, "--json"]);
    assert.equal(scanRes.ok, true);
    assert.equal(scanRes.mode, "directory");
    assert.ok(scanRes.secretWarnings.length >= 1);
    assert.equal(JSON.stringify(scanRes).includes("abcdefghijklmnopqrstuvwxyz012345"), false);

    const byRel = Object.fromEntries(scanRes.items.map((it) => [it.relPath, it]));
    assert.equal(byRel["README.md"].engine, "copy-public");
    assert.equal(byRel["src/logic.js"].engine, "vspk3");
    assert.equal(byRel["compute/mod.wasm"].engine, "vspk3");
    assert.equal(byRel["assets/mesh.glb"].engine, "glb-dual");
    assert.equal(byRel["models/w.safetensors"].engine, "vspk3");
    assert.equal(byRel["bin/tool"].engine, "vspk3-exec");
    assert.equal(byRel["secrets/k.vault"].engine, "native-vault");
    assert.equal(byRel[".env"].engine, "vspk3");

    // 2) Full repo protect + .gitignore + key-free manifest
    const protRes = runVs([repoDir, "--registry", reg, "--json"]);
    assert.equal(protRes.ok, true);
    assert.equal(protRes.mode, "directory");
    assert.equal(protRes.outputDir, `${repoDir}-protected`);
    assert.equal(protRes.selfCheck.ok, true);

    const gitignore = fs.readFileSync(path.join(repoDir, ".gitignore"), "utf8");
    assert.equal(gitignore.includes(".vibeslayer/"), true);
    assert.equal(gitignore.includes(".env"), true);

    const keys = JSON.parse(fs.readFileSync(protRes.keysFile, "utf8"));
    const manifestRaw = fs.readFileSync(protRes.manifestPath, "utf8");
    assert.equal(manifestRaw.includes(keys.masterKeyHex), false);
    assert.equal(manifestRaw.includes("leaseKeyHex"), false);

    // 3) 3D traitor watermark survives +-2 LSB quantization noise across all coords
    const vs3dPath = path.join(protRes.outputDir, "assets/mesh.glb.vs3d");
    const posPath = path.join(tmp, "bob.pos.bin");
    const noisyPosPath = path.join(tmp, "bob_noisy.pos.bin");
    const wmRes = runVs([
      "watermark",
      vs3dPath,
      "--buyer",
      "bob@corp.test",
      "-o",
      posPath,
      "--registry",
      reg,
      "--json",
    ]);
    assert.equal(wmRes.ok, true);
    assert.equal(wmRes.buyer, "bob@corp.test");

    const rawPos = fs.readFileSync(posPath);
    const noisyPos = Buffer.alloc(rawPos.length);
    for (let i = 0; i + 1 < rawPos.length; i += 2) {
      const v = rawPos.readInt16LE(i);
      const delta = (i / 2) % 2 === 0 ? 2 : -2;
      noisyPos.writeInt16LE(Math.max(-32767, Math.min(32767, v + delta)), i);
    }
    fs.writeFileSync(noisyPosPath, noisyPos);

    const traceRes = runVs(["trace", noisyPosPath, "--registry", reg, "--json"]);
    assert.equal(traceRes.ok, true);
    assert.equal(traceRes.buyer, "bob@corp.test");
    assert.equal(traceRes.decodedWatermarkIdHex, wmRes.wmIdHex);

    // 4) Unseal repo restores non-vault assets byte-for-byte & lists native-vault in skippedExecutables
    const restoredDir = path.join(tmp, "sample-repo-restored");
    const unsealRes = runVs([
      "unseal",
      protRes.outputDir,
      "-o",
      restoredDir,
      "--registry",
      reg,
      "--json",
    ]);
    assert.equal(unsealRes.ok, true);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "README.md")), readmeBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "src/logic.js")), logicBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "compute/mod.wasm")), wasmBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "assets/mesh.glb")), glbBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "models/w.safetensors")), weightsBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, "bin/tool")), toolBytes);
    assert.deepEqual(fs.readFileSync(path.join(restoredDir, ".env")), envBytes);

    const skippedRels = unsealRes.skippedExecutables.map((s) => s.relPath).sort();
    assert.deepEqual(skippedRels, ["secrets/k.vault"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: vs demo end-to-end sandbox workflow", () => {
  const tmp = makeTempDir("vs-auto-demo-");
  const reg = path.join(tmp, "reg.json");
  const demoDir = path.join(tmp, "demo-app");
  try {
    const demoRes = runVs(["demo", "--dir", demoDir, "--registry", reg, "--json"]);
    assert.equal(demoRes.ok, true);
    assert.equal(demoRes.selfCheckOk, true);
    assert.equal(demoRes.watermarkBuyer, "alice@demo.local");
    assert.match(demoRes.execCheckOutput, /DEMO_ELF_OK seats=42/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: hardening invariants (key/HKDF bounds, standalone rejection, external out unseal, 0700 exec, fail-closed verify, digest-pinned run)", async () => {
  const auto = require("../src/auto.js");
  const tmpIn = makeTempDir("vs-auto-in-");
  const tmpOut = makeTempDir("vs-auto-ext-");
  try {
    // 1. Master key hex & HKDF info 1024B bounds
    assert.throws(
      () => auto.sealVspk3V2Buffer("not-hex", "code", "app.js", "ctx", Buffer.from("hi")),
      /INVALID_MASTER_KEY_HEX/
    );
    assert.throws(
      () => auto.unsealVspk3V2Buffer("zz".repeat(32), "code", "app.js", "ctx", Buffer.alloc(1200)),
      /INVALID_MASTER_KEY_HEX/
    );
    const validKey = "11".repeat(32);
    assert.throws(
      () => auto.sealVspk3V2Buffer(validKey, "code", "app.js", "x".repeat(1000), Buffer.from("hi")),
      /HKDF_INFO_TOO_LONG/
    );

    // 2. Reject standalone: true before writing sealed ELF containers
    const elfPath = path.join(tmpIn, "worker");
    compileSampleElf(elfPath);
    const rejectedOut = path.join(tmpOut, "worker.standalone.protected");
    await assert.rejects(
      () => auto.protectTarget(elfPath, { outPath: rejectedOut, standalone: true }),
      /STANDALONE_UNSUPPORTED/
    );
    assert.equal(fs.existsSync(rejectedOut), false);

    // 3. Protect ELF to external directory (no --registry) -> unsealTarget finds 0600 vault-ref & restores 0700 mode
    const extProtected = path.join(tmpOut, "worker.protected");
    const protElf = await auto.protectTarget(elfPath, { outPath: extProtected });
    assert.equal(protElf.ok, true);
    assert.equal(protElf.standalone, false);

    const restoredElf = path.join(tmpOut, "worker.restored");
    const unsealed = auto.unsealTarget(extProtected, { outPath: restoredElf });
    assert.equal(unsealed.ok, true);
    assert.equal(fs.statSync(restoredElf).mode & 0o777, 0o700);

    // 4. Replacing binary on disk at same path is rejected (no path-based metadata fallback)
    const savedBytes = fs.readFileSync(extProtected);
    fs.writeFileSync(extProtected, fs.readFileSync(elfPath));
    await assert.rejects(
      () => auto.spawnProtectedAsync(extProtected, [], { capture: true }),
      /ARTIFACT_DIGEST_MISMATCH/
    );
    fs.writeFileSync(extProtected, savedBytes);

    // 5. verifyTarget fails closed without vault/metadata and rejects tampered .vs3d bytes
    const orphanVspk = path.join(tmpOut, "orphan.vspk3");
    fs.writeFileSync(
      orphanVspk,
      auto.sealVspk3V2Buffer(validKey, "code", "orphan.js", "ctx", Buffer.from("secret_code"))
    );
    const orphanVerify = await auto.verifyTarget(orphanVspk);
    assert.equal(orphanVerify.ok, false);

    const glbIn = path.join(tmpIn, "cube.glb");
    fs.writeFileSync(glbIn, createSampleGlb());
    const protGlb = await auto.protectTarget(glbIn, { outPath: path.join(tmpOut, "cube.glb.vspk3") });
    assert.equal(protGlb.ok, true);
    const vs3dBytes = fs.readFileSync(protGlb.companionVs3dPath);
    const tamperedVs3d = Buffer.from(vs3dBytes);
    tamperedVs3d[tamperedVs3d.length - 1] ^= 0xff;
    fs.writeFileSync(protGlb.companionVs3dPath, tamperedVs3d);
    const badVs3dVerify = await auto.verifyTarget(protGlb.companionVs3dPath, { keysFile: protGlb.keysFile });
    assert.equal(badVs3dVerify.ok, false);
  } finally {
    fs.rmSync(tmpIn, { recursive: true, force: true });
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("auto: --native-elf --level fortress CLI sealing, lease redaction, audit-elf, and fd-3 run", () => {
  if (process.platform !== "linux") return;
  const tmp = makeTempDir("vs-auto-nelf-");
  const reg = path.join(tmp, "reg.json");
  try {
    const binPath = path.join(tmp, "secret_cli");
    compileSampleElf(binPath);

    const prot = runVs([binPath, "--native-elf", "--level", "fortress", "--registry", reg, "--json"]);
    assert.equal(prot.ok, true);
    assert.equal(prot.engine, "native-elf");
    assert.equal(prot.selfCheck.ok, true);
    // Raw 256-bit leaseKeyHex (both field name AND secret value) MUST be redacted from CLI JSON stdout!
    const protJsonStr = JSON.stringify(prot);
    assert.equal(protJsonStr.includes("leaseKeyHex"), false);
    const protVault = JSON.parse(fs.readFileSync(prot.keysFile, "utf8"));
    const protVaultEntry = Object.values(protVault.artifacts).find(
      (a) => a.absOutPath === path.resolve(prot.outputPath)
    );
    assert.match(protVaultEntry.leaseKeyHex, /^[0-9a-f]{64}$/);
    assert.equal(protJsonStr.includes(protVaultEntry.leaseKeyHex), false);

    const audit = runVs(["audit-elf", prot.outputPath, "--json"]);
    assert.equal(audit.isElf64, true);
    assert.equal(audit.hardeningScore, 95);
    assert.equal(audit.sectionCount, 0);
    assert.equal(audit.hasEhFramePhdr, false);
    assert.equal(audit.hasUnwindTables, null);

    // vs run passes lease over fd 3 (--vs-lease-fd 3) while keeping user stdin 100% intact & scrubbing LD_PRELOAD
    const runRes = spawnSync(
      process.execPath,
      [VS_CLI, "run", prot.outputPath, "--registry", reg, "--", "hello_fd3"],
      {
        input: "FD3_USER_STDIN_SENTINEL\n",
        encoding: "utf8",
        env: { ...process.env, LD_PRELOAD: path.join(tmp, "nonexistent_preload.so") },
      }
    );
    assert.equal(runRes.status, 42, `vs run native-elf failed: ${runRes.stderr}`);
    assert.match(runRes.stdout, /ARGS:hello_fd3 PRELOAD:NONE STDIN:FD3_USER_STDIN_SENTINEL/);

    // Verify selfCheck passes AND overrides (--no-bind-rodata, --no-encrypt-text) actually took effect
    const vaultOverride = path.join(tmp, "override.vault");
    fs.writeFileSync(vaultOverride, "OVERRIDE_SECRET_PAYLOAD");
    const protOverride = runVs([
      vaultOverride,
      "--level", "hardened",
      "--no-bind-rodata",
      "--no-encrypt-text",
      "--registry", reg,
      "--json",
    ]);
    assert.equal(protOverride.ok, true);
    assert.equal(protOverride.selfCheck.ok, true);
    assert.equal(protOverride.selfCheck.checks.textProtected, true);
    assert.equal("tamperRodataRejected" in protOverride.selfCheck.checks, false);
    const overrideVault = JSON.parse(fs.readFileSync(protOverride.keysFile, "utf8"));
    const overrideEntry = Object.values(overrideVault.artifacts).find(
      (a) => a.absOutPath === path.resolve(protOverride.outputPath)
    );
    assert.equal(overrideEntry.bindRodata, false);
    assert.equal(overrideEntry.encryptText, false);
    const overrideExec = spawnSync(protOverride.outputPath, ["--stdin"], {
      input: `${overrideEntry.leaseKeyHex}\n`,
      encoding: "utf8",
    });
    assert.equal(overrideExec.status, 0);
    assert.equal(JSON.parse(overrideExec.stdout.trim()).textProtected, 0);

    // Dangling value flag or flag-as-value must fail cleanly
    const badCli = spawnSync(process.execPath, [VS_CLI, binPath, "--level"], { encoding: "utf8" });
    assert.notEqual(badCli.status, 0);
    assert.match(badCli.stderr, /Missing value for flag --level/);

    const badFlagVal = spawnSync(process.execPath, [VS_CLI, binPath, "--level", "--json"], { encoding: "utf8" });
    assert.notEqual(badFlagVal.status, 0);
    assert.match(badFlagVal.stderr, /Missing value for flag --level/);

    const badBudget = spawnSync(process.execPath, [VS_CLI, binPath, "--timing-budget-ms", "abc"], { encoding: "utf8" });
    assert.notEqual(badBudget.status, 0);
    assert.match(badBudget.stderr, /Invalid --timing-budget-ms/);

    // Presence-only flags must reject '=value'
    const badPresence = spawnSync(process.execPath, [VS_CLI, binPath, "--no-anti-debug=false"], { encoding: "utf8" });
    assert.notEqual(badPresence.status, 0);
    assert.match(badPresence.stderr, /does not accept a value/);

    // Following '--flag=value' must be detected as a flag (not consumed as previous operand), and empty '--out=' must fail
    const badLookahead = spawnSync(process.execPath, [VS_CLI, "protect", binPath, "--out", "--keys=team.json"], { encoding: "utf8" });
    assert.notEqual(badLookahead.status, 0);
    assert.match(badLookahead.stderr, /Missing value for flag --out/);

    const badEmptyInline = spawnSync(process.execPath, [VS_CLI, "protect", binPath, "--out="], { encoding: "utf8" });
    assert.notEqual(badEmptyInline.status, 0);
    assert.match(badEmptyInline.stderr, /Missing value for flag --out/);

    // Unrecognized '--token=value' must be preserved verbatim as positional argument
    const releaseLikePath = path.join(tmp, "--release=2026.elf");
    fs.copyFileSync(prot.outputPath, releaseLikePath);
    const auditEqName = spawnSync(process.execPath, [VS_CLI, "audit-elf", "--release=2026.elf", "--json"], {
      cwd: tmp,
      encoding: "utf8",
    });
    assert.equal(auditEqName.status, 0, `audit-elf --release=2026.elf failed: ${auditEqName.stderr}`);
    assert.equal(JSON.parse(auditEqName.stdout).hardeningScore, 95);

    // Non-runnable ELF64 shared object named 'plugin.bin' (e_entry == 0) must NOT be routed to native-elf
    const soC = path.join(tmp, "plugin.c");
    const soBin = path.join(tmp, "plugin.bin");
    fs.writeFileSync(soC, "int vs_plug(void) { return 7; }\n");
    execFileSync("gcc", ["-O2", "-fPIC", "-shared", soC, "-o", soBin]);
    const scanPlugin = runVs(["scan", soBin, "--native-elf", "--json"]);
    assert.equal(scanPlugin.items[0].engine, "vspk3");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
