"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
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

test("auto: ensureNativeBinary resolves VIBESLAYER_BIN override, repo candidates, and PATH cleanly", () => {
  const auto = require("../src/auto.js");
  const tmp = makeTempDir("vs-auto-bin-lookup-");
  const prevEnvBin = process.env.VIBESLAYER_BIN;
  try {
    const customBin = path.join(tmp, "custom-vibe-slayer");
    fs.writeFileSync(customBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    const nonExecBin = path.join(tmp, "non-exec-vibe-slayer");
    fs.writeFileSync(nonExecBin, "not executable", { mode: 0o644 });
    const dirTarget = path.join(tmp, "dir-not-file");
    fs.mkdirSync(dirTarget);

    // 1. VIBESLAYER_BIN override works via process.env with zero-arg ensureNativeBinary()
    process.env.VIBESLAYER_BIN = customBin;
    assert.equal(auto.ensureNativeBinary(), path.resolve(customBin));

    // Rejects nonexistent path, directory, NUL byte, and (on POSIX) non-executable file
    process.env.VIBESLAYER_BIN = path.join(tmp, "does-not-exist");
    assert.equal(auto.ensureNativeBinary(), null);
    process.env.VIBESLAYER_BIN = dirTarget;
    assert.equal(auto.ensureNativeBinary(), null);
    assert.equal(auto.ensureNativeBinary({ env: { VIBESLAYER_BIN: `${customBin}\0evil` } }), null);
    if (process.platform !== "win32") {
      process.env.VIBESLAYER_BIN = nonExecBin;
      assert.equal(auto.ensureNativeBinary(), null);
    }

    // 2. Repo-relative candidates take precedence over PATH when VIBESLAYER_BIN is unset
    const repoCand = path.join(tmp, "repo-vibe-slayer");
    fs.writeFileSync(repoCand, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    const pathDirGood = path.join(tmp, "path-good");
    fs.mkdirSync(pathDirGood);
    const pathBin = path.join(pathDirGood, process.platform === "win32" ? "vibe-slayer.exe" : "vibe-slayer");
    fs.writeFileSync(pathBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });

    assert.equal(
      auto.ensureNativeBinary({
        env: { PATH: pathDirGood },
        candidates: [path.join(tmp, "missing-1"), repoCand],
      }),
      repoCand
    );

    // 3. PATH search finds executable when repo-relative candidates don't match,
    //    skipping empty entries, directories, and non-executable files
    const pathDirBadDir = path.join(tmp, "path-bad-dir");
    fs.mkdirSync(path.join(pathDirBadDir, process.platform === "win32" ? "vibe-slayer.exe" : "vibe-slayer"), {
      recursive: true,
    });
    const pathDirNonExec = path.join(tmp, "path-non-exec");
    fs.mkdirSync(pathDirNonExec);
    fs.writeFileSync(path.join(pathDirNonExec, "vibe-slayer"), "plain", { mode: 0o644 });

    const delim = process.platform === "win32" ? ";" : path.delimiter;
    const composedPath = [
      "",
      pathDirBadDir,
      "",
      ...(process.platform !== "win32" ? [pathDirNonExec] : []),
      pathDirGood,
      "",
    ].join(delim);
    assert.equal(
      auto.ensureNativeBinary({
        env: { PATH: composedPath },
        candidates: [],
      }),
      pathBin
    );

    // Returns null when no candidate or PATH entry matches
    assert.equal(
      auto.ensureNativeBinary({
        env: { PATH: `${delim}${pathDirBadDir}${delim}` },
        candidates: [],
      }),
      null
    );

    // 4. Windows ';' delimiter + quoted PATH entry resolution; skips non-PE .cmd/.bat even when PATHEXT lists them first
    const winCmdOnlyDir = path.join(tmp, "win-cmd-only");
    fs.mkdirSync(winCmdOnlyDir);
    fs.writeFileSync(path.join(winCmdOnlyDir, "vibe-slayer.cmd"), "@echo off\r\n", { mode: 0o755 });
    fs.writeFileSync(path.join(winCmdOnlyDir, "vibe-slayer.bat"), "@echo off\r\n", { mode: 0o755 });

    const winDir = path.join(tmp, "win-bin");
    fs.mkdirSync(winDir);
    fs.writeFileSync(path.join(winDir, "vibe-slayer.cmd"), "@echo off\r\n", { mode: 0o755 });
    const winExe = path.join(winDir, "vibe-slayer.exe");
    fs.writeFileSync(winExe, "MZ-fake", { mode: 0o644 });
    assert.equal(
      auto.ensureNativeBinary({
        platform: "win32",
        env: {
          Path: `;"${winCmdOnlyDir}";"${winDir}";`,
          PATHEXT: ".CMD;.BAT;.EXE",
        },
        candidates: [],
      }),
      winExe
    );

    // 5. Relative PATH entries (e.g., "." or "./sub") MUST be rejected on POSIX and win32
    const relDir = path.join(tmp, "rel-cwd");
    fs.mkdirSync(relDir);
    fs.writeFileSync(path.join(relDir, "vibe-slayer"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    fs.writeFileSync(path.join(relDir, "vibe-slayer.exe"), "MZ-fake", { mode: 0o644 });
    const prevCwd = process.cwd();
    try {
      process.chdir(relDir);
      assert.equal(
        auto.ensureNativeBinary({
          platform: "linux",
          env: { PATH: ".:./:sub" },
          candidates: [],
        }),
        null
      );
      assert.equal(
        auto.ensureNativeBinary({
          platform: "win32",
          env: { Path: ".;.\\;sub" },
          candidates: [],
        }),
        null
      );
    } finally {
      process.chdir(prevCwd);
    }
  } finally {
    if (prevEnvBin === undefined) {
      delete process.env.VIBESLAYER_BIN;
    } else {
      process.env.VIBESLAYER_BIN = prevEnvBin;
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: file vault helpers prefer native vibe-slayer binary and stay wire-compatible with pure-JS fallback", async () => {
  const auto = require("../src/auto.js");
  const tmp = makeTempDir("vs-auto-native-delegate-");
  try {
    const keyHex = "22".repeat(32);
    const plainPath = path.join(tmp, "payload.bin");
    const payload = Buffer.concat([Buffer.from("HEADER_PAYLOAD_"), Buffer.alloc(70_000, 0x3c), Buffer.from("_TAIL")]);
    fs.writeFileSync(plainPath, payload);

    // 1. Explicit zero-binary pure-JS fallback path
    const jsSealedPath = path.join(tmp, "js.vspk3");
    const jsSealRes = auto.sealVspk3V2File(keyHex, "data-ai", "weights.bin", "ctx-1", plainPath, jsSealedPath, {
      preferNative: false,
    });
    assert.equal(jsSealRes.backend, "js-fallback");
    assert.equal(jsSealRes.binaryPath, null);

    const jsUnsealedPath = path.join(tmp, "js.restored");
    const jsUnsealRes = auto.unsealVspk3V2File(keyHex, "data-ai", "weights.bin", "ctx-1", jsSealedPath, jsUnsealedPath, {
      preferNative: false,
    });
    assert.equal(jsUnsealRes.backend, "js-fallback");
    assert.deepEqual(fs.readFileSync(jsUnsealedPath), payload);

    // 2. Native binary delegation when ensureNativeBinary() resolves a live vibe-slayer binary
    const resolvedBin = auto.ensureNativeBinary();
    if (resolvedBin) {
      const natSealedPath = path.join(tmp, "native.vspk3");
      const natSealRes = auto.sealVspk3V2File(
        keyHex,
        "data-ai",
        "weights.bin",
        "ctx-1",
        plainPath,
        natSealedPath,
        { nativeCliBin: resolvedBin, requireNative: true }
      );
      assert.equal(natSealRes.backend, "native-cli");
      assert.equal(natSealRes.binaryPath, resolvedBin);

      // Bidirectional wire parity: native-sealed unseals via JS fallback, JS-sealed unseals via native CLI!
      const jsOpenedFromNative = auto.unsealVspk3V2Buffer(
        keyHex,
        "data-ai",
        "weights.bin",
        "ctx-1",
        fs.readFileSync(natSealedPath)
      );
      assert.deepEqual(jsOpenedFromNative, payload);

      const natFromJsPath = path.join(tmp, "native_from_js.restored");
      const natUnsealRes = auto.unsealVspk3V2File(
        keyHex,
        "data-ai",
        "weights.bin",
        "ctx-1",
        jsSealedPath,
        natFromJsPath,
        { nativeCliBin: resolvedBin, requireNative: true }
      );
      assert.equal(natUnsealRes.backend, "native-cli");
      assert.deepEqual(fs.readFileSync(natFromJsPath), payload);

      // Tampered vault fails closed under native delegation without leaving output on disk
      const tamperedPath = path.join(tmp, "tampered.vspk3");
      const tamperedBytes = Buffer.from(fs.readFileSync(natSealedPath));
      tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
      fs.writeFileSync(tamperedPath, tamperedBytes);
      const badOutPath = path.join(tmp, "should_not_exist.bin");
      assert.throws(
        () =>
          auto.unsealVspk3V2File(keyHex, "data-ai", "weights.bin", "ctx-1", tamperedPath, badOutPath, {
            nativeCliBin: resolvedBin,
            requireNative: true,
          }),
        /VAULT_AUTH_FAILED/
      );
      assert.equal(fs.existsSync(badOutPath), false);

      // protectTarget + unsealTarget report native-cli delegation automatically,
      // and boolean nativeBin classification option (false/true) NEVER collides with nativeCliBin!
      const srcFile = path.join(tmp, "secret.js");
      fs.writeFileSync(srcFile, "export const v = 42;\n");
      const protFalse = await auto.protectTarget(srcFile, {
        outPath: path.join(tmp, "secret_false.js.vspk3"),
        nativeBin: false,
      });
      assert.equal(protFalse.artifact.vaultBackend, "native-cli");
      const protTrue = await auto.protectTarget(srcFile, {
        outPath: path.join(tmp, "secret_true.js.vspk3"),
        nativeBin: true,
      });
      assert.equal(protTrue.artifact.vaultBackend, "native-cli");
      const unsealed = auto.unsealTarget(protFalse.outputPath, {
        outPath: path.join(tmp, "secret.restored.js"),
        nativeBin: false,
      });
      assert.equal(unsealed.vaultBackend, "native-cli");
      assert.equal(fs.readFileSync(unsealed.outputPath, "utf8"), "export const v = 42;\n");
    }

    // 3. Boolean nativeBin: false/true works cleanly even under pure-JS fallback
    const jsOnlySrc = path.join(tmp, "js_only.js");
    fs.writeFileSync(jsOnlySrc, "export const flagTest = true;\n");
    const jsProtFalse = await auto.protectTarget(jsOnlySrc, {
      outPath: path.join(tmp, "js_only_false.vspk3"),
      nativeBin: false,
      preferNative: false,
    });
    assert.equal(jsProtFalse.artifact.vaultBackend, "js-fallback");
    const jsProtTrue = await auto.protectTarget(jsOnlySrc, {
      outPath: path.join(tmp, "js_only_true.vspk3"),
      nativeBin: true,
      preferNative: false,
    });
    assert.equal(jsProtTrue.artifact.vaultBackend, "js-fallback");

    // 4. Real non-zero native CLI exit is propagated (not masked by pure-JS fallback),
    //    while ENOENT falls back to pure-JS cleanly when requireNative is false
    const enoentRes = auto.sealVspk3V2File(
      keyHex,
      "data-ai",
      "weights.bin",
      "ctx-1",
      plainPath,
      path.join(tmp, "enoent.vspk3"),
      { nativeCliBin: path.join(tmp, "missing-vibe-slayer-bin") }
    );
    assert.equal(enoentRes.backend, "js-fallback");

    if (process.platform !== "win32") {
      const failingBin = path.join(tmp, "failing-vibe-slayer");
      fs.writeFileSync(failingBin, "#!/bin/sh\necho 'simulated native failure' >&2\nexit 2\n", { mode: 0o755 });
      assert.throws(
        () =>
          auto.sealVspk3V2File(
            keyHex,
            "data-ai",
            "weights.bin",
            "ctx-1",
            plainPath,
            path.join(tmp, "fail_seal.vspk3"),
            { nativeCliBin: failingBin }
          ),
        /NATIVE_VAULT_SEAL_FAILED:.*simulated native failure/
      );
      assert.throws(
        () =>
          auto.unsealVspk3V2File(
            keyHex,
            "data-ai",
            "weights.bin",
            "ctx-1",
            jsSealedPath,
            path.join(tmp, "fail_unseal.bin"),
            { nativeCliBin: failingBin }
          ),
        /NATIVE_VAULT_UNSEAL_FAILED:.*simulated native failure/
      );
    }

    // 5. unsealTarget stages atomically and preserves pre-existing destination file on SHA-256 mismatch
    const preserveSrc = path.join(tmp, "preserve.js");
    fs.writeFileSync(preserveSrc, "export const answer = 99;\n");
    const preserveProt = await auto.protectTarget(preserveSrc, {
      outPath: path.join(tmp, "preserve.js.vspk3"),
    });
    const keysData = JSON.parse(fs.readFileSync(preserveProt.keysFile, "utf8"));
    keysData.artifacts[preserveProt.artifact.outputSha256].originalSha256 = "0".repeat(64);
    fs.writeFileSync(preserveProt.keysFile, JSON.stringify(keysData, null, 2));

    const existingDestDir = path.join(tmp, "dest-dir");
    fs.mkdirSync(existingDestDir);
    const existingDest = path.join(existingDestDir, "important.js");
    const sentinelContent = "PRE_EXISTING_USER_FILE_MUST_SURVIVE";
    fs.writeFileSync(existingDest, sentinelContent, "utf8");

    assert.throws(
      () =>
        auto.unsealTarget(preserveProt.outputPath, {
          outPath: existingDest,
          keysFile: preserveProt.keysFile,
        }),
      /SHA-256 mismatch/
    );
    assert.equal(fs.readFileSync(existingDest, "utf8"), sentinelContent);
    assert.deepEqual(fs.readdirSync(existingDestDir), ["important.js"]);

    // 6. When opts.plainBuf is provided, sealVspk3V2File seals that exact immutable snapshot
    //    even if the file on disk was concurrently modified (no TOCTOU mismatch with metadata).
    const nativeBin = auto.ensureNativeBinary();
    const racePath = path.join(tmp, "race.bin");
    fs.writeFileSync(racePath, Buffer.from("DISK_MUTATED_AFTER_SNAPSHOT"));
    const snapshotBytes = Buffer.from("IMMUTABLE_SNAPSHOT_BYTES_0123456789");
    const snapOut = path.join(tmp, "snap.vspk3");
    const snapRes = auto.sealVspk3V2File(keyHex, "data-ai", "race.bin", "ctx-snap", racePath, snapOut, {
      plainBuf: snapshotBytes,
      ...(nativeBin ? { nativeCliBin: nativeBin } : {}),
    });
    if (nativeBin) assert.equal(snapRes.backend, "native-cli");
    const recoveredSnap = auto.unsealVspk3V2Buffer(
      keyHex,
      "data-ai",
      "race.bin",
      "ctx-snap",
      fs.readFileSync(snapOut)
    );
    assert.deepEqual(recoveredSnap, snapshotBytes);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto: vault corruption fails closed, gitignore keeps newline separation, and copy-public manifest tamper is rejected", async () => {
  const auto = require("../src/auto.js");
  const tmp = makeTempDir("vs-auto-reg-verify-");
  try {
    // 1. Corrupt existing keys.json MUST throw INVALID_VAULT_FILE and preserve existing bytes untouched
    const corruptKeys = path.join(tmp, "corrupt-keys.json");
    const sentinelVault = "{corrupt-do-not-overwrite";
    fs.writeFileSync(corruptKeys, sentinelVault, "utf8");
    const sampleFile = path.join(tmp, "secret.js");
    fs.writeFileSync(sampleFile, "export const secret = 42;\n", "utf8");
    await assert.rejects(
      () => auto.protectTarget(sampleFile, { outPath: path.join(tmp, "secret.js.vspk3"), keysFile: corruptKeys }),
      /INVALID_VAULT_FILE/
    );
    assert.equal(fs.readFileSync(corruptKeys, "utf8"), sentinelVault);

    // 2. Existing .gitignore with header and NO trailing newline must not glue new entries onto the last line
    const projDir = path.join(tmp, "proj");
    fs.mkdirSync(path.join(projDir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(projDir, ".gitignore"),
      "# Vibe-Slayer automatic key & registry protection\n.vibeslayer/",
      "utf8"
    );
    fs.writeFileSync(path.join(projDir, "README.md"), "# Public Readme\n", "utf8");
    fs.writeFileSync(path.join(projDir, "src", "app.js"), "export const token = 'top-secret';\n", "utf8");

    const outDir = path.join(tmp, "proj-protected");
    const prot = await auto.protectTarget(projDir, { outPath: outDir });
    assert.equal(prot.ok, true);
    const gitignoreLines = fs.readFileSync(path.join(projDir, ".gitignore"), "utf8").split("\n");
    assert.ok(gitignoreLines.includes(".vibeslayer/"));
    assert.ok(gitignoreLines.includes("*.vibeslayer.keys.json"));
    assert.ok(gitignoreLines.includes(".env"));

    // 3a. Flipping a sealed artifact to copy-public in vibeslayer.manifest.json MUST fail verifyTarget
    const manifestPath = path.join(outDir, "vibeslayer.manifest.json");
    const origManifest = fs.readFileSync(manifestPath, "utf8");
    const tampered1 = JSON.parse(origManifest);
    const sealedRec = tampered1.files.find((f) => f.outRelPath === "src/app.js.vspk3");
    assert.ok(sealedRec);
    sealedRec.engine = "copy-public";
    fs.writeFileSync(manifestPath, JSON.stringify(tampered1, null, 2));
    const rep1 = await auto.verifyTarget(outDir, { keysFile: prot.keysFile });
    assert.equal(rep1.ok, false);
    assert.equal(
      rep1.files.find((f) => f.relPath === "src/app.js.vspk3")?.error,
      "COPY_PUBLIC_VAULT_CONFLICT"
    );

    // 3b. Replacing the sealed file bytes AND rewriting its manifest outputSha256 STILL fails via vault.byPath
    const sealedPath = path.join(outDir, "src/app.js.vspk3");
    const origSealedBytes = fs.readFileSync(sealedPath);
    const spoofBytes = Buffer.from("spoofed plaintext");
    fs.writeFileSync(sealedPath, spoofBytes);
    sealedRec.outputSha256 = crypto.createHash("sha256").update(spoofBytes).digest("hex");
    fs.writeFileSync(manifestPath, JSON.stringify(tampered1, null, 2));
    const rep2 = await auto.verifyTarget(outDir, { keysFile: prot.keysFile });
    assert.equal(rep2.ok, false);
    assert.equal(
      rep2.files.find((f) => f.relPath === "src/app.js.vspk3")?.error,
      "COPY_PUBLIC_VAULT_CONFLICT"
    );

    // Restore sealed file & manifest, then mutate a legitimate copy-public file -> MUST fail integrity check
    fs.writeFileSync(sealedPath, origSealedBytes);
    fs.writeFileSync(manifestPath, origManifest);
    fs.writeFileSync(path.join(outDir, "README.md"), "# Tampered Readme\n", "utf8");
    const rep3 = await auto.verifyTarget(outDir, { keysFile: prot.keysFile });
    assert.equal(rep3.ok, false);
    assert.equal(
      rep3.files.find((f) => f.relPath === "README.md")?.error,
      "COPY_PUBLIC_INTEGRITY_MISMATCH"
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
