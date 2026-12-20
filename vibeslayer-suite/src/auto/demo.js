"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const { protectTarget } = require("./protect.js");
const {
  spawnProtectedAsync,
  traceLeakedPositions,
  unsealTarget,
  watermarkModel,
} = require("./runtime.js");

function createSampleGlb() {
  const jsonBuf = Buffer.from(
    JSON.stringify({ asset: { version: "2.0" }, buffers: [{ byteLength: 64 }] }),
    "utf8"
  );
  const jsonPad = (4 - (jsonBuf.length % 4)) % 4;
  const paddedJson = Buffer.concat([jsonBuf, Buffer.alloc(jsonPad, 0x20)]);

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

async function runBeginnerDemo(opts = {}) {
  const baseTmp = opts.dirPath
    ? null
    : fs.mkdtempSync(path.join(os.tmpdir(), "vibeslayer-demo-"));
  if (baseTmp) {
    fs.chmodSync(baseTmp, 0o700);
  }
  const demoDir = opts.dirPath ? path.resolve(opts.dirPath) : path.join(baseTmp, "repo");
  const outDir = opts.outPath
    ? path.resolve(opts.outPath)
    : baseTmp
      ? path.join(baseTmp, "repo-protected")
      : `${demoDir}-protected`;
  const restoredDir = baseTmp ? path.join(baseTmp, "repo-restored") : `${demoDir}-restored`;

  fs.mkdirSync(path.join(demoDir, "src"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "compute"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "models"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "assets"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "bin"), { recursive: true });
  fs.mkdirSync(path.join(demoDir, "secrets"), { recursive: true });

  fs.writeFileSync(path.join(demoDir, "README.md"), "# Sample Beginner Repo\nPublic README stays readable.\n");
  fs.writeFileSync(
    path.join(demoDir, "src/pricing.js"),
    "export function computePrice(seats) { return seats * 49; }\n"
  );
  fs.writeFileSync(
    path.join(demoDir, ".env"),
    "STRIPE_SECRET_KEY=sk-proj-demo_0123456789abcdefghijklmnopqrstuvwxyz\n"
  );
  fs.writeFileSync(path.join(demoDir, "secrets/api.vault"), "VAULT_MASTER_SEED_DEMO_2026");
  fs.writeFileSync(path.join(demoDir, "compute/kernel.wasm"), createSampleWasm());
  fs.writeFileSync(path.join(demoDir, "assets/character.glb"), createSampleGlb());

  const weights = Buffer.alloc(1024);
  for (let i = 0; i < weights.length; i += 4) weights.writeFloatLE((i / 4) * 0.125, i);
  fs.writeFileSync(path.join(demoDir, "models/weights.safetensors"), weights);

  const srcC = path.join(demoDir, "bin/license_tool.c");
  const binName = process.platform === "win32" ? "license_tool.exe" : "license_tool";
  const binExe = path.join(demoDir, "bin", binName);
  fs.writeFileSync(
    srcC,
    '#include <stdio.h>\nint main(int argc, char **argv){ printf("DEMO_ELF_OK seats=%s\\n", argc>1?argv[1]:"1"); return 0; }\n'
  );
  if (process.platform === "win32") {
    execFileSync("clang", ["--target=x86_64-pc-windows-msvc", "-O2", "-D_CRT_SECURE_NO_WARNINGS", srcC, "-o", binExe]);
  } else if (process.platform === "darwin") {
    execFileSync("clang", ["-O2", "-fPIE", "-Wl,-pie", srcC, "-o", binExe]);
  } else {
    execFileSync("gcc", ["-O2", "-fPIE", "-pie", srcC, "-o", binExe]);
  }
  fs.unlinkSync(srcC);

  const protectedRes = await protectTarget(demoDir, {
    outPath: outDir,
    registryPath: opts.registryPath,
    noGitignore: opts.noGitignore,
    json: opts.json,
  });

  const runRes = await spawnProtectedAsync(path.join(outDir, "bin", `${binName}.protected`), ["42"], {
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
    capture: true,
  });
  if (runRes.status !== 0 || !runRes.stdout.includes("DEMO_ELF_OK seats=42")) {
    throw new Error(`Demo protected executable failed: status=${runRes.status}`);
  }

  const wmWorkDir = baseTmp ? null : fs.mkdtempSync(path.join(os.tmpdir(), "vs-demo-wm-"));
  const wmPosPath = baseTmp
    ? path.join(baseTmp, "alice_positions.bin")
    : path.join(wmWorkDir, "alice_positions.bin");
  let traceRes;
  try {
    const wmRes = watermarkModel(path.join(outDir, "assets/character.glb.vs3d"), {
      buyer: "alice@demo.local",
      outPath: wmPosPath,
      keysFile: protectedRes.keysFile,
      registryPath: opts.registryPath,
    });
    traceRes = traceLeakedPositions(wmPosPath, {
      modelPath: path.join(outDir, "assets/character.glb.vs3d"),
      keysFile: protectedRes.keysFile,
      registryPath: opts.registryPath,
    });
    if (traceRes.buyer !== "alice@demo.local" || traceRes.decodedWatermarkIdHex !== wmRes.wmIdHex) {
      throw new Error("Demo watermark/trace mismatch");
    }
  } finally {
    if (wmWorkDir) {
      fs.rmSync(wmWorkDir, { recursive: true, force: true });
    }
  }

  const unsealRes = unsealTarget(outDir, {
    outPath: restoredDir,
    keysFile: protectedRes.keysFile,
    registryPath: opts.registryPath,
  });
  if (!unsealRes.ok) {
    throw new Error("Demo unseal verification failed");
  }

  return {
    ok: true,
    demoDir,
    protectedDir: outDir,
    restoredDir,
    keysFile: protectedRes.keysFile,
    counts: protectedRes.counts,
    secretWarningsCount: protectedRes.secretWarnings.length,
    selfCheckOk: protectedRes.selfCheck.ok,
    execCheckOutput: runRes.stdout.trim(),
    watermarkBuyer: traceRes.buyer,
    watermarkIdHex: traceRes.decodedWatermarkIdHex,
    unsealedFilesCount: unsealRes.restoredCount,
  };
}

module.exports = {
  runBeginnerDemo,
  runDemo: runBeginnerDemo,
};
