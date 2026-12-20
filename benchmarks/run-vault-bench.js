#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Reproducible zero-dependency benchmark harness for `vibe-slayer vault` (VSPK3 v2 STREAM)
 * and `vibe-slayer demo`.
 *
 * Usage:
 *   node benchmarks/run-vault-bench.js [--size-mb 64] [--rounds 3] [--bin /path/to/vibe-slayer] [--write]
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const REPO_ROOT = path.resolve(__dirname, "..");
const RESULTS_PATH = path.join(__dirname, "results.json");

function parseArgs(argv) {
  const opts = { sizeMb: 64, rounds: 3, bin: null, write: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--write") {
      opts.write = true;
    } else if (a === "--size-mb" || a === "--rounds" || a === "--bin") {
      const val = argv[++i];
      if (!val || val.startsWith("-")) {
        throw new Error(`Missing value for ${a}`);
      }
      if (a === "--size-mb") {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 1 || n > 1024) {
          throw new Error("--size-mb must be an integer between 1 and 1024");
        }
        opts.sizeMb = n;
      } else if (a === "--rounds") {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 1 || n > 10) {
          throw new Error("--rounds must be an integer between 1 and 10");
        }
        opts.rounds = n;
      } else {
        opts.bin = path.resolve(val);
      }
    } else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node benchmarks/run-vault-bench.js [--size-mb 64] [--rounds 3] [--bin PATH] [--write]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function resolveBin(explicit) {
  if (explicit) {
    if (!fs.existsSync(explicit) || !fs.statSync(explicit).isFile()) {
      throw new Error(`Explicit --bin path does not exist or is not a file: ${explicit}`);
    }
    return explicit;
  }
  const exe = process.platform === "win32" ? "vibe-slayer.exe" : "vibe-slayer";
  const candidates = [
    process.env.VIBESLAYER_BIN,
    path.join(REPO_ROOT, "target", "release", exe),
    path.join(REPO_ROOT, "vibeslayer-native-core", "bin", exe),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
  }
  throw new Error(
    "vibe-slayer release binary not found. Build with `cargo build --locked --release --bin vibe-slayer` or pass --bin PATH."
  );
}

function hasGnuTime() {
  if (process.platform !== "linux" || !fs.existsSync("/usr/bin/time")) return false;
  const r = spawnSync("/usr/bin/time", ["-f", "%M", "true"], { encoding: "utf8" });
  return r.status === 0 && /^\d+$/.test((r.stderr || "").trim());
}

function runTimed(bin, args, useGnuTime, tmpDir) {
  let elapsedMs;
  let peakRssMiB = null;
  if (useGnuTime) {
    const tmpRss = path.join(
      tmpDir,
      `rss_${process.pid}_${crypto.randomBytes(4).toString("hex")}.txt`
    );
    try {
      const t0 = process.hrtime.bigint();
      execFileSync("/usr/bin/time", ["-f", "%M", "-o", tmpRss, bin, ...args], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
      const raw = fs.readFileSync(tmpRss, "utf8").trim();
      const kib = Number(raw.split(/\r?\n/).pop());
      if (Number.isFinite(kib) && kib > 0) {
        peakRssMiB = Number((kib / 1024).toFixed(2));
      }
    } finally {
      fs.rmSync(tmpRss, { force: true });
    }
  } else {
    const t0 = process.hrtime.bigint();
    execFileSync(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
    elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  }
  return { elapsedMs, peakRssMiB };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(1024 * 1024);
  try {
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

function readWorkspaceVersion() {
  const cargo = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const m = cargo.match(/^version = "([0-9]+\.[0-9]+\.[0-9]+)"/m);
  if (!m) throw new Error("Failed to parse workspace version from Cargo.toml");
  return m[1];
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const bin = resolveBin(opts.bin);
  const gnuTime = hasGnuTime();
  const version = readWorkspaceVersion();
  const sizeBytes = opts.sizeMb * 1024 * 1024;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vibeslayer-bench-"));

  try {
    const keyPath = path.join(tmpDir, "bench.key");
    execFileSync(bin, ["--json", "keygen", "-o", keyPath], { stdio: "pipe" });

    // Generate deterministic 1 MiB incompressible block repeated to target size
    const block = crypto.createHash("sha256").update("vibeslayer-bench-v1").digest();
    const chunk = Buffer.allocUnsafe(1024 * 1024);
    for (let off = 0; off < chunk.length; off += 32) {
      const h = crypto.createHash("sha256").update(block).update(String(off)).digest();
      h.copy(chunk, off);
    }
    const inputPath = path.join(tmpDir, "payload.bin");
    const fd = fs.openSync(inputPath, "w");
    try {
      for (let i = 0; i < opts.sizeMb; i++) {
        fs.writeSync(fd, chunk, 0, chunk.length);
      }
    } finally {
      fs.closeSync(fd);
    }
    const inputSha = sha256File(inputPath);

    // Measure demo self-check
    const demoTimes = [];
    for (let r = 0; r < opts.rounds; r++) {
      demoTimes.push(runTimed(bin, ["--json", "--no-anim", "demo"], false, tmpDir).elapsedMs);
    }

    const vaultStream = [];
    for (const cipher of ["aes-gcm", "chacha20"]) {
      const sealedPath = path.join(tmpDir, `payload-${cipher}.vsp3`);
      const restoredPath = path.join(tmpDir, `payload-${cipher}.out`);
      const sealMs = [];
      const unsealMs = [];
      const sealRss = [];
      const unsealRss = [];

      for (let r = 0; r < opts.rounds; r++) {
        const s = runTimed(
          bin,
          [
            "--json",
            "--no-anim",
            "vault",
            "seal",
            inputPath,
            "-o",
            sealedPath,
            "--key-file",
            keyPath,
            "--asset-id",
            `bench-${cipher}`,
            "--cipher",
            cipher,
          ],
          gnuTime,
          tmpDir
        );
        sealMs.push(s.elapsedMs);
        if (s.peakRssMiB !== null) sealRss.push(s.peakRssMiB);

        const u = runTimed(
          bin,
          [
            "--json",
            "--no-anim",
            "vault",
            "unseal",
            sealedPath,
            "-o",
            restoredPath,
            "--key-file",
            keyPath,
            "--asset-id",
            `bench-${cipher}`,
            "--cipher",
            cipher,
          ],
          gnuTime,
          tmpDir
        );
        unsealMs.push(u.elapsedMs);
        if (u.peakRssMiB !== null) unsealRss.push(u.peakRssMiB);

        if (r === 0) {
          const outSha = sha256File(restoredPath);
          if (outSha !== inputSha) {
            throw new Error(`Integrity mismatch after unseal for cipher=${cipher}`);
          }
        }
      }

      const medSealMs = median(sealMs);
      const medUnsealMs = median(unsealMs);
      const sealedBytes = fs.statSync(sealedPath).size;
      vaultStream.push({
        cipher,
        sizeMiB: opts.sizeMb,
        inputBytes: sizeBytes,
        sealedBytes,
        overheadBytes: sealedBytes - sizeBytes,
        rounds: opts.rounds,
        sealMedianMs: Number(medSealMs.toFixed(2)),
        sealMiBPerSec: Number((opts.sizeMb / (Math.max(medSealMs, 0.001) / 1000)).toFixed(1)),
        sealPeakRssMiB: sealRss.length ? Number(median(sealRss).toFixed(2)) : null,
        unsealMedianMs: Number(medUnsealMs.toFixed(2)),
        unsealMiBPerSec: Number((opts.sizeMb / (Math.max(medUnsealMs, 0.001) / 1000)).toFixed(1)),
        unsealPeakRssMiB: unsealRss.length ? Number(median(unsealRss).toFixed(2)) : null,
      });
    }

    const cpus = os.cpus();
    const report = {
      version,
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      harness: "benchmarks/run-vault-bench.js",
      host: {
        platform: process.platform,
        arch: process.arch,
        cpuModel: cpus[0]?.model?.trim() || "unknown",
        logicalCores: cpus.length,
      },
      demoMedianMs: Number(median(demoTimes).toFixed(2)),
      vault_stream: vaultStream,
    };

    if (opts.write) {
      const existing = fs.existsSync(RESULTS_PATH)
        ? JSON.parse(fs.readFileSync(RESULTS_PATH, "utf8"))
        : {};
      const merged = {
        version: report.version,
        timestamp: report.timestamp,
        harness: report.harness,
        host: report.host,
        methodology:
          "Live release binary measured via `node benchmarks/run-vault-bench.js` (VSPK3 v2 STREAM seal/unseal + SHA-256 verification across medians of repeated runs; historical JS/ELF64/AI comparison tables preserved below for context).",
        demoMedianMs: report.demoMedianMs,
        vault_stream: report.vault_stream,
        javascript: existing.javascript || [],
        elf64: existing.elf64 || [],
        ai_weights: existing.ai_weights || [],
      };
      fs.writeFileSync(RESULTS_PATH, `${JSON.stringify(merged, null, 2)}\n`, "utf8");
      console.error(`Updated ${RESULTS_PATH} for v${version}`);
    }

    console.log(JSON.stringify(report, null, 2));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
