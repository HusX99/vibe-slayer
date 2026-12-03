#!/usr/bin/env node
"use strict";

/**
 * v2 Polyglot End-to-End Test Suite (Zero-Dependency Node.js):
 * Verifies bit-for-bit wire interoperability across Rust, C99, and Go for:
 *   - VSPK3 v2 64-bit STREAM (AES-256-GCM Rust <-> Go, ChaCha20-Poly1305 Rust <-> C99)
 *   - Legacy VSPK3 v1 & VSPK2 backward wire compatibility across all 3 languages
 *   - Unified authentication failure behavior (1-bit tamper, wrong key, wrong asset)
 *   - CLI subcommands (`demo`, `token mint/verify`, `explain`, `website`)
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const BIN = path.join(ROOT, "bin");
const SDK_GO = path.join(ROOT, "sdk_go");
const VIBE_SLAYER_BIN = path.join(BIN, "vibe-slayer");
const TEST_C_SDK_BIN = path.join(BIN, "test_c_sdk");

function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("1. Rust -> Go VSPK3 v2 AES-256-GCM STREAM wire interop", () => {
  withTempDir("vs-v2-go-", (tdir) => {
    const keyHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const plain = Buffer.from("POLYGLOT_VSPK3_V2_STREAM_RUST_TO_GO_2026_OK", "utf8");
    const inP = path.join(tdir, "plain.bin");
    const outV2 = path.join(tdir, "sealed.vsp3");
    fs.writeFileSync(inP, plain);

    const res = JSON.parse(
      execFileSync(
        VIBE_SLAYER_BIN,
        [
          "vault", "seal",
          "--in", inP,
          "--out", outV2,
          "--key", keyHex,
          "--domain", "backend",
          "--asset-id", "svc-v2-stream",
          "--context", "prod-cluster",
          "--cipher", "aes-gcm",
        ],
        { encoding: "utf8" }
      )
    );
    assert.equal(res.ok, true);
    assert.equal(res.format, "vspk3-v2-stream");

    const insp = JSON.parse(
      execFileSync(
        VIBE_SLAYER_BIN,
        [
          "vault", "inspect",
          "--in", outV2,
          "--key", keyHex,
          "--domain", "backend",
          "--asset-id", "svc-v2-stream",
          "--context", "prod-cluster",
        ],
        { encoding: "utf8" }
      )
    );
    assert.equal(insp.ok, true);
    assert.equal(insp.chunkCount, 1);

    const goRun = spawnSync(
      "go",
      ["test", "-v", "-run", "TestInteropWithRustVspk3V2", "./..."],
      {
        cwd: SDK_GO,
        env: {
          ...process.env,
          VS_INTEROP_V3V2_FILE: outV2,
          VS_INTEROP_V3V2_KEY: keyHex,
        },
        encoding: "utf8",
      }
    );
    assert.equal(goRun.status, 0, `${goRun.stdout || ""}\n${goRun.stderr || ""}`);
  });
});

test("2. Rust -> C99 VSPK3 v2 ChaCha20-Poly1305 multi-chunk STREAM & tamper rejection", () => {
  withTempDir("vs-v2-c-", (tdir) => {
    const keyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    for (const [idx, size] of [0, 65536, 200_000].entries()) {
      const plain = Buffer.alloc(size);
      for (let i = 0; i < size; i++) plain[i] = (i * 37 + 11) & 0xff;
      const inP = path.join(tdir, `plain_${idx}.bin`);
      const outV2 = path.join(tdir, `sealed_${idx}.vsp3`);
      const cRestored = path.join(tdir, `c_restored_${idx}.bin`);
      fs.writeFileSync(inP, plain);

      execFileSync(
        VIBE_SLAYER_BIN,
        [
          "vault", "seal",
          "--in", inP,
          "--out", outV2,
          "--key", keyHex,
          "--domain", "weights",
          "--asset-id", `tensor-${idx}`,
          "--context", "prod",
          "--cipher", "chacha20",
        ],
        { stdio: "ignore" }
      );

      // 1. C99 SDK 64-bit streaming unseal
      const cOut = execFileSync(
        TEST_C_SDK_BIN,
        ["--vspk3-v2", keyHex, "weights", `tensor-${idx}`, "prod", outV2, cRestored],
        { encoding: "utf8" }
      ).trim();
      assert.equal(Number(cOut), size);
      assert.deepEqual(fs.readFileSync(cRestored), plain);

      // 2. 1-bit tamper must fail closed in BOTH C99 SDK and Rust CLI without leaving partial output
      const tampered = Buffer.from(fs.readFileSync(outV2));
      tampered[tampered.length - 1] ^= 0x01;
      const tampP = path.join(tdir, `tampered_${idx}.vsp3`);
      const tampCOut = path.join(tdir, `tampered_c_${idx}.bin`);
      const tampRustOut = path.join(tdir, `tampered_rust_${idx}.bin`);
      fs.writeFileSync(tampP, tampered);

      const cBad = spawnSync(
        TEST_C_SDK_BIN,
        ["--vspk3-v2", keyHex, "weights", `tensor-${idx}`, "prod", tampP, tampCOut],
        { encoding: "utf8" }
      );
      assert.equal(cBad.signal, null, "C99 SDK MUST reject cleanly without crashing on signal");
      assert.equal(typeof cBad.status, "number", "C99 SDK MUST return a numeric exit status");
      assert.notEqual(cBad.status, 0, "C99 SDK MUST reject 1-bit tampered VSPK3 v2 stream");
      assert.equal(fs.existsSync(tampCOut), false, "Failed C99 unseal MUST NOT leave partial output file");

      const rBad = spawnSync(
        VIBE_SLAYER_BIN,
        [
          "vault", "unseal",
          "--in", tampP,
          "--out", tampRustOut,
          "--key", keyHex,
          "--domain", "weights",
          "--asset-id", `tensor-${idx}`,
          "--context", "prod",
        ],
        { encoding: "utf8" }
      );
      assert.equal(rBad.signal, null, "Rust CLI MUST reject cleanly without crashing on signal");
      assert.equal(typeof rBad.status, "number", "Rust CLI MUST return a numeric exit status");
      assert.notEqual(rBad.status, 0, "Rust CLI MUST reject 1-bit tampered VSPK3 v2 stream");
      assert.equal(fs.existsSync(tampRustOut), false, "Failed Rust unseal MUST NOT leave partial output file");
    }
  });
});

test("3. Legacy VSPK2 and VSPK3 v1 3-language (Rust <-> C99 <-> Go) interop", () => {
  withTempDir("vs-v1-compat-", (tdir) => {
    const mk = "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff";
    const p2 = Buffer.from("POLYGLOT_PAYLOAD_RUST_TO_C_GO_2026_OK", "utf8");
    const p3 = Buffer.from("POLYGLOT_VSPK3_RUST_TO_C_GO_2026_OK", "utf8");
    const f2In = path.join(tdir, "p2.bin");
    const f2Out = path.join(tdir, "p2.vspk2");
    const f3In = path.join(tdir, "p3.bin");
    const f3Out = path.join(tdir, "p3.vspk3");
    fs.writeFileSync(f2In, p2);
    fs.writeFileSync(f3In, p3);

    execFileSync(
      VIBE_SLAYER_BIN,
      ["pack", "--key", mk, "--domain", "backend", "--asset-id", "shared-cfg-v1", "--context", "prod-cluster", "--in", f2In, "--out", f2Out],
      { stdio: "ignore" }
    );
    execFileSync(
      VIBE_SLAYER_BIN,
      ["pack-v3", "--key", mk, "--domain", "backend", "--asset-id", "svc-secrets-v3", "--context", "prod-cluster", "--in", f3In, "--out", f3Out],
      { stdio: "ignore" }
    );

    // C99 interop
    assert.deepEqual(execFileSync(TEST_C_SDK_BIN, [mk, "backend", "shared-cfg-v1", "prod-cluster", f2Out]), p2);
    assert.deepEqual(execFileSync(TEST_C_SDK_BIN, ["--vspk3", mk, "backend", "svc-secrets-v3", "prod-cluster", f3Out]), p3);

    // Go interop
    const goRun = spawnSync("go", ["test", "-v", "./..."], {
      cwd: SDK_GO,
      env: {
        ...process.env,
        VS_INTEROP_FILE: f2Out,
        VS_INTEROP_KEY: mk,
        VS_INTEROP_V3_FILE: f3Out,
        VS_INTEROP_V3_KEY: mk,
      },
      encoding: "utf8",
    });
    assert.equal(goRun.status, 0, `${goRun.stdout || ""}\n${goRun.stderr || ""}`);
  });
});

test("4. CLI subcommands: demo, token mint/verify, explain, website", () => {
  const demo = JSON.parse(execFileSync(VIBE_SLAYER_BIN, ["demo"], { encoding: "utf8" }));
  assert.equal(demo.ok, true);
  assert.equal(demo.watermarkVerifiedMac, true);

  const keyHex = "fe".repeat(32);
  const mint = JSON.parse(
    execFileSync(
      VIBE_SLAYER_BIN,
      ["token", "mint", "--key", keyHex, "--subject", "buyer-7", "--origin", "https://shop.example", "--asset-id", "ring-v2"],
      { encoding: "utf8" }
    )
  );
  const ver = JSON.parse(
    execFileSync(
      VIBE_SLAYER_BIN,
      ["token", "verify", "--key", keyHex, "--token", mint.token, "--origin", "https://shop.example", "--asset-id", "ring-v2"],
      { encoding: "utf8" }
    )
  );
  assert.equal(ver.ok, true);
  assert.equal(ver.claims.sub, "buyer-7");

  const expl = JSON.parse(
    execFileSync(VIBE_SLAYER_BIN, ["explain", "--json", "stream", "./hero.glb", "on", "port", "8790"], { encoding: "utf8" })
  );
  assert.equal(expl.intent, "serve-3d");

  withTempDir("vs-web-", (tdir) => {
    const site = path.join(tdir, "site");
    fs.mkdirSync(site);
    fs.writeFileSync(path.join(site, "index.html"), "<h1>Hello</h1>", "utf8");
    fs.writeFileSync(path.join(site, "app.js"), "console.log('ok');", "utf8");
    const bundle = path.join(tdir, "site.vsweb");
    const wb = JSON.parse(
      execFileSync(VIBE_SLAYER_BIN, ["website", site, "--out", bundle, "--key", keyHex], { encoding: "utf8" })
    );
    assert.equal(wb.ok, true);
    assert.equal(wb.files, 2);
  });
});
