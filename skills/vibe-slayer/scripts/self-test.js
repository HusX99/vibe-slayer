#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Deterministic self-test for the vibe-slayer AI skill package:
 *  1. Validates SKILL.md frontmatter, LICENSE, path conventions, size budget, and referenced files.
 *  2. Tests recommend.js across 8+ real-world project archetypes and CLI argument guards.
 *  3. Tests verify-setup.js on poisoned, clean, single-file, nested-secret, comment, and self-repo fixtures.
 *  4. Verifies every CLI subcommand and flag documented in SKILL.md against live `--help` outputs.
 */

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const { parseArgs: parseRecArgs, buildRecommendation, detectTargetsFromDir } = require("./recommend.js");
const { parseArgs: parseVerArgs, verifySetup, findVibeSlayerBin } = require("./verify-setup.js");

const SKILL_DIR = path.resolve(__dirname, "..");

// 1. Validate SKILL.md frontmatter (CRLF-safe), LICENSE, path conventions & referenced assets
const skillMd = fs.readFileSync(path.join(SKILL_DIR, "SKILL.md"), "utf8").replace(/\r\n/g, "\n");
assert.match(skillMd, /^---\n[\s\S]*?name:\s*vibe-slayer\n[\s\S]*?license:\s*Apache-2\.0\n---/, "SKILL.md must declare valid frontmatter + Apache-2.0");
const lineCount = skillMd.split("\n").length;
assert.ok(lineCount <= 220, `SKILL.md should stay concise (<= 220 lines, got ${lineCount})`);
assert.doesNotMatch(skillMd, /\bnode\s+scripts\//, "SKILL.md must use <skill-dir>/scripts/... instead of CWD-relative scripts/ paths");
assert.doesNotMatch(skillMd, /vault\s+seal[^\n]*--key-out/, "vault seal does not support --key-out");
assert.ok(skillMd.includes("proxysnare-bans.json") && skillMd.includes("veilbreak-bans.json"), "SKILL.md must separate proxysnare and veilbreak --ban-file paths");

const licenseText = fs.readFileSync(path.join(SKILL_DIR, "LICENSE"), "utf8");
assert.ok(licenseText.includes("Apache License") && licenseText.includes("Version 2.0"), "skills/vibe-slayer/LICENSE must contain official Apache License 2.0 text");

for (const rel of [
  "LICENSE",
  "references/tool-matrix.md",
  "references/ux-security-playbook.md",
  "scripts/recommend.js",
  "scripts/verify-setup.js",
]) {
  assert.ok(fs.existsSync(path.join(SKILL_DIR, rel)), `Referenced skill file missing: ${rel}`);
}

const toolMatrixMd = fs.readFileSync(path.join(SKILL_DIR, "references/tool-matrix.md"), "utf8");
assert.ok(toolMatrixMd.includes("<=95ms"), "tool-matrix.md fortress GPU timing must match proxysnare (<=95ms)");

// 2. Test recommend.js across diverse project archetypes + CLI edge cases
{
  assert.throws(() => parseRecArgs(["--dir", "--json"]), /Missing or invalid value/);
  assert.throws(() => parseVerArgs(["--dir", "--strict"]), /Missing or invalid value/);

  const webPub = buildRecommendation({ targets: ["web"], exposure: "public", uxPriority: "silent", targetDir: "./my-site" });
  assert.equal(webPub.hardness.preset, "hardened");
  assert.equal(webPub.hardness.requireHumanKinematics, false);
  assert.ok(webPub.stack.primary.some((p) => p.tool === "vibe-slayer"));
  assert.ok(webPub.stack.companions.some((c) => c.tool === "proxysnare"));
  assert.ok(webPub.commands.some((c) => c.includes("vibe-slayer audit-ux ./my-site --strict --json")));
  assert.ok(webPub.checks.some((c) => c.includes("vibe-slayer scan ./my-site")));
  assert.ok(!webPub.checks.some((c) => /coderabbit/i.test(c)), "recommend.js must not leak private workspace CodeRabbit rule");

  // Web + API must NOT duplicate proxysnare across primary & companions
  const webApi = buildRecommendation({ targets: ["web", "api"], exposure: "public", uxPriority: "silent" });
  assert.ok(webApi.stack.primary.some((p) => p.tool === "proxysnare"));
  assert.ok(!webApi.stack.companions.some((c) => c.tool === "proxysnare"), "proxysnare must not be duplicated in companions when api is targeted");

  const apiPub = buildRecommendation({ targets: ["api"], exposure: "public", uxPriority: "silent" });
  assert.ok(apiPub.stack.primary.some((p) => p.tool === "proxysnare"));
  assert.ok(apiPub.stack.companions.some((c) => c.tool === "veilbreak"));
  assert.ok(apiPub.commands.some((c) => c.includes("--paths <api-prefixes") && c.includes("PROXYSNARE_SECRET=") && c.includes("--no-debug-headers") && c.includes("--mode balanced")));

  const ai3d = buildRecommendation({ targets: ["ai-model", "3d"], exposure: "authenticated", uxPriority: "silent" });
  assert.equal(ai3d.hardness.preset, "strict");
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer keygen -o ./vault.key")));
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer keygen -o ./auth.key")));
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer vault seal") && c.includes("--key-file ./vault.key")));
  assert.ok(!ai3d.commands.some((c) => c.includes("vault seal") && c.includes("--key-out")));
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer vault inspect") && c.includes("--key-file ./vault.key")));
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer serve-3d") && c.includes("--audit-log ./3d-audit.jsonl")));
  assert.ok(ai3d.commands.some((c) => c.includes("vibe-slayer trace-3d") && c.includes("--audit-log ./3d-audit.jsonl")));

  const internal = buildRecommendation({ targets: ["api"], exposure: "internal", uxPriority: "silent" });
  assert.equal(internal.hardness.preset, "relaxed");
  assert.ok(internal.commands.some((c) => c.includes("--mode balanced")));

  const arch = buildRecommendation({ targets: ["archive"], exposure: "internal", uxPriority: "silent" });
  assert.ok(arch.stack.primary.some((p) => p.tool === "crushgrid"));

  // maximum-friction must take precedence even on internal exposure and emit zero silent-boot contradictions
  const fortress = buildRecommendation({ targets: ["web"], exposure: "internal", uxPriority: "maximum-friction" });
  assert.equal(fortress.hardness.preset, "fortress");
  assert.equal(fortress.hardness.requireHumanKinematics, true);
  assert.ok(!fortress.stack.companions.some((c) => /silent boot/i.test(c.role)));
  assert.ok(!fortress.checks.some((c) => /zero blocking cursor/i.test(c)));
}

const vs = findVibeSlayerBin();
const hasNativeAudit = Boolean(vs && vs.supportsAuditUx);
if ((process.env.CI || process.env.VS_REQUIRE_NATIVE === "1") && !hasNativeAudit) {
  throw new Error("Native `vibe-slayer` binary with `audit-ux` is required when CI or VS_REQUIRE_NATIVE=1 is set");
}
const auditModes = hasNativeAudit ? [true, false] : [true];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vs_skill_test_"));
try {
  // Reject file passed to detectTargetsFromDir
  const dummyFile = path.join(tmp, "single.html");
  fs.writeFileSync(dummyFile, "<!doctype html><html><head><meta name='viewport' content='width=device-width'></head><body>ok</body></html>");
  assert.throws(() => detectTargetsFromDir(dummyFile), /must be a directory/);

  // Single-file audit passes in all active modes
  for (const forceFallback of auditModes) {
    const singleRes = verifySetup({ dir: dummyFile, strict: true, forceFallback });
    assert.equal(singleRes.ok, true, `Single-file clean HTML must pass (forceFallback=${forceFallback})`);
  }

  // Negative fixture: blocking cursor prompt in attest-shield.js (NOT skipped!), minified kinematics=true,
  // nested .key, single-quoted .html link, missing viewport, dev bypass, missing session cookie
  const badDir = path.join(tmp, "bad-site");
  fs.mkdirSync(path.join(badDir, "sealed-deploy"), { recursive: true });
  fs.mkdirSync(path.join(badDir, "assets", "nested"), { recursive: true });
  fs.writeFileSync(path.join(badDir, "index.html"), "<!doctype html><html><head><title>Bad</title></head><body><a href='/docs.html'>Docs</a></body></html>");
  fs.writeFileSync(path.join(badDir, "assets", "nested", "site.key"), "deadbeef");
  fs.writeFileSync(
    path.join(badDir, "sealed-deploy", "attest-shield.js"),
    'function x({requireHumanKinematics=true}){return "<div id=\\"_vs_gate\\">Move cursor or tap anywhere to continue</div>";}'
  );
  fs.writeFileSync(
    path.join(badDir, "sealed-deploy", "unified-shield.js"),
    "const urlRe=/^https?:\\/\\//;const ALLOW_PLAYWRIGHT=true;const b='<div id=\"_vs_boot\">Loading...</div>';signCapabilityCookie();buildStage1PolymorphicScript();\nconst qRe=/'/g; // safe comment: requireHumanKinematics: true\n"
  );

  const det = detectTargetsFromDir(badDir);
  assert.ok(det.targets.includes("web"), `Expected web target detection, got ${JSON.stringify(det)}`);

  for (const forceFallback of auditModes) {
    const res = verifySetup({ dir: badDir, strict: true, forceFallback });
    assert.equal(res.ok, false, `Negative fixture MUST fail (forceFallback=${forceFallback})`);
    if (res.audit.engine === "js-fallback") {
      assert.ok(Array.isArray(res.audit.skippedChecks) && res.audit.skippedChecks.length > 0, "js-fallback must report skippedChecks");
    }
    const rules = new Set(res.audit.findings.map((f) => f.rule));
    for (const expectedRule of [
      "UX_BLOCKING_INTERSTITIAL",
      "UX_BOOT_CARD_FLASH",
      "UX_DEFAULT_KINEMATICS_GATE",
      "SEC_DEV_BYPASS_IN_SHIELD",
      "UX_MISSING_SESSION_CONTINUITY",
      "UX_MISSING_VIEWPORT",
      "UX_CLEAN_ROUTES",
      "SEC_EXPOSED_SECRETS_IN_WEBROOT",
    ]) {
      assert.ok(rules.has(expectedRule), `Missing expected rule ${expectedRule} (engine=${res.audit.engine}, got=${Array.from(rules).join(",")})`);
    }
    // Verify comment after `/'/g` on unified-shield.js did NOT trigger a false UX_DEFAULT_KINEMATICS_GATE on unified-shield.js
    const kinOnUnified = res.audit.findings.filter((f) => f.rule === "UX_DEFAULT_KINEMATICS_GATE" && f.file.includes("unified-shield.js"));
    assert.equal(kinOnUnified.length, 0, `Regex quote desynced comment stripping on unified-shield.js (engine=${res.audit.engine})`);
  }

  // Positive fixture: silent UX + cross-route session cookie + clean routes + unquoted viewport + tablet contrast + if (...) /'/ regex
  const goodDir = path.join(tmp, "good-site");
  fs.mkdirSync(path.join(goodDir, "sealed-deploy"), { recursive: true });
  fs.mkdirSync(path.join(goodDir, "assets"), { recursive: true });
  fs.writeFileSync(path.join(goodDir, "assets", "logo.png"), "PNG");
  fs.writeFileSync(
    path.join(goodDir, "index.html"),
    "<!doctype html><html data-hero-bg=\"dither-wave\"><head><meta name=viewport content='width=device-width, initial-scale=1.0'><title>Good</title></head><body><!-- old Move your cursor comment --><p>Move cursor over cards to inspect.</p><a href=\"/pricing\">Pricing</a><img data-src=\"lazy.png\" src=\"assets/logo.png\"></body></html>"
  );
  fs.writeFileSync(
    path.join(goodDir, "styles.css"),
    '.rb-hero-bg::after { content: ""; }\nhtml[data-hero-ground="light"] .hero-sub { font-weight: 500; color: #0f172a; }\n@media (max-width: 1024px) { .rb-hero-bg::after { opacity: 0.96; } html[data-hero-ground="light"] .hero-sub { text-shadow: 0 1px 12px #fff; } }\n'
  );
  fs.writeFileSync(path.join(goodDir, "sealed-deploy", "stage1-builder.js"), "if (ok) /'/g.test(s); // Never set requireHumanKinematics: true\nfunction build({ requireHumanKinematics = false }) { return 'silent'; }");
  fs.writeFileSync(path.join(goodDir, "sealed-deploy", "unified-shield.js"), "const c = signCapabilityCookie(s, {routeKey:'*'}); buildStage1PolymorphicScript();");

  for (const forceFallback of auditModes) {
    const res = verifySetup({ dir: goodDir, strict: true, forceFallback });
    assert.equal(res.ok, true, `Positive fixture MUST pass (engine=${res.audit.engine}, findings=${JSON.stringify(res.audit.findings)})`);
  }

  // Build output under dist/ MUST be inspected during project-root audits (both native & fallback)
  const distBadDir = path.join(tmp, "dist-only");
  fs.mkdirSync(path.join(distBadDir, "dist"), { recursive: true });
  fs.writeFileSync(path.join(distBadDir, "dist", "index.html"), "<!doctype html><html><head><title>NoVP</title></head><body>hi</body></html>");
  for (const forceFallback of auditModes) {
    const distRes = verifySetup({ dir: distBadDir, strict: true, forceFallback });
    assert.equal(distRes.ok, false, `dist/index.html missing viewport MUST fail (engine=${distRes.audit.engine})`);
    assert.ok(distRes.audit.findings.some((f) => f.rule === "UX_MISSING_VIEWPORT"));
  }

  // Deep nested dir (>5) MUST set truncated=true in detectTargetsFromDir
  const deepDir = path.join(tmp, "deep");
  fs.mkdirSync(path.join(deepDir, "a", "b", "c", "d", "e", "f"), { recursive: true });
  fs.writeFileSync(path.join(deepDir, "a", "b", "c", "d", "e", "f", "late.html"), "<!doctype html>");
  const deepDet = detectTargetsFromDir(deepDir);
  assert.equal(deepDet.truncated, true, "Deep directory beyond max depth must report truncated=true");

  // Direct audit of sealed-deploy/ directory MUST NOT flag its own .key / .vsweb files
  fs.writeFileSync(path.join(goodDir, "sealed-deploy", "origin.key"), "deadbeef");
  for (const forceFallback of auditModes) {
    const sealedRes = verifySetup({ dir: path.join(goodDir, "sealed-deploy"), strict: true, forceFallback });
    assert.equal(sealedRes.ok, true, `Direct audit of sealed-deploy/ must pass (engine=${sealedRes.audit.engine}, findings=${JSON.stringify(sealedRes.audit.findings)})`);
  }

  // Skill directory itself must audit with ZERO self-flagging errors!
  for (const forceFallback of auditModes) {
    const selfAudit = verifySetup({ dir: SKILL_DIR, strict: true, forceFallback });
    assert.equal(selfAudit.ok, true, `Auditing skills/vibe-slayer itself must pass (engine=${selfAudit.audit.engine}, findings=${JSON.stringify(selfAudit.audit.findings)})`);
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

// 4. Verify live vibe-slayer CLI subcommands & documented flags against live `--help` outputs
let flagsVerified = 0;
if (hasNativeAudit) {
  const helpOut = execFileSync(vs.bin, ["--help"], { encoding: "utf8" });
  for (const sub of ["website", "serve", "vault", "serve-3d", "trace-3d", "token", "keygen", "doctor", "scan", "audit-ux", "mcp", "explain", "ask", "demo"]) {
    assert.ok(helpOut.includes(sub), `vibe-slayer --help missing documented subcommand '${sub}'`);
  }

  const flagChecks = [
    [["website", "--help"], ["--out", "--key-out", "--site-id", "--public-meta", "--public-assets", "--include-sourcemaps"]],
    [["serve", "--help"], ["--bind", "--key-file", "--auth-key-file", "--allow-anonymous-public-site", "--require-veilbreak-key"]],
    [["vault", "seal", "--help"], ["--out", "--key-file", "--asset-id"]],
    [["vault", "inspect", "--help"], ["--key-file", "--asset-id"]],
    [["vault", "unseal", "--help"], ["--out", "--key-file", "--asset-id"]],
    [["serve-3d", "--help"], ["--bind", "--key-out", "--auth-key-file", "--allow-origin", "--max-sphere-coverage", "--require-veilbreak-key", "--audit-log"]],
    [["trace-3d", "--help"], ["--image", "--key-file", "--audit-log"]],
    [["token", "mint", "--help"], ["--key-file", "--subject", "--origin", "--asset-id", "--scope", "--ttl"]],
    [["keygen", "--help"], ["--out"]],
    [["doctor", "--help"], ["--probe", "--key-file", "--bundle", "--check-veilbreak-env"]],
    [["scan", "--help"], ["--format"]],
    [["audit-ux", "--help"], ["--json", "--strict", "--format"]],
    [["mcp", "--help"], ["--root", "--allow-write", "--allow-env-key", "--allow-probe", "--max-concurrent", "--timeout-ms"]],
  ];
  for (const [args, requiredFlags] of flagChecks) {
    const out = execFileSync(vs.bin, args, { encoding: "utf8" });
    for (const fl of requiredFlags) {
      assert.ok(out.includes(fl), `vibe-slayer ${args.join(" ")} missing documented flag ${fl}`);
      flagsVerified++;
    }
  }

  // Verify SKILL.md VibeSlayer MCP tool names match live `vibe-slayer mcp --allow-write` tools/list
  const mcpProbeInput = [
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "self-test", version: "2.9.1" },
      },
    }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  ].join("\n") + "\n";
  const mcpOut = execFileSync(vs.bin, ["mcp", "--root", SKILL_DIR, "--allow-write"], {
    input: mcpProbeInput,
    encoding: "utf8",
  });
  const listFrame = mcpOut.trim().split("\n").map((l) => JSON.parse(l)).find((m) => m.id === 2);
  assert.ok(listFrame && Array.isArray(listFrame.result.tools), "live vibe-slayer mcp tools/list failed");
  const skillText = fs.readFileSync(path.join(SKILL_DIR, "SKILL.md"), "utf8");
  for (const tool of listFrame.result.tools) {
    assert.ok(
      skillText.includes(`\`${tool.name}\``),
      `SKILL.md missing live MCP tool \`${tool.name}\``
    );
  }
  const sealHelp = execFileSync(vs.bin, ["vault", "seal", "--help"], { encoding: "utf8" });
  assert.ok(!sealHelp.includes("--key-out"), "vault seal --help unexpectedly contains --key-out");

  const explainOut = execFileSync(vs.bin, ["explain", "audit website ux and contrast ./site", "--json"], { encoding: "utf8" });
  const plan = JSON.parse(explainOut);
  assert.equal(plan.intent, "audit-ux");
  assert.deepEqual(plan.argv, ["audit-ux", "./site"]);
}

const nativeSummary = hasNativeAudit
  ? `live CLI flags verified=${flagsVerified}`
  : "native checks skipped (vibe-slayer binary with audit-ux not found)";
console.log(`[skill self-test] PASS (frontmatter+LICENSE, 8 advisor scenarios, negative+positive+single+sealed+self audits, ${nativeSummary})`);
