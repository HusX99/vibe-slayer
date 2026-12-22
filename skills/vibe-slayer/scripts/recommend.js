#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Deterministic VibeSlayer Ecosystem Advisor.
 * Inspects a project directory or explicit targets and recommends the smallest
 * effective tool stack, hardness preset, exact CLI commands, and UX/security checks.
 */

const fs = require("node:fs");
const path = require("node:path");

const VALID_TARGETS = new Set(["web", "api", "ai-model", "3d", "binary", "archive"]);
const VALID_EXPOSURES = new Set(["public", "authenticated", "internal"]);
const VALID_UX = new Set(["silent", "maximum-friction"]);
const SKIP_DIRS = new Set([".git", "node_modules", "target", "dist", "vendor"]);

function shellQuote(arg) {
  const s = String(arg);
  if (/^[A-Za-z0-9_./:@=-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, "'\\''")}'`;
}

function shellQuotePath(arg) {
  const s = String(arg);
  return shellQuote(s.startsWith("-") ? `./${s}` : s);
}

function takeValue(argv, idx, flag) {
  const val = argv[idx + 1];
  if (!val || val.startsWith("-")) {
    throw new Error(`Missing or invalid value for ${flag}`);
  }
  return val;
}

function parseArgs(argv) {
  const out = {
    dir: null,
    targets: [],
    exposure: "public",
    uxPriority: "silent",
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") out.help = true;
    else if (a === "--json") out.json = true;
    else if (a === "--dir") {
      out.dir = takeValue(argv, i, a);
      i++;
    } else if (a === "--targets") {
      const val = takeValue(argv, i, a);
      out.targets.push(...val.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
      i++;
    } else if (a === "--exposure") {
      out.exposure = takeValue(argv, i, a).trim().toLowerCase();
      i++;
    } else if (a === "--ux-priority") {
      out.uxPriority = takeValue(argv, i, a).trim().toLowerCase();
      i++;
    } else {
      throw new Error(`Unknown or incomplete argument: ${a}`);
    }
  }
  if (!VALID_EXPOSURES.has(out.exposure)) {
    throw new Error(`Invalid --exposure "${out.exposure}" (expected: public | authenticated | internal)`);
  }
  if (!VALID_UX.has(out.uxPriority)) {
    throw new Error(`Invalid --ux-priority "${out.uxPriority}" (expected: silent | maximum-friction)`);
  }
  for (const t of out.targets) {
    if (!VALID_TARGETS.has(t)) {
      throw new Error(`Invalid target "${t}" (expected: ${Array.from(VALID_TARGETS).join(", ")})`);
    }
  }
  return out;
}

function detectTargetsFromDir(rootDir) {
  const abs = path.resolve(rootDir);
  if (!fs.existsSync(abs)) {
    throw new Error(`Directory does not exist: ${rootDir}`);
  }
  if (!fs.statSync(abs).isDirectory()) {
    throw new Error(`--dir must be a directory (got file): ${rootDir}`);
  }
  const found = new Set();
  const evidence = [];
  let scanned = 0;
  let truncatedByDepth = false;
  let truncatedByCap = false;
  let unreadableDirs = 0;
  const MAX_FILES = 1500;
  const MAX_DEPTH = 5;

  function walk(dir, depth) {
    if (scanned >= MAX_FILES) {
      truncatedByCap = true;
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      unreadableDirs++;
      return;
    }
    for (const ent of entries) {
      if (scanned >= MAX_FILES) {
        truncatedByCap = true;
        break;
      }
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) {
          if (depth >= MAX_DEPTH) truncatedByDepth = true;
          else walk(path.join(dir, ent.name), depth + 1);
        }
        continue;
      }
      if (!ent.isFile()) continue;
      scanned++;
      const name = ent.name.toLowerCase();
      const ext = path.extname(name);
      const rel = path.relative(abs, path.join(dir, ent.name)).replace(/\\/g, "/");

      if (ext === ".html" || ext === ".htm") {
        if (!found.has("web")) evidence.push(`web: ${rel}`);
        found.add("web");
      } else if (ext === ".glb" || ext === ".gltf") {
        if (!found.has("3d")) evidence.push(`3d: ${rel}`);
        found.add("3d");
      } else if ([".onnx", ".safetensors", ".gguf", ".pt", ".pth", ".ckpt", ".tflite"].includes(ext)) {
        if (!found.has("ai-model")) evidence.push(`ai-model: ${rel}`);
        found.add("ai-model");
      } else if ([".sqz", ".tar", ".zst", ".xz", ".gz"].includes(ext)) {
        if (!found.has("archive")) evidence.push(`archive: ${rel}`);
        found.add("archive");
      } else if (name === "package.json") {
        try {
          const pkg = JSON.parse(fs.readFileSync(path.join(dir, ent.name), "utf8"));
          const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
          if (deps.express || deps.fastify || deps.koa || deps.hono || deps.next || deps["@nestjs/core"]) {
            if (!found.has("api")) evidence.push(`api: ${rel}`);
            found.add("api");
          }
          if (deps.next || deps.vite || deps.react || deps.vue || deps.svelte || deps.astro) {
            if (!found.has("web")) evidence.push(`web: ${rel}`);
            found.add("web");
          }
        } catch {}
      } else if (name === "cargo.toml" || name === "go.mod" || name === "cmakelists.txt") {
        if (!found.has("binary")) evidence.push(`binary: ${rel}`);
        found.add("binary");
      }
    }
  }

  walk(abs, 0);
  const truncationReasons = [];
  if (truncatedByDepth) truncationReasons.push(`max depth (${MAX_DEPTH}) reached`);
  if (truncatedByCap) truncationReasons.push(`max file cap (${MAX_FILES}) reached`);
  if (unreadableDirs > 0) truncationReasons.push(`${unreadableDirs} unreadable director${unreadableDirs === 1 ? "y" : "ies"} skipped`);
  return {
    targets: Array.from(found).sort(),
    evidence,
    scanned,
    truncated: truncationReasons.length > 0,
    truncationReasons,
  };
}

function buildRecommendation({
  targets,
  exposure,
  uxPriority,
  evidence = [],
  targetDir = null,
  scanIncomplete = false,
  truncationReasons = [],
}) {
  const tSet = new Set(targets);
  const primary = [];
  const companions = [];
  const skipped = [];
  const commands = [];
  const auditDir = shellQuotePath(targetDir || ".");
  const webBundleInput = targetDir
    ? shellQuotePath(
        fs.existsSync(path.join(path.resolve(targetDir), "dist"))
          ? path.join(targetDir, "dist")
          : targetDir
      )
    : "<web-build-dir,e.g../dist>";
  const vaultAssetInput = "<asset-file,e.g../weights.safetensors>";
  const modelsDirInput = "<models-dir,e.g../models>";
  const datasetDirInput = "<dataset-dir,e.g../dataset>";

  // Explicit --ux-priority maximum-friction always takes precedence over exposure defaults.
  const preset =
    uxPriority === "maximum-friction"
      ? "fortress"
      : exposure === "internal"
        ? "relaxed"
        : exposure === "authenticated"
          ? "strict"
          : "hardened";
  const requireHumanKinematics = uxPriority === "maximum-friction";

  if (tSet.has("web")) {
    primary.push({
      tool: "vibe-slayer",
      role: "Seal HTML/CSS/JS/fonts into an authenticated .vsweb v2 archive (WebCrypto SubtleCrypto AES-256-GCM + ECDH P-256)",
    });
    if (!tSet.has("api")) {
      companions.push({
        tool: "proxysnare",
        role: requireHumanKinematics
          ? "Manual Node.js shield integration (`proxysnare/polymorphic` + `proxysnare/rate-limit`) in front of `vibe-slayer serve` (`127.0.0.1:8780`) with fortress interactive friction"
          : "Manual Node.js shield integration (`proxysnare/polymorphic` + `proxysnare/rate-limit`) in front of `vibe-slayer serve` (`127.0.0.1:8780`) with silent boot & domain-separated cross-route session cookie",
      });
      if (exposure === "public") {
        companions.push({
          tool: "veilbreak",
          role: "Anti-stealth browser integrity gate (`veilbreak protect --mode balanced --stealth --no-playground --no-debug-headers`) forwarding signed `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) via `VEILBREAK_UPSTREAM_SIGN_KEY` -> `VS_VEILBREAK_KEY`",
        });
      }
    }
    const serveAuth =
      exposure === "public"
        ? "--allow-anonymous-public-site"
        : "--auth-key-file ./auth.key";
    if (exposure !== "public") {
      commands.push("vibe-slayer keygen -o ./auth.key");
    }
    commands.push(
      `vibe-slayer audit-ux ${auditDir} --strict --json`,
      `# On first build use --key-out ./site.key; on rebuilds reuse existing key via --key-file ./site.key`,
      `vibe-slayer website ${webBundleInput} --out ./site.vsweb --key-out ./site.key --site-id my-site`,
      ...(exposure === "public"
        ? [
            `# Generate VB_HANDOFF_KEY once and export that same value in both Terminal 1 (vibe-slayer serve) and Terminal 2 (veilbreak protect) — do NOT regenerate a second key`,
            `export VB_HANDOFF_KEY="$(openssl rand -hex 32)"`,
            `# Terminal 1:\nVS_VEILBREAK_KEY="\${VB_HANDOFF_KEY:?Export VB_HANDOFF_KEY first}" vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8780 --key-file ./site.key ${serveAuth}`,
            `# Terminal 2 (first run \`export VB_HANDOFF_KEY='<same-value-from-terminal-1>'\`):\nVEILBREAK_UPSTREAM_SIGN_KEY="\${VB_HANDOFF_KEY:?Export the same VB_HANDOFF_KEY from Terminal 1}" veilbreak protect --target http://127.0.0.1:8780 --port 8081 --mode balanced --hardness ${preset} --paths /__vibeslayer/lease,/assets --ban-file ./veilbreak-bans.json --stealth --no-playground --no-debug-headers`,
          ]
        : [
            `vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8780 --key-file ./site.key ${serveAuth}`,
            "vibe-slayer token mint --key-file ./auth.key --subject viewer-1 --origin my-site --scope web:lease --ttl 300",
          ]),
      `# Manual shield step: front http://127.0.0.1:8780 with a Node.js shield using proxysnare/polymorphic (evaluateBlindTelemetry + hardness='${preset}', requireHumanKinematics=${requireHumanKinematics})`
    );
  } else {
    skipped.push({ tool: "vibe-slayer website/serve", reason: "No static HTML/SPA web target requested or detected" });
  }

  if (tSet.has("api")) {
    primary.push({
      tool: "proxysnare",
      role: tSet.has("web")
        ? "Anti-Burp/Caido Repeater & MITM replay shield (`proxysnare protect` for API routes) plus manual `proxysnare/polymorphic` shield integration in front of `vibe-slayer serve` (`127.0.0.1:8780`)"
        : "Anti-Burp/Caido Repeater & MITM replay shield (PS_ECDH_V2 + rotating honey-canary)",
    });
    if (exposure === "public") {
      companions.push({
        tool: "veilbreak",
        role: "Anti-stealth browser & Firecrawl/Playwright integrity gate (pair via `proxysnare/unified` or `proxysnare bundle --unified`)",
      });
    }
    const mode = exposure === "authenticated" ? "strict" : "balanced";
    commands.push(
      `PROXYSNARE_SECRET="$(openssl rand -hex 32)" proxysnare protect --target <api-origin,e.g.http://127.0.0.1:3000> --port 8080 --paths <api-prefixes,e.g./api,/v1> --mode ${mode} --hardness ${preset} --stealth --no-debug-headers --ban-file ./proxysnare-bans.json`
    );
  } else {
    skipped.push({ tool: "proxysnare API middleware", reason: "No HTTP API server target requested or detected" });
  }

  if (tSet.has("ai-model") || tSet.has("binary")) {
    primary.push({
      tool: "vibe-slayer vault",
      role: "VSPK3 v2 64-bit STREAM chunked AEAD vault for AI model weights / binary payloads with zero-plaintext-on-disk unsealing",
    });
    commands.push(
      "vibe-slayer keygen -o ./vault.key",
      `vibe-slayer vault seal ${vaultAssetInput} --out ./asset.vsp3 --key-file ./vault.key --asset-id asset-v1`,
      "vibe-slayer vault inspect ./asset.vsp3 --key-file ./vault.key --asset-id asset-v1"
    );
  }

  if (tSet.has("3d")) {
    primary.push({
      tool: "vibe-slayer serve-3d + trace-3d",
      role: "Server-rendered 3D pixel streaming (zero raw .glb downloads), anti-3DGS perturbation & blind 64-bit forensic watermarking",
    });
    commands.push(
      "vibe-slayer keygen -o ./auth.key",
      `vibe-slayer serve-3d ${modelsDirInput} --bind 127.0.0.1:8090 --key-out ./wm.key --auth-key-file ./auth.key --allow-origin https://app.example --audit-log ./3d-audit.jsonl`,
      "vibe-slayer trace-3d --image ./leaked.png --key-file ./wm.key --audit-log ./3d-audit.jsonl"
    );
  }

  if (tSet.has("archive")) {
    primary.push({
      tool: "crushgrid",
      role: "High-ratio BLAKE3-deduplicated multi-codec archival (.sqz v3) locally or across 2-100+ LAN/VPN hosts",
    });
    commands.push(`crushgrid pack ${datasetDirInput} --local --preset small -o ./dataset.sqz`);
  }

  if (primary.length === 0) {
    primary.push({
      tool: "vibe-slayer scan",
      role: "No specific asset targets detected; start with a read-only secret audit and pass --targets explicitly",
    });
    commands.push(`vibe-slayer scan ${auditDir}`);
  }

  const checks = [
    `vibe-slayer scan ${auditDir}`,
    ...(tSet.has("web")
      ? [
          `vibe-slayer audit-ux ${auditDir} --strict --json`,
          requireHumanKinematics
            ? "Verify Desktop (1440x900), Tablet (768x1024), Mobile (390x844), and Social In-App Browser rendering with interactive kinematics gate tested end-to-end"
            : "Verify Desktop (1440x900), Tablet (768x1024), Mobile (390x844), and Social In-App Browser rendering with silent boot and zero blocking cursor/tap modals",
        ]
      : []),
    "Run repository static checks and automated tests before deploying",
  ];

  return {
    ok: true,
    detectedTargets: Array.from(tSet).sort(),
    evidence,
    scanIncomplete,
    scanWarning: scanIncomplete
      ? `Directory scan stopped early (${truncationReasons.join(", ")}); narrow --dir or supply --targets explicitly to avoid missing assets.`
      : null,
    exposure,
    uxPriority,
    hardness: {
      preset,
      requireHumanKinematics,
      crossPageSessionCookie: tSet.has("web")
        ? "Domain-separated HMAC session cookie (e.g. __Host-vs_s, Path=/, no Domain, sliding 300s, routeKey='*' claim, PoW=0 only when strike/tier=0)"
        : null,
      note: requireHumanKinematics
        ? "Interactive human kinematics explicitly requested; enable via runtime/CLI option rather than hardcoding source defaults to true so strict static audits stay clean."
        : "Silent cryptographic + Worker + hardware verification enabled; zero blocking cursor/tap modals.",
    },
    stack: { primary, companions, skipped },
    commands: Array.from(new Set(commands)),
    checks,
  };
}

if (require.main === module) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      console.log("Usage: node recommend.js [--dir <path>] [--targets web,api,ai-model,3d,binary,archive] [--exposure public|authenticated|internal] [--ux-priority silent|maximum-friction] [--json]");
      process.exit(0);
    }
    let evidence = [];
    let scanIncomplete = false;
    let truncationReasons = [];
    const targetSet = new Set(args.targets);
    if (args.dir) {
      const det = detectTargetsFromDir(args.dir);
      for (const t of det.targets) targetSet.add(t);
      evidence = det.evidence;
      scanIncomplete = det.truncated;
      truncationReasons = det.truncationReasons;
    }
    const rec = buildRecommendation({
      targets: Array.from(targetSet),
      exposure: args.exposure,
      uxPriority: args.uxPriority,
      evidence,
      targetDir: args.dir,
      scanIncomplete,
      truncationReasons,
    });
    if (args.json) {
      console.log(JSON.stringify(rec, null, 2));
    } else {
      console.log(`VibeSlayer Advisor — targets=[${rec.detectedTargets.join(", ") || "none"}] exposure=${rec.exposure} preset=${rec.hardness.preset} silentBoot=${!rec.hardness.requireHumanKinematics}`);
      if (rec.scanWarning) console.log(`  [WARNING]   ${rec.scanWarning}`);
      for (const p of rec.stack.primary) console.log(`  [PRIMARY]   ${p.tool}: ${p.role}`);
      for (const c of rec.stack.companions) console.log(`  [COMPANION] ${c.tool}: ${c.role}`);
      console.log("Commands:");
      for (const cmd of rec.commands) console.log(`  $ ${cmd}`);
      console.log("Checks:");
      for (const chk of rec.checks) console.log(`  - ${chk}`);
    }
  } catch (err) {
    console.error(`[recommend] ERROR: ${err.message}`);
    process.exit(1);
  }
}

module.exports = { parseArgs, detectTargetsFromDir, buildRecommendation };
