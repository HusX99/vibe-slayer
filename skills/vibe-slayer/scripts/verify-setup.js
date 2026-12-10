#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Deterministic VibeSlayer Setup & Silent-UX Verifier.
 * Checks installed CLI tools/versions and audits a target web/shield directory or file via
 * `vibe-slayer audit-ux --json` (falling back cleanly to a zero-dep JS static auditor when
 * the native binary is absent or outdated).
 */

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const MAX_AUDIT_FILE_BYTES = 4 * 1024 * 1024;
const PROBE_TIMEOUT_MS = 5_000;
const SKIP_DIRS = new Set([".git", "node_modules", "target", ".visual-qa", ".planning"]);
const TEST_DIRS = new Set(["test", "tests", "__tests__", "spec", "specs", "fixtures", "__fixtures__"]);
const AUDIT_SELF_STEMS = new Set(["site-check", "verify-setup", "self-test", "ux_audit", "audit-ux"]);
const FALLBACK_SKIPPED_CHECKS = [
  "UX_BROKEN_LOCAL_ASSET",
  "UX_HERO_CONTRAST",
  "UX_TABLET_HERO_CONTRAST",
];

// Dynamically assembled patterns so static self-audits of this verifier never self-match.
const BLOCKING_GLOBAL_PATTERNS = [
  ["move", "cursor", "or", "tap"].join(" "),
  ["move", "your", "cursor"].join(" "),
  ["move", "cursor", "to", "continue"].join(" "),
  ["tap", "anywhere", "to", "continue"].join(" "),
  ["click", "anywhere", "to", "continue"].join(" "),
  ["move", "mouse", "to", "continue"].join(" "),
  ["id=", '"_vs_', 'gate"'].join(""),
  ["id=", "'_vs_", "gate'"].join(""),
];
const SHIELD_CURSOR_PATTERN = ["move", "cursor"].join(" ");
const DEV_BYPASS_RE = new RegExp(
  [
    ["allow", "playwright"].join("_"),
    ["playwright", "bypass"].join("_"),
    ["dev", "bypass", "token"].join("_"),
  ].join("|"),
  "i"
);

function parseArgs(argv) {
  const out = { dir: ".", strict: false, json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") out.help = true;
    else if (a === "--strict") out.strict = true;
    else if (a === "--json") out.json = true;
    else if (a === "--dir") {
      const val = argv[i + 1];
      if (!val || val.startsWith("-")) {
        throw new Error("Missing or invalid value for --dir");
      }
      out.dir = val;
      i++;
    } else {
      throw new Error(`Unknown or incomplete argument: ${a}`);
    }
  }
  return out;
}

function parseSemver(text) {
  if (!text) return null;
  const m = String(text).match(/\bv?(\d+)\.(\d+)\.(\d+)\b/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function semverLt(a, b) {
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

function findVibeSlayerBin() {
  const candidates = [
    process.env.VIBE_SLAYER_BIN,
    path.resolve(__dirname, "../../../target/release/vibe-slayer"),
    path.resolve(__dirname, "../../../vibeslayer-native-core/bin/vibe-slayer"),
    path.resolve(__dirname, "../../../target/debug/vibe-slayer"),
    "vibe-slayer",
  ].filter(Boolean);

  let fallbackOutdated = null;
  for (const bin of candidates) {
    try {
      const version = execFileSync(bin, ["--version"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: PROBE_TIMEOUT_MS,
      }).trim();
      let supportsAuditUx = false;
      try {
        execFileSync(bin, ["audit-ux", "--help"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          timeout: PROBE_TIMEOUT_MS,
        });
        supportsAuditUx = true;
      } catch {}
      const info = { bin, version, semver: parseSemver(version), supportsAuditUx };
      if (supportsAuditUx) return info;
      if (!fallbackOutdated) fallbackOutdated = info;
    } catch {}
  }
  return fallbackOutdated;
}

function probeCmd(cmd, args) {
  try {
    const out = execFileSync(cmd, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: PROBE_TIMEOUT_MS,
    }).trim().split("\n")[0];
    return { bin: cmd, banner: out, semver: parseSemver(out) };
  } catch {
    return null;
  }
}

function detectToolVersions(vsInfo) {
  const vs = vsInfo === undefined ? findVibeSlayerBin() : vsInfo;
  const ps = probeCmd(process.env.PROXYSNARE_BIN || "proxysnare", ["--help"]);
  const vb = probeCmd(process.env.VEILBREAK_BIN || "veilbreak", ["--help"]);
  const cg = probeCmd(process.env.CRUSHGRID_BIN || "crushgrid", ["--version"]);

  const outdated = [];
  if (vs && (!vs.supportsAuditUx || semverLt(vs.semver, [2, 0, 0]))) {
    outdated.push(`vibe-slayer (${vs.version}) lacks native audit-ux or is older than 2.0.0`);
  }
  if (ps && semverLt(ps.semver, [2, 2, 0])) {
    outdated.push(`proxysnare (${ps.banner}) is older than 2.2.0 (missing blind hardness presets)`);
  }
  if (vb && semverLt(vb.semver, [2, 3, 0])) {
    outdated.push(`veilbreak (${vb.banner}) is older than 2.3.0 (missing progressive hardness presets)`);
  }

  return {
    vibeSlayer: vs
      ? {
          bin: vs.bin,
          version: vs.version,
          semver: vs.semver ? vs.semver.join(".") : null,
          supportsAuditUx: vs.supportsAuditUx,
          outdated: !vs.supportsAuditUx || semverLt(vs.semver, [2, 0, 0]),
        }
      : null,
    proxysnare: ps
      ? {
          bin: ps.bin,
          version: ps.banner,
          semver: ps.semver ? ps.semver.join(".") : null,
          outdated: semverLt(ps.semver, [2, 2, 0]),
        }
      : null,
    veilbreak: vb
      ? {
          bin: vb.bin,
          version: vb.banner,
          semver: vb.semver ? vb.semver.join(".") : null,
          outdated: semverLt(vb.semver, [2, 3, 0]),
        }
      : null,
    crushgrid: cg
      ? {
          bin: cg.bin,
          version: cg.banner,
          semver: cg.semver ? cg.semver.join(".") : null,
          outdated: false,
        }
      : null,
    outdated,
  };
}

function isTestOrAuditFile(rel) {
  const segs = rel.toLowerCase().split("/");
  for (let i = 0; i < segs.length - 1; i++) {
    if (TEST_DIRS.has(segs[i])) return true;
  }
  const fname = segs[segs.length - 1] || "";
  const stem = fname.split(".")[0] || "";
  if (AUDIT_SELF_STEMS.has(stem)) return true;
  return (
    fname.includes(".test.") ||
    fname.includes(".spec.") ||
    stem.endsWith("_test") ||
    stem.endsWith("_spec") ||
    stem.endsWith("-test") ||
    stem.endsWith("-spec")
  );
}

function stripHtmlComments(src) {
  return src.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
}

const REGEX_PREV_KEYWORDS = new Set([
  "return", "case", "throw", "typeof", "void", "delete",
  "in", "instanceof", "new", "else", "do", "of", "yield", "await",
]);

function regexCanFollowState(lastSig, curWord) {
  if (!lastSig) return true;
  if ("([{:;,=!?&|^~+-*%<>".includes(lastSig)) return true;
  if (/[A-Za-z_$]/.test(lastSig)) {
    return REGEX_PREV_KEYWORDS.has(curWord);
  }
  return false;
}

const CTRL_FLOW_KEYWORDS = new Set(["if", "for", "while", "with"]);

function stripJsComments(src) {
  const parts = [];
  let quote = "";
  let lastSig = "";
  let curWord = "";
  const parenCtrlStack = [];
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];
    if (quote) {
      parts.push(ch);
      if (ch === "\\" && i + 1 < src.length) {
        parts.push(src[++i]);
      } else if (ch === quote || (quote !== "`" && ch === "\n")) {
        lastSig = quote;
        curWord = "";
        quote = "";
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      parts.push(ch);
      continue;
    }
    if (ch === "/" && next === "/") {
      parts.push(" ");
      i += 2;
      while (i < src.length && src[i] !== "\n") i++;
      if (i < src.length) parts.push("\n");
      continue;
    }
    if (ch === "/" && next === "*") {
      parts.push(" ");
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") parts.push("\n");
        i++;
      }
      i++;
      continue;
    }
    if (ch === "/" && regexCanFollowState(lastSig, curWord)) {
      parts.push("/");
      i++;
      let inClass = false;
      while (i < src.length) {
        const rc = src[i];
        parts.push(rc);
        if (rc === "\\" && i + 1 < src.length) {
          parts.push(src[++i]);
          i++;
          continue;
        }
        if (rc === "[") inClass = true;
        else if (rc === "]") inClass = false;
        else if ((rc === "/" && !inClass) || rc === "\n") break;
        i++;
      }
      lastSig = ")";
      curWord = "";
      continue;
    }
    parts.push(ch);
    if (ch === "(") {
      parenCtrlStack.push(CTRL_FLOW_KEYWORDS.has(curWord));
      curWord = "";
      lastSig = "(";
    } else if (ch === ")") {
      const closedCtrl = parenCtrlStack.pop() || false;
      curWord = "";
      lastSig = closedCtrl ? ";" : ")";
    } else if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        if (!/[A-Za-z0-9_$]/.test(lastSig)) curWord = "";
        if (curWord.length < 24) curWord += ch;
      } else {
        curWord = "";
      }
      lastSig = ch;
    }
  }
  return parts.join("");
}

function fallbackStaticAudit(rootDir, strict) {
  const abs = path.resolve(rootDir);
  if (!fs.existsSync(abs)) {
    throw new Error(`Target path does not exist: ${rootDir}`);
  }
  const st = fs.statSync(abs);
  const baseRoot = st.isFile() ? path.dirname(abs) : abs;
  const rootIsSealed =
    path.basename(baseRoot).toLowerCase() === "sealed-deploy" &&
    !fs.existsSync(path.join(baseRoot, "index.html")) &&
    !fs.existsSync(path.join(baseRoot, "index.htm"));
  const inSealedDeploy = (rel) => rootIsSealed || rel.startsWith("sealed-deploy/");
  const isSecretName = (filePath) => {
    const base = path.basename(filePath).toLowerCase();
    return base.endsWith(".key") || base.endsWith(".vsweb");
  };
  let canonRoot = null;
  try { canonRoot = fs.realpathSync(baseRoot); } catch {}

  const findings = [];
  let filesScanned = 0;

  function inspectFile(full) {
    const rel = path.relative(baseRoot, full).replace(/\\/g, "/");
    const ext = path.extname(full).toLowerCase();
    if (isSecretName(full) && !inSealedDeploy(rel)) {
      findings.push({
        rule: "SEC_EXPOSED_SECRETS_IN_WEBROOT",
        severity: "error",
        file: rel,
        message: `Sensitive file ${rel} is exposed inside the webroot`,
      });
      return;
    }
    if (![".html", ".htm", ".js", ".mjs", ".cjs", ".ts", ".css"].includes(ext)) return;
    let raw;
    try {
      const fstat = fs.statSync(full);
      if (fstat.size > MAX_AUDIT_FILE_BYTES) {
        findings.push({
          rule: "AUDIT_UNINSPECTED_FILE",
          severity: "error",
          file: rel,
          message: `File size (${fstat.size} bytes) exceeds ${MAX_AUDIT_FILE_BYTES} byte audit limit`,
        });
        return;
      }
      raw = fs.readFileSync(full, "utf8");
    } catch (err) {
      findings.push({
        rule: "AUDIT_UNINSPECTED_FILE",
        severity: "error",
        file: rel,
        message: `Unable to read ${rel}: ${err.message}`,
      });
      return;
    }
    filesScanned++;

    const isHtml = ext === ".html" || ext === ".htm";
    const stripped = isHtml ? stripHtmlComments(raw) : ext === ".css" ? raw : stripJsComments(raw);
    const lower = stripped.toLowerCase();
    const relLower = rel.toLowerCase();

    if (!isTestOrAuditFile(rel)) {
      for (const pat of BLOCKING_GLOBAL_PATTERNS) {
        if (lower.includes(pat)) {
          findings.push({
            rule: "UX_BLOCKING_INTERSTITIAL",
            severity: "error",
            file: rel,
            message: `Blocking prompt matched '${pat}'`,
          });
        }
      }
      const isShield =
        relLower.includes("shield") ||
        relLower.includes("stage1") ||
        stripped.includes("buildStage1PolymorphicScript");
      if (isShield && !isHtml && lower.includes(SHIELD_CURSOR_PATTERN) && !lower.includes(BLOCKING_GLOBAL_PATTERNS[0]) && !lower.includes(BLOCKING_GLOBAL_PATTERNS[2])) {
        findings.push({
          rule: "UX_BLOCKING_INTERSTITIAL",
          severity: "error",
          file: rel,
          message: `Blocking prompt matched '${SHIELD_CURSOR_PATTERN}'`,
        });
      }
      if (isShield) {
        const bootD = ["id=", '"_vs_', 'boot"'].join("");
        const bootS = ["id=", "'_vs_", "boot'"].join("");
        if ((lower.includes(bootD) || lower.includes(bootS)) && lower.includes("loading...")) {
          findings.push({
            rule: "UX_BOOT_CARD_FLASH",
            severity: "warning",
            file: rel,
            message: "Visible boot loading card (_vs_boot) flashes on route navigation",
          });
        }
        if (/(?:^|[^.\w$])requireHumanKinematics\s*[:=]\s*true(?![\w$])/.test(stripped)) {
          findings.push({
            rule: "UX_DEFAULT_KINEMATICS_GATE",
            severity: "error",
            file: rel,
            message: "requireHumanKinematics defaults to true",
          });
        }
        if (DEV_BYPASS_RE.test(stripped)) {
          findings.push({
            rule: "SEC_DEV_BYPASS_IN_SHIELD",
            severity: "error",
            file: rel,
            message: "Dev/Playwright bypass token found in production shield",
          });
        }
        if (
          stripped.includes("signCapabilityCookie") &&
          stripped.includes("buildStage1PolymorphicScript") &&
          !stripped.includes("__Host-vs_s") &&
          !stripped.includes("vs_s=") &&
          !/routeKey\s*:\s*["']\*["']/.test(stripped)
        ) {
          findings.push({
            rule: "UX_MISSING_SESSION_CONTINUITY",
            severity: "warning",
            file: rel,
            message: "Missing cross-route session cookie for silent page switches",
          });
        }
      }
    }

    if (isHtml) {
      if (lower.includes("<html") || lower.includes("<!doctype")) {
        const hasViewport =
          /<meta\b[^>]*\s+name\s*=\s*(?:["']viewport["']|viewport(?=[\s/>]))[^>]*\s+content\s*=\s*(?:["'][^"']*width=device-width[^"']*["']|[^\s>]*width=device-width[^\s>]*)/i.test(stripped) ||
          /<meta\b[^>]*\s+content\s*=\s*(?:["'][^"']*width=device-width[^"']*["']|[^\s>]*width=device-width[^\s>]*)[^>]*\s+name\s*=\s*(?:["']viewport["']|viewport(?=[\s/>]))/i.test(stripped);
        if (!hasViewport) {
          findings.push({
            rule: "UX_MISSING_VIEWPORT",
            severity: "error",
            file: rel,
            message: "Missing responsive viewport meta tag",
          });
        }
      }
      if (
        !inSealedDeploy(rel) &&
        /\s+href\s*=\s*(?:"(?!https?:|mailto:|tel:|sms:|\/\/|#)[^"]+\.html?(?:[?#][^"]*)?"|'(?!https?:|mailto:|tel:|sms:|\/\/|#)[^']+\.html?(?:[?#][^']*)?'|(?!https?:|mailto:|tel:|sms:|\/\/|#|["'])[^\s>"']+\.html?(?:[?#][^\s>"']*)?(?=[\s/>]))/i.test(stripped)
      ) {
        findings.push({
          rule: "UX_CLEAN_ROUTES",
          severity: "error",
          file: rel,
          message: "Internal .html link found",
        });
      }
    }
  }

  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) {
        const rel = path.relative(baseRoot, full).replace(/\\/g, "/");
        if (canonRoot) {
          try {
            const target = fs.realpathSync(full);
            if (!target.startsWith(canonRoot + path.sep) && target !== canonRoot) {
              findings.push({
                rule: "SEC_SYMLINK_ESCAPE",
                severity: "error",
                file: rel,
                message: `Symlink ${rel} escapes site root`,
              });
            } else if (!inSealedDeploy(rel)) {
              const tRel = path.relative(canonRoot, target).replace(/\\/g, "/");
              if (
                isSecretName(full) ||
                isSecretName(target) ||
                tRel === "sealed-deploy" ||
                tRel.startsWith("sealed-deploy/")
              ) {
                findings.push({
                  rule: "SEC_EXPOSED_SECRETS_IN_WEBROOT",
                  severity: "error",
                  file: rel,
                  message: `Symlink ${rel} exposes sensitive files or sealed-deploy/ inside webroot`,
                });
              }
            }
          } catch {}
        }
        continue;
      }
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(full);
        continue;
      }
      if (ent.isFile()) inspectFile(full);
    }
  }

  if (st.isFile()) inspectFile(abs);
  else walk(abs);

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;
  return {
    ok: errorCount === 0 && (!strict || warningCount === 0),
    strict,
    engine: "js-fallback",
    skippedChecks: [...FALLBACK_SKIPPED_CHECKS],
    fallbackNotice: "Native `vibe-slayer audit-ux` binary not available; local asset and WCAG CSS contrast checks were skipped.",
    root: abs,
    files_scanned: filesScanned,
    error_count: errorCount,
    warning_count: warningCount,
    findings,
  };
}

function verifySetup({ dir, strict = false, forceFallback = false }) {
  const vs = findVibeSlayerBin();
  const useNative = !forceFallback && vs && vs.supportsAuditUx;
  let audit;
  if (useNative) {
    const argv = ["audit-ux", "--json", ...(strict ? ["--strict"] : []), "--", dir];
    try {
      const stdout = execFileSync(vs.bin, argv, {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer: 16 * 1024 * 1024,
      });
      audit = { engine: "vibe-slayer-native", ...JSON.parse(stdout) };
    } catch (err) {
      let parsed = null;
      if (err.code !== "ENOBUFS" && err.stdout && err.stdout.trim().startsWith("{")) {
        try { parsed = JSON.parse(err.stdout); } catch {}
      }
      if (parsed && typeof parsed === "object" && "ok" in parsed) {
        audit = { engine: "vibe-slayer-native", ...parsed };
      } else {
        throw new Error(`vibe-slayer audit-ux failed: ${err.stderr || err.message}`);
      }
    }
  } else {
    audit = fallbackStaticAudit(dir, strict);
  }
  return {
    ok: Boolean(audit.ok),
    tools: detectToolVersions(vs),
    audit,
  };
}

if (require.main === module) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      console.log("Usage: node verify-setup.js [--dir <path>] [--strict] [--json]");
      process.exit(0);
    }
    const res = verifySetup({ dir: args.dir, strict: args.strict });
    if (args.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`[verify-setup] ${res.ok ? "PASS" : "FAIL"} (engine=${res.audit.engine}, files=${res.audit.files_scanned}, errors=${res.audit.error_count}, warnings=${res.audit.warning_count})`);
      const fmtTool = (info) => {
        if (!info) return "missing";
        const ver = info.semver || info.version || "installed";
        return info.outdated ? `${ver} (outdated)` : ver;
      };
      const t = res.tools;
      console.log(`  Tools: vibe-slayer=${fmtTool(t.vibeSlayer)}, proxysnare=${fmtTool(t.proxysnare)}, veilbreak=${fmtTool(t.veilbreak)}, crushgrid=${fmtTool(t.crushgrid)}`);
      if (res.audit.fallbackNotice) {
        console.log(`  [NOTE] ${res.audit.fallbackNotice} (skipped: ${res.audit.skippedChecks.join(", ")})`);
      }
      for (const warn of t.outdated || []) {
        console.log(`  [OUTDATED] ${warn}`);
      }
      for (const f of res.audit.findings || []) {
        console.log(`  [${String(f.severity).toUpperCase()}] ${f.rule} (${f.file}): ${f.message}`);
      }
    }
    process.exitCode = res.ok ? 0 : 1;
  } catch (err) {
    console.error(`[verify-setup] ERROR: ${err.message}`);
    process.exitCode = 1;
  }
}

module.exports = { parseArgs, verifySetup, fallbackStaticAudit, findVibeSlayerBin, detectToolVersions };
