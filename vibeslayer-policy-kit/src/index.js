"use strict";

const crypto = require("node:crypto");
const http = require("node:http");

const VEILBREAK_VERIFIED_AT_SYM = Symbol("vibeslayer.veilbreakVerifiedAt");

const CONFIG = Object.freeze({
  VERSION: "2.9.1",
  DEFAULT_ENABLED: false,
  DEFAULT_LEASE_TTL_MS: 30_000,
  DEFAULT_REPLAY_WINDOW_MS: 30_000,
  DEFAULT_RATE_WINDOW_MS: 60_000,
  DEFAULT_MAX_BODY_BYTES: 1_048_576,
  DEFAULT_BODY_TIMEOUT_MS: 15_000,
  AES_ALGO: "aes-256-gcm",
  GCM_IV_BYTES: 12,
  GCM_TAG_BYTES: 16,
  MODES: new Set(["public-preview", "server-only", "client-sealed"]),
  ANTI_STEALTH_MODES: new Set(["off", "observe", "balanced", "strict"]),
  ANTI_STEALTH_THRESHOLDS: Object.freeze({ off: Infinity, observe: Infinity, balanced: 4, strict: 2 }),
  VEILBREAK_KEY_MIN_BYTES: 32,
  VEILBREAK_MAX_SKEW_SEC: 30,
  PARAM_TYPES: new Set(["int", "number", "string", "boolean", "enum"]),
});

function toUtf8KeyBuffer(key) {
  if (Buffer.isBuffer(key)) return key;
  if (key instanceof Uint8Array) return Buffer.from(key.buffer, key.byteOffset, key.byteLength);
  if (typeof key === "string") return Buffer.from(key, "utf8");
  return null;
}

/**
 * Verify a VeilBreak `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) upstream handoff MAC in constant time.
 *
 * Wire format: `v1.<ts_unix_sec>.<mac_hex>` where:
 * - `ts_unix_sec` is 1..16 ASCII digits within `maxSkewSec` (default 30s) of `nowSec`.
 * - `mac_hex` is 64 lowercase hex chars of
 *   `HMAC-SHA256(UTF8(key), UTF8("VB_VERIFIED_V1|" + ts + "|" + METHOD_UPPER + "|" + raw_path_without_query))`.
 * - `key` must be at least 32 UTF-8 bytes; fails closed (`false`) otherwise.
 */
function verifyVeilBreakHandoff(key, headerValue, method, urlPath, opts = {}) {
  const keyBuf = toUtf8KeyBuffer(key);
  if (!keyBuf || keyBuf.length < CONFIG.VEILBREAK_KEY_MIN_BYTES) return false;
  if (typeof headerValue !== "string" || typeof method !== "string" || method.length === 0) return false;
  if (typeof urlPath !== "string" || urlPath.length === 0) return false;

  const parts = headerValue.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return false;
  const tsStr = parts[1];
  const macHex = parts[2];
  if (!/^(?:0|[1-9][0-9]{0,15})$/.test(tsStr) || !/^[0-9a-f]{64}$/.test(macHex)) return false;

  const maxSkewSec = opts && opts.maxSkewSec !== undefined ? opts.maxSkewSec : CONFIG.VEILBREAK_MAX_SKEW_SEC;
  const nowSec = opts && opts.nowSec !== undefined ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (
    typeof maxSkewSec !== "number" || !Number.isInteger(maxSkewSec) || maxSkewSec < 0 ||
    typeof nowSec !== "number" || !Number.isInteger(nowSec) || nowSec < 0
  ) {
    return false;
  }

  const tsBig = BigInt(tsStr);
  const nowBig = BigInt(nowSec);
  const skew = tsBig >= nowBig ? tsBig - nowBig : nowBig - tsBig;
  if (skew > BigInt(maxSkewSec)) return false;

  const qIdx = urlPath.indexOf("?");
  const hIdx = urlPath.indexOf("#");
  let cut = urlPath.length;
  if (qIdx !== -1 && qIdx < cut) cut = qIdx;
  if (hIdx !== -1 && hIdx < cut) cut = hIdx;
  const rawPath = urlPath.slice(0, cut);
  if (rawPath.length === 0) return false;

  const msg = `VB_VERIFIED_V1|${tsStr}|${method.toUpperCase()}|${rawPath}`;
  const expected = crypto.createHmac("sha256", keyBuf).update(msg, "utf8").digest();
  const provided = Buffer.from(macHex, "hex");
  return provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
}

function normalizeAntiStealth(val = "off") {
  const s = String(val ?? "off").trim().toLowerCase();
  if (!CONFIG.ANTI_STEALTH_MODES.has(s)) {
    throw policyError("INVALID_POLICY", 500, `Unsupported antiStealth mode: ${val}`);
  }
  return s;
}

function osFamilyFromStr(val) {
  const s = String(val || "").toLowerCase();
  if (!s) return null;
  if (s.includes("android")) return "android";
  if (s.includes("iphone") || s.includes("ipad") || s.includes("ipod")) return "ios";
  if (s.includes("windows") || s.startsWith("win") || s.includes("win64") || s.includes("wow64")) return "win";
  if (s.includes("macintosh") || s.includes("mac os") || s.startsWith("mac") || s === "macos") return "mac";
  if (s.includes("linux") || s.includes("x11")) return "linux";
  return null;
}

function minScoreForAttestFlags(f) {
  let min = 0;
  if (f & 64) min += 4;
  if (f & 1) min += 2;
  if (f & 2) min += 2;
  if (f & 4) min += 2;
  if (f & 8) min += 2;
  if (f & 16) min += 2;
  if (f & 32) min += 1;
  return min;
}

function normalizeHeaderBag(headers) {
  const out = Object.create(null);
  if (!headers || typeof headers !== "object") return out;
  for (const [k, v] of Object.entries(headers)) {
    const low = String(k).toLowerCase();
    if (low === "x-veilbreak-verified" && Object.hasOwn(out, low)) {
      out[low] = Array.isArray(out[low]) ? [...out[low], v] : [out[low], v];
    } else {
      out[low] = v;
    }
  }
  return out;
}

/**
 * Build a client-side stealth attestation digest.
 * @deprecated Legacy standalone `antiStealth` heuristics are deprecated when fronted by
 * `veilbreak` + `X-VeilBreak-Verified` (`VB_VERIFIED_V1`); prefer `verifyVeilBreakHandoff`
 * or `veilbreakKey` in `verifyStealthRequest` / `definePolicy`.
 */
function buildStealthAttestation({
  mode = "off",
  actionName = "",
  origin = "",
  telemetry = {},
} = {}) {
  const m = normalizeAntiStealth(mode);
  if (m === "off") return null;
  if (m !== "observe" && (telemetry.webdriver || telemetry.cdpRuntimeEnable)) {
    throw policyError("AUTOMATION_DENIED", 403, "Automation or CDP Runtime.enable detected");
  }
  let s = 0;
  let f = 0;
  if (telemetry.webdriver || telemetry.cdpRuntimeEnable) { s += 4; f |= 64; }
  if ((telemetry.canvas2dUniqueColors ?? 1) > 1) { s += 2; f |= 1; }
  if ((telemetry.webglClearUniqueColors ?? 1) > 1) { s += 2; f |= 2; }
  if ((telemetry.silentAudioNonZeroSamples ?? 0) > 0) { s += 2; f |= 4; }
  if (telemetry.domRectSubpixelDrift) { s += 2; f |= 8; }
  if (telemetry.osFontLie) { s += 2; f |= 16; }
  if (telemetry.d3d11ExtMismatch) { s += 1; f |= 32; }
  const p = String(telemetry.platform || "");
  if (String(actionName).includes("|") || String(origin).includes("|") || p.includes("|")) {
    throw policyError("STEALTH_ATTEST_INVALID", 400, "Attestation fields cannot contain delimiter '|'");
  }
  if (s >= CONFIG.ANTI_STEALTH_THRESHOLDS[m]) {
    throw policyError("STEALTH_BROWSER_DENIED", 403, "Anti-detect / stealth browser anomaly detected");
  }
  const d = crypto
    .createHash("sha256")
    .update(`VS_ATTEST_V1|${actionName}|${origin}|${s}|${f}|${p}`, "utf8")
    .digest("hex");
  return { s, f, p, d };
}

/**
 * Verify request anti-stealth posture.
 *
 * When `veilbreakKey` (>= 32 UTF-8 bytes) is supplied, enforces the signed `X-VeilBreak-Verified`
 * (`VB_VERIFIED_V1`) upstream handoff header fail-closed (403 on missing/invalid MAC or skew > 30s)
 * and short-circuits legacy client heuristics on valid handoff.
 *
 * @note Standalone `antiStealth` header/attestation heuristics are legacy/deprecated when fronted by
 * `veilbreak` + `X-VeilBreak-Verified`; configure `veilbreakKey` for cryptographic origin gating.
 */
function verifyStealthRequest({
  mode = "off",
  headers = {},
  attest = null,
  actionName = "",
  origin = "",
  veilbreakKey = null,
  method = "POST",
  urlPath = "",
  nowSec,
  maxSkewSec,
} = {}) {
  const m = normalizeAntiStealth(mode);
  if ((veilbreakKey === null || veilbreakKey === undefined) && m === "off") {
    return { mode: m, riskScore: 0, signals: [], blocked: false };
  }
  const hdrs = normalizeHeaderBag(headers);
  if (veilbreakKey !== null && veilbreakKey !== undefined) {
    const vbKeyBuf = toUtf8KeyBuffer(veilbreakKey);
    if (!vbKeyBuf || vbKeyBuf.length < CONFIG.VEILBREAK_KEY_MIN_BYTES) {
      throw policyError("INVALID_POLICY", 500, "veilbreakKey must be at least 32 bytes");
    }
    const vbOk = verifyVeilBreakHandoff(vbKeyBuf, hdrs["x-veilbreak-verified"], method, urlPath, {
      nowSec,
      maxSkewSec,
    });
    if (!vbOk) {
      throw policyError("VEILBREAK_HANDOFF_DENIED", 403, "Missing or invalid X-VeilBreak-Verified handoff header");
    }
    return { mode: m, riskScore: 0, signals: ["VEILBREAK_VERIFIED"], blocked: false, veilbreakVerified: true };
  }
  const signals = [];
  let riskScore = 0;
  const ua = String(hdrs["user-agent"] || "");
  const chUa = String(hdrs["sec-ch-ua"] || "");
  const chPlat = String(hdrs["sec-ch-ua-platform"] || "");
  const fUa = osFamilyFromStr(ua);
  const fCh = osFamilyFromStr(chPlat);
  if (ua && chPlat) {
    if (fUa && fCh && fUa !== fCh) {
      signals.push("UA_CH_PLATFORM_MISMATCH");
      riskScore += 4;
      if (m !== "observe") {
        throw policyError("STEALTH_BROWSER_DENIED", 403, "HTTP User-Agent and Sec-CH-UA-Platform mismatch");
      }
    }
  }
  if (m === "strict" || m === "balanced" || m === "observe") {
    for (const hdr of [ua, chUa]) {
      const low = hdr.toLowerCase();
      for (const marker of ["headlesschrome", "playwright", "puppeteer", "phantomjs", "selenium", "webdriver"]) {
        if (low.includes(marker)) {
          signals.push("AUTOMATION_HEADER_MARKER");
          riskScore += 4;
          if (m === "strict" || m === "balanced") {
            throw policyError("AUTOMATION_DENIED", 403, "Headless or automation browser header blocked");
          }
          break;
        }
      }
    }
  }
  if (!attest) {
    if (m === "strict") {
      throw policyError("STEALTH_ATTEST_REQUIRED", 403, "Tier-4 anti-stealth attestation required");
    }
    return { mode: m, riskScore, signals, blocked: false };
  }
  if (
    typeof attest !== "object" ||
    !Number.isInteger(attest.s) || attest.s < 0 ||
    !Number.isInteger(attest.f) || attest.f < 0 || attest.f > 127 ||
    attest.s < minScoreForAttestFlags(attest.f) ||
    typeof attest.p !== "string" || attest.p.includes("|") ||
    String(actionName).includes("|") || String(origin).includes("|") ||
    typeof attest.d !== "string" || !/^[0-9a-f]{64}$/i.test(attest.d)
  ) {
    if (m === "observe") {
      signals.push("STEALTH_ATTEST_INVALID");
      return { mode: m, riskScore: riskScore + 4, signals, blocked: false };
    }
    throw policyError("STEALTH_ATTEST_INVALID", 403, "Malformed anti-stealth attestation payload");
  }
  riskScore += attest.s;
  if (attest.s >= CONFIG.ANTI_STEALTH_THRESHOLDS[m]) {
    throw policyError("STEALTH_BROWSER_DENIED", 403, "Stealth / anti-detect browser denied");
  }
  const expected = crypto
    .createHash("sha256")
    .update(`VS_ATTEST_V1|${actionName}|${origin}|${attest.s}|${attest.f}|${attest.p}`, "utf8")
    .digest();
  const provided = Buffer.from(attest.d, "hex");
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    if (m === "observe") {
      signals.push("STEALTH_ATTEST_DIGEST_MISMATCH");
      return { mode: m, riskScore: riskScore + 4, signals, blocked: false };
    }
    throw policyError("STEALTH_ATTEST_INVALID", 403, "Attestation digest verification failed");
  }
  const fJs = osFamilyFromStr(attest.p);
  if (m === "strict" && !fJs && (fUa === "win" || fUa === "mac" || fUa === "linux")) {
    throw policyError("STEALTH_BROWSER_DENIED", 403, "Desktop strict attestation requires recognized platform");
  }
  if (fJs) {
    if (fUa) {
      const uaOk = fUa === "android" ? (fJs === "android" || fJs === "linux") : fJs === fUa;
      if (!uaOk) {
        signals.push("PLATFORM_UA_MISMATCH");
        riskScore += 4;
        if (m !== "observe") {
          throw policyError("STEALTH_BROWSER_DENIED", 403, "Platform attestation contradicts User-Agent");
        }
      }
    }
    if (fCh) {
      const chOk = fCh === "android" ? (fJs === "android" || fJs === "linux") : fJs === fCh;
      if (!chOk) {
        signals.push("PLATFORM_CH_MISMATCH");
        riskScore += 4;
        if (m !== "observe") {
          throw policyError("STEALTH_BROWSER_DENIED", 403, "Platform attestation contradicts Sec-CH-UA-Platform");
        }
      }
    }
  }
  return { mode: m, riskScore, signals, blocked: false };
}

function policyError(code, status, message) {
  const err = new Error(`${code}: ${message}`);
  err.code = code;
  err.status = status;
  return err;
}

function normalizeParamRule(name, rule) {
  if (!rule || typeof rule !== "object" || Array.isArray(rule) || !CONFIG.PARAM_TYPES.has(rule.type)) {
    throw policyError("INVALID_POLICY", 500, `Unsupported param type for ${name}`);
  }
  const normalized = { type: rule.type };
  if (rule.optional !== undefined) {
    normalized.optional = Boolean(rule.optional);
  }
  if (rule.type === "int" || rule.type === "number") {
    if (rule.min !== undefined) {
      if (typeof rule.min !== "number" || !Number.isFinite(rule.min)) {
        throw policyError("INVALID_POLICY", 500, `Invalid min for ${name}`);
      }
      normalized.min = rule.min;
    }
    if (rule.max !== undefined) {
      if (typeof rule.max !== "number" || !Number.isFinite(rule.max)) {
        throw policyError("INVALID_POLICY", 500, `Invalid max for ${name}`);
      }
      normalized.max = rule.max;
    }
    if (normalized.min !== undefined && normalized.max !== undefined && normalized.min > normalized.max) {
      throw policyError("INVALID_POLICY", 500, `Invalid min/max for ${name}`);
    }
  }
  if (rule.type === "string") {
    if (rule.minLength !== undefined) {
      if (!Number.isInteger(rule.minLength) || rule.minLength < 0) {
        throw policyError("INVALID_POLICY", 500, `Invalid minLength for ${name}`);
      }
      normalized.minLength = rule.minLength;
    }
    if (rule.maxLength !== undefined) {
      if (!Number.isInteger(rule.maxLength) || rule.maxLength < 0) {
        throw policyError("INVALID_POLICY", 500, `Invalid maxLength for ${name}`);
      }
      normalized.maxLength = rule.maxLength;
    }
    if (normalized.minLength !== undefined && normalized.maxLength !== undefined && normalized.minLength > normalized.maxLength) {
      throw policyError("INVALID_POLICY", 500, `Invalid minLength/maxLength for ${name}`);
    }
    if (rule.pattern !== undefined) {
      if (!(rule.pattern instanceof RegExp)) {
        throw policyError("INVALID_POLICY", 500, `Pattern for ${name} must be a RegExp`);
      }
      if (rule.pattern.global || rule.pattern.sticky) {
        throw policyError("INVALID_POLICY", 500, `Pattern for ${name} must not use stateful /g or /y flags`);
      }
      normalized.pattern = rule.pattern;
    }
  }
  if (rule.type === "enum") {
    if (!Array.isArray(rule.values) || rule.values.length === 0) {
      throw policyError("INVALID_POLICY", 500, `Enum ${name} requires non-empty values`);
    }
    normalized.values = Object.freeze([...rule.values]);
  }
  return Object.freeze(normalized);
}

function definePolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw policyError("INVALID_POLICY", 500, "Policy configuration object required");
  }
  const secret = Buffer.isBuffer(raw.signingSecret)
    ? Buffer.from(raw.signingSecret)
    : typeof raw.signingSecret === "string"
      ? Buffer.from(raw.signingSecret, "utf8")
      : null;
  if (!secret || secret.length < 32) {
    throw policyError("INVALID_POLICY", 500, "signingSecret must be at least 32 bytes");
  }
  if (!raw.actions || typeof raw.actions !== "object" || Array.isArray(raw.actions) || Object.keys(raw.actions).length === 0) {
    throw policyError("INVALID_POLICY", 500, "At least one action definition required");
  }
  const defaultLeaseTtlMs = raw.defaultLeaseTtlMs ?? CONFIG.DEFAULT_LEASE_TTL_MS;
  if (typeof defaultLeaseTtlMs !== "number" || !Number.isFinite(defaultLeaseTtlMs) || defaultLeaseTtlMs <= 0) {
    throw policyError("INVALID_POLICY", 500, "defaultLeaseTtlMs must be a positive finite number");
  }
  const maxBodyBytes = raw.maxBodyBytes ?? CONFIG.DEFAULT_MAX_BODY_BYTES;
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0) {
    throw policyError("INVALID_POLICY", 500, "maxBodyBytes must be a positive integer");
  }
  const bodyTimeoutMs = raw.bodyTimeoutMs ?? CONFIG.DEFAULT_BODY_TIMEOUT_MS;
  if (
    typeof bodyTimeoutMs !== "number" ||
    !Number.isFinite(bodyTimeoutMs) ||
    bodyTimeoutMs <= 0 ||
    bodyTimeoutMs > 2_147_483_647
  ) {
    throw policyError("INVALID_POLICY", 500, "bodyTimeoutMs must be a positive finite number <= 2147483647");
  }

  let veilbreakKey = null;
  if (raw.veilbreakKey !== undefined && raw.veilbreakKey !== null) {
    const vbBuf = toUtf8KeyBuffer(raw.veilbreakKey);
    if (!vbBuf || vbBuf.length < CONFIG.VEILBREAK_KEY_MIN_BYTES) {
      throw policyError("INVALID_POLICY", 500, "veilbreakKey must be at least 32 bytes");
    }
    veilbreakKey = Buffer.from(vbBuf);
  }
  const defaultAntiStealth = normalizeAntiStealth(raw.antiStealth ?? "off");
  const actions = Object.create(null);
  for (const [actionName, spec] of Object.entries(raw.actions)) {
    if (!spec || typeof spec !== "object" || !CONFIG.MODES.has(spec.mode)) {
      throw policyError("INVALID_POLICY", 500, `Unsupported action mode for ${actionName}`);
    }
    if (typeof spec.handler !== "function") {
      throw policyError("INVALID_POLICY", 500, `Action ${actionName} requires handler`);
    }
    const rawParams = spec.params || {};
    if (typeof rawParams !== "object" || Array.isArray(rawParams)) {
      throw policyError("INVALID_POLICY", 500, `Action ${actionName} params must be an object`);
    }
    const paramsMap = Object.create(null);
    for (const [paramName, rule] of Object.entries(rawParams)) {
      paramsMap[paramName] = normalizeParamRule(paramName, rule);
    }
    const replayWindowMs = spec.replayWindowMs ?? CONFIG.DEFAULT_REPLAY_WINDOW_MS;
    if (typeof replayWindowMs !== "number" || !Number.isFinite(replayWindowMs) || replayWindowMs < 0) {
      throw policyError("INVALID_POLICY", 500, `Invalid replayWindowMs for ${actionName}`);
    }
    const maxUses = spec.maxUses ?? (spec.mode === "public-preview" ? Infinity : 1);
    if (maxUses !== Infinity && (!Number.isInteger(maxUses) || maxUses < 1)) {
      throw policyError("INVALID_POLICY", 500, `Invalid maxUses for ${actionName}`);
    }
    let rateLimit = null;
    if (spec.rateLimit) {
      const rlMax = spec.rateLimit.max;
      const rlWin = spec.rateLimit.windowMs ?? CONFIG.DEFAULT_RATE_WINDOW_MS;
      if (!Number.isInteger(rlMax) || rlMax < 1 || typeof rlWin !== "number" || !Number.isFinite(rlWin) || rlWin <= 0) {
        throw policyError("INVALID_POLICY", 500, `Invalid rateLimit for ${actionName}`);
      }
      rateLimit = Object.freeze({ max: rlMax, windowMs: rlWin });
    }
    actions[actionName] = Object.freeze({
      name: actionName,
      mode: spec.mode,
      antiStealth: normalizeAntiStealth(spec.antiStealth ?? defaultAntiStealth),
      params: Object.freeze(paramsMap),
      requiredScopes: Object.freeze([...(spec.requiredScopes || [])]),
      allowedOrigins: Object.freeze([...(spec.allowedOrigins || [])]),
      replayWindowMs,
      maxUses,
      rateLimit,
      redactFields: Object.freeze([...(spec.redactFields || [])]),
      handler: spec.handler,
    });
  }

  return Object.freeze({
    version: raw.version || CONFIG.VERSION,
    enabled: Boolean(raw.enabled ?? CONFIG.DEFAULT_ENABLED),
    antiStealth: normalizeAntiStealth(raw.antiStealth ?? "off"),
    signingSecret: secret,
    veilbreakKey,
    defaultLeaseTtlMs,
    maxBodyBytes,
    bodyTimeoutMs,
    onDecision: typeof raw.onDecision === "function" ? raw.onDecision : null,
    actions: Object.freeze(actions),
  });
}

function validateActionParams(paramRules, candidate) {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    throw policyError("BAD_PARAMS", 400, "Action params must be a JSON object");
  }
  for (const key of Object.keys(candidate)) {
    if (!Object.hasOwn(paramRules, key)) {
      throw policyError("UNKNOWN_PARAM", 400, `Unexpected parameter: ${key}`);
    }
  }

  const out = Object.create(null);
  for (const [name, rule] of Object.entries(paramRules)) {
    const val = Object.hasOwn(candidate, name) ? candidate[name] : undefined;
    if (val === undefined) {
      if (rule.optional) continue;
      throw policyError("MISSING_PARAM", 400, `Missing parameter: ${name}`);
    }
    if (rule.type === "int") {
      if (!Number.isInteger(val)) {
        throw policyError("BAD_PARAM_TYPE", 400, `${name} must be an integer`);
      }
      if ((rule.min !== undefined && val < rule.min) || (rule.max !== undefined && val > rule.max)) {
        throw policyError("PARAM_OUT_OF_RANGE", 400, `${name} outside [${rule.min}, ${rule.max}]`);
      }
    } else if (rule.type === "number") {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        throw policyError("BAD_PARAM_TYPE", 400, `${name} must be a finite number`);
      }
      if ((rule.min !== undefined && val < rule.min) || (rule.max !== undefined && val > rule.max)) {
        throw policyError("PARAM_OUT_OF_RANGE", 400, `${name} outside [${rule.min}, ${rule.max}]`);
      }
    } else if (rule.type === "string") {
      if (typeof val !== "string") {
        throw policyError("BAD_PARAM_TYPE", 400, `${name} must be a string`);
      }
      if (
        (rule.minLength !== undefined && val.length < rule.minLength) ||
        (rule.maxLength !== undefined && val.length > rule.maxLength)
      ) {
        throw policyError("PARAM_OUT_OF_RANGE", 400, `${name} length out of bounds`);
      }
      if (rule.pattern) {
        if (rule.pattern.global || rule.pattern.sticky) rule.pattern.lastIndex = 0;
        if (!rule.pattern.test(val)) {
          throw policyError("PARAM_PATTERN_MISMATCH", 400, `${name} failed pattern check`);
        }
      }
    } else if (rule.type === "boolean") {
      if (typeof val !== "boolean") {
        throw policyError("BAD_PARAM_TYPE", 400, `${name} must be boolean`);
      }
    } else if (rule.type === "enum") {
      if (!rule.values.includes(val)) {
        throw policyError("PARAM_OUT_OF_RANGE", 400, `${name} not in allowed enum`);
      }
    }
    out[name] = val;
  }
  return { ...out };
}

function signPayload(secret, payloadObj) {
  const body = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const mac = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${mac}`;
}

function verifySignedToken(secret, token) {
  if (typeof token !== "string" || !token.includes(".")) {
    throw policyError("MISSING_LEASE", 401, "Signed lease token required");
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw policyError("BAD_SIGNATURE", 401, "Malformed lease token");
  }
  const [body, sig] = parts;
  const expected = crypto.createHmac("sha256", secret).update(body).digest();
  let provided;
  try {
    provided = Buffer.from(sig, "base64url");
  } catch {
    throw policyError("BAD_SIGNATURE", 401, "Malformed lease signature");
  }
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    throw policyError("BAD_SIGNATURE", 401, "Lease signature mismatch");
  }
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    throw policyError("BAD_LEASE_PAYLOAD", 401, "Malformed lease JSON");
  }
}

function sealAssetAes256Gcm(plainBytes, keyBytes, aadText = "") {
  const plain = Buffer.isBuffer(plainBytes) ? plainBytes : Buffer.from(plainBytes);
  const key = Buffer.isBuffer(keyBytes) ? keyBytes : Buffer.from(keyBytes);
  if (key.length !== 32) {
    throw policyError("BAD_KEY", 500, "AES-256-GCM requires a 32-byte key");
  }
  const iv = crypto.randomBytes(CONFIG.GCM_IV_BYTES);
  const cipher = crypto.createCipheriv(CONFIG.AES_ALGO, key, iv, {
    authTagLength: CONFIG.GCM_TAG_BYTES,
  });
  if (aadText) cipher.setAAD(Buffer.from(aadText, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, tag, ciphertext, aad: aadText };
}

const SEALED_KEY_EXCHANGE_V1 = "ecdh-p256-hkdf-sha256-v1";
const SEALED_HKDF_INFO_PREFIX = Buffer.from("VS_PK_SEALED_V1|", "utf8");
const SEALED_HKDF_MAX_INFO_BYTES = 1024;
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

function isValidP256UncompressedPoint(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 65 || buf[0] !== 0x04) return false;
  const x = BigInt(`0x${buf.subarray(1, 33).toString("hex")}`);
  const y = BigInt(`0x${buf.subarray(33, 65).toString("hex")}`);
  if (x >= P256_P || y >= P256_P) return false;
  const lhs = (y * y) % P256_P;
  const x2 = (x * x) % P256_P;
  const x3 = (x2 * x) % P256_P;
  const ax = (P256_A * x) % P256_P;
  const rhs = (x3 + ax + P256_B) % P256_P;
  return lhs === rhs;
}

function decodeCanonicalBase64Url(raw, expectedBytes, code, fieldLabel) {
  if (typeof raw !== "string") {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64url string`);
  }
  if (raw.length % 4 === 1 || !/^[A-Za-z0-9_-]*$/.test(raw)) {
    throw policyError(code, 400, `${fieldLabel} contains invalid base64url characters`);
  }
  const buf = Buffer.from(raw, "base64url");
  if (buf.toString("base64url") !== raw) {
    throw policyError(code, 400, `${fieldLabel} must use canonical base64url encoding`);
  }
  if (expectedBytes !== null && buf.length !== expectedBytes) {
    throw policyError(code, 400, `${fieldLabel} must decode to exactly ${expectedBytes} bytes`);
  }
  return buf;
}

function parseP256PubKey(rawB64, code = "INVALID_CLIENT_PUBKEY", fieldLabel = "clientPubKeyB64") {
  if (typeof rawB64 !== "string") {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64/base64url-encoded 65-byte P-256 public key`);
  }
  let buf;
  if (/^[A-Za-z0-9_-]{87}$/.test(rawB64)) {
    buf = Buffer.from(rawB64, "base64url");
    if (buf.length !== 65 || buf.toString("base64url") !== rawB64) {
      throw policyError(code, 400, `${fieldLabel} must use canonical base64url encoding`);
    }
  } else if (/^[A-Za-z0-9+/]{87}=?$/.test(rawB64)) {
    const padded = rawB64.length === 87 ? `${rawB64}=` : rawB64;
    buf = Buffer.from(padded, "base64");
    const canon = buf.toString("base64");
    if (buf.length !== 65 || (canon !== padded && canon.replace(/=+$/, "") !== rawB64)) {
      throw policyError(code, 400, `${fieldLabel} must use canonical base64 encoding`);
    }
  } else {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64/base64url-encoded 65-byte P-256 public key`);
  }
  if (!isValidP256UncompressedPoint(buf)) {
    throw policyError(code, 400, `${fieldLabel} must be a valid uncompressed NIST P-256 point`);
  }
  return buf;
}

function buildClientSealedAad(version, actionName, jti, originHeader) {
  return `v=${encodeURIComponent(String(version || ""))}`
    + `;act=${encodeURIComponent(String(actionName || ""))}`
    + `;jti=${encodeURIComponent(String(jti || ""))}`
    + `;org=${encodeURIComponent(String(originHeader || ""))}`;
}

function parseClientSealedAad(aad) {
  if (typeof aad !== "string" || aad.length === 0) return null;
  const parts = aad.split(";");
  if (parts.length !== 4) return null;
  const keys = ["v", "act", "jti", "org"];
  const out = {};
  for (let i = 0; i < 4; i++) {
    const prefix = `${keys[i]}=`;
    if (!parts[i].startsWith(prefix)) return null;
    try {
      out[keys[i]] = decodeURIComponent(parts[i].slice(prefix.length));
    } catch {
      return null;
    }
  }
  return out;
}

function extractLeaseJtiUnverified(leaseToken) {
  if (typeof leaseToken !== "string") return null;
  const dot = leaseToken.indexOf(".");
  if (dot <= 0) return null;
  try {
    const claims = JSON.parse(Buffer.from(leaseToken.slice(0, dot), "base64url").toString("utf8"));
    return typeof claims?.jti === "string" && claims.jti.length > 0 ? claims.jti : null;
  } catch {
    return null;
  }
}

function buildClientSealedHkdfInfo(aad, clientPubBuf, serverPubBuf) {
  const aadBuf = Buffer.from(String(aad || ""), "utf8");
  const totalLen = SEALED_HKDF_INFO_PREFIX.length + 4 + aadBuf.length + 65 + 65;
  if (totalLen > SEALED_HKDF_MAX_INFO_BYTES) {
    throw policyError(
      "INVALID_SEALED_ENVELOPE",
      400,
      `client-sealed HKDF info (${totalLen} bytes) exceeds interoperable ${SEALED_HKDF_MAX_INFO_BYTES}-byte limit`
    );
  }
  const out = Buffer.allocUnsafe(totalLen);
  let off = 0;
  SEALED_HKDF_INFO_PREFIX.copy(out, off);
  off += SEALED_HKDF_INFO_PREFIX.length;
  out.writeUInt32BE(aadBuf.length, off);
  off += 4;
  aadBuf.copy(out, off);
  off += aadBuf.length;
  clientPubBuf.copy(out, off);
  off += 65;
  serverPubBuf.copy(out, off);
  return out;
}

function validateSealedEnvelopeCore(envelope, expectedAad) {
  if (!envelope || typeof envelope !== "object") {
    throw policyError("INVALID_SEALED_ENVELOPE", 400, "Malformed client-sealed response envelope");
  }
  if (envelope.keyExchange !== SEALED_KEY_EXCHANGE_V1) {
    throw policyError("UNSUPPORTED_KEY_EXCHANGE", 400, "Unsupported client-sealed keyExchange algorithm");
  }
  if (typeof envelope.aad !== "string" || envelope.aad.length === 0) {
    throw policyError("INVALID_SEALED_ENVELOPE", 400, "Missing AAD in client-sealed envelope");
  }
  if (expectedAad !== undefined && envelope.aad !== expectedAad) {
    throw policyError("AAD_MISMATCH", 400, "Client-sealed envelope AAD does not match expected value");
  }
  const serverPubBuf = parseP256PubKey(envelope.serverPubKeyB64, "INVALID_SEALED_ENVELOPE", "serverPubKeyB64");
  const saltBuf = decodeCanonicalBase64Url(envelope.hkdfSalt, 32, "INVALID_SEALED_ENVELOPE", "hkdfSalt");
  const ivBuf = decodeCanonicalBase64Url(envelope.iv, 12, "INVALID_SEALED_ENVELOPE", "iv");
  const tagBuf = decodeCanonicalBase64Url(envelope.tag, 16, "INVALID_SEALED_ENVELOPE", "tag");
  const ctBuf = decodeCanonicalBase64Url(envelope.ciphertext, null, "INVALID_SEALED_ENVELOPE", "ciphertext");
  return { serverPubBuf, saltBuf, ivBuf, tagBuf, ctBuf };
}

function unsealClientSealedEnvelope(envelope, clientEcdh, expectedAad) {
  const { serverPubBuf, saltBuf, ivBuf, tagBuf, ctBuf } = validateSealedEnvelopeCore(envelope, expectedAad);
  if (!clientEcdh || typeof clientEcdh.computeSecret !== "function" || typeof clientEcdh.getPublicKey !== "function") {
    throw policyError("INVALID_CLIENT_ECDH", 400, "Expected an active Node crypto.ECDH('prime256v1') instance");
  }
  let clientPubBuf;
  try {
    const rawPub = clientEcdh.getPublicKey();
    clientPubBuf = Buffer.isBuffer(rawPub) ? rawPub : Buffer.from(rawPub);
  } catch {
    throw policyError("INVALID_CLIENT_ECDH", 400, "Client ECDH keypair is not initialized");
  }
  if (!isValidP256UncompressedPoint(clientPubBuf)) {
    throw policyError("INVALID_CLIENT_ECDH", 400, "Client ECDH key must be an uncompressed NIST P-256 point");
  }
  let sharedSecret;
  let keyBuf;
  try {
    try {
      sharedSecret = clientEcdh.computeSecret(serverPubBuf);
    } catch {
      throw policyError("INVALID_SEALED_ENVELOPE", 400, "Failed P-256 ECDH key agreement with serverPubKeyB64");
    }
    const infoBuf = buildClientSealedHkdfInfo(envelope.aad, clientPubBuf, serverPubBuf);
    keyBuf = Buffer.from(crypto.hkdfSync("sha256", sharedSecret, saltBuf, infoBuf, 32));
    return unsealAssetAes256Gcm({ iv: ivBuf, tag: tagBuf, ciphertext: ctBuf }, keyBuf, envelope.aad);
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (keyBuf) keyBuf.fill(0);
  }
}

async function unsealClientSealedEnvelopeWebCrypto(envelope, clientKeyPair, expectedAad, subtleImpl = globalThis.crypto?.subtle) {
  const { unsealClientSealedEnvelopeWebCrypto: browserUnseal } = await import("./browser.mjs");
  const plain = await browserUnseal(envelope, clientKeyPair, expectedAad, subtleImpl);
  return Buffer.from(plain.buffer, plain.byteOffset, plain.byteLength);
}

function unsealAssetAes256Gcm(envelope, keyBytes, expectedAadText = "") {
  if (!envelope || typeof envelope !== "object") {
    throw policyError("BAD_ENVELOPE", 400, "Missing AES-256-GCM envelope");
  }
  const key = Buffer.isBuffer(keyBytes) ? keyBytes : Buffer.from(keyBytes);
  if (key.length !== 32) {
    throw policyError("BAD_KEY", 400, "AES-256-GCM requires a 32-byte key");
  }
  const toEnvBuf = (v) =>
    Buffer.isBuffer(v)
      ? v
      : v instanceof Uint8Array
        ? Buffer.from(v.buffer, v.byteOffset, v.byteLength)
        : Buffer.from(String(v || ""), "base64url");
  const iv = toEnvBuf(envelope.iv);
  const tag = toEnvBuf(envelope.tag);
  if (iv.length !== CONFIG.GCM_IV_BYTES) {
    throw policyError("BAD_IV", 400, `AES-256-GCM requires a ${CONFIG.GCM_IV_BYTES}-byte IV`);
  }
  if (tag.length !== CONFIG.GCM_TAG_BYTES) {
    throw policyError("BAD_TAG", 400, `AES-256-GCM requires a ${CONFIG.GCM_TAG_BYTES}-byte auth tag`);
  }
  const ciphertext = toEnvBuf(envelope.ciphertext);
  const decipher = crypto.createDecipheriv(CONFIG.AES_ALGO, key, iv, {
    authTagLength: CONFIG.GCM_TAG_BYTES,
  });
  if (expectedAadText) decipher.setAAD(Buffer.from(expectedAadText, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function extractBoundsFromGlb(glbBytes) {
  const buf = Buffer.isBuffer(glbBytes) ? glbBytes : Buffer.from(glbBytes);
  if (buf.length < 20 || buf.subarray(0, 4).toString("ascii") !== "glTF") {
    throw policyError("INVALID_GLB", 400, "Input is not a glTF v2 binary");
  }
  const version = buf.readUInt32LE(4);
  const totalLen = buf.readUInt32LE(8);
  const jsonLen = buf.readUInt32LE(12);
  const chunkType = buf.readUInt32LE(16);
  if (version !== 2 || totalLen < 20 || totalLen > buf.length || chunkType !== 0x4e4f534a || 20 + jsonLen > totalLen) {
    throw policyError("INVALID_GLB", 400, "Malformed glTF v2 binary header or JSON chunk bounds");
  }
  let meta;
  try {
    meta = JSON.parse(buf.subarray(20, 20 + jsonLen).toString("utf8"));
  } catch {
    throw policyError("INVALID_GLB", 400, "Malformed JSON chunk in glTF binary");
  }
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
    throw policyError("INVALID_GLB", 400, "Invalid glTF metadata object");
  }
  const accessors = Array.isArray(meta.accessors) ? meta.accessors : [];
  const positionIndices = [];
  for (const mesh of Array.isArray(meta.meshes) ? meta.meshes : []) {
    for (const prim of Array.isArray(mesh?.primitives) ? mesh.primitives : []) {
      const idx = prim?.attributes?.POSITION;
      if (Number.isInteger(idx) && idx >= 0 && idx < accessors.length) {
        positionIndices.push(idx);
      }
    }
  }
  const ordered = positionIndices.length > 0
    ? [...positionIndices.map((i) => accessors[i]), ...accessors]
    : accessors;
  for (const acc of ordered) {
    if (
      acc &&
      acc.type === "VEC3" &&
      Array.isArray(acc.min) &&
      Array.isArray(acc.max) &&
      acc.min.length === 3 &&
      acc.max.length === 3 &&
      acc.min.every((v) => typeof v === "number" && Number.isFinite(v)) &&
      acc.max.every((v) => typeof v === "number" && Number.isFinite(v))
    ) {
      const scale = acc.componentType === 5122 && acc.normalized ? 1 / 32767 : 1;
      return {
        min: acc.min.map((v) => Number((v * scale).toFixed(4))),
        max: acc.max.map((v) => Number((v * scale).toFixed(4))),
      };
    }
  }
  return { min: [-0.5, -0.5, -0.5], max: [0.5, 0.5, 0.5] };
}

// Coarse preview geometry: right-handed glTF 2.0 (+Y up, +Z forward, -X..+X), 8 box corners, 12 triangles.
function buildBoundingBoxPreviewGlb(sourceGlbBytes, opts = {}) {
  const { min, max } = extractBoundsFromGlb(sourceGlbBytes);
  const [x0, y0, z0] = min;
  const [x1, y1, z1] = max;
  const positions = new Float32Array([
    x0, y0, z0, x1, y0, z0, x1, y1, z0, x0, y1, z0,
    x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1,
  ]);
  const indices = new Uint16Array([
    0, 2, 1, 0, 3, 2, 4, 5, 6, 4, 6, 7,
    0, 1, 5, 0, 5, 4, 2, 3, 7, 2, 7, 6,
    1, 2, 6, 1, 6, 5, 3, 0, 4, 3, 4, 7,
  ]);

  const posBuf = Buffer.from(positions.buffer);
  const idxBuf = Buffer.from(indices.buffer);
  let binChunk = Buffer.concat([posBuf, idxBuf]);
  if (binChunk.length % 4 !== 0) {
    binChunk = Buffer.concat([binChunk, Buffer.alloc(4 - (binChunk.length % 4))]);
  }

  const gltfJson = {
    asset: {
      version: "2.0",
      generator: opts.generator || `vibeslayer-policy-kit/${CONFIG.VERSION}`,
    },
    scene: 0,
    scenes: [{ nodes: [0] }],
    nodes: [{ name: opts.nodeName || "Releasable_Preview_Proxy", mesh: 0 }],
    meshes: [{ primitives: [{ attributes: { POSITION: 0 }, indices: 1, mode: 4 }] }],
    buffers: [{ byteLength: binChunk.length }],
    bufferViews: [
      { buffer: 0, byteOffset: 0, byteLength: posBuf.length, target: 34962 },
      { buffer: 0, byteOffset: posBuf.length, byteLength: idxBuf.length, target: 34963 },
    ],
    accessors: [
      {
        bufferView: 0,
        componentType: 5126,
        count: 8,
        type: "VEC3",
        min: [x0, y0, z0],
        max: [x1, y1, z1],
      },
      { bufferView: 1, componentType: 5123, count: indices.length, type: "SCALAR" },
    ],
  };

  let jsonChunk = Buffer.from(JSON.stringify(gltfJson), "utf8");
  if (jsonChunk.length % 4 !== 0) {
    jsonChunk = Buffer.concat([jsonChunk, Buffer.alloc(4 - (jsonChunk.length % 4), 0x20)]);
  }

  const totalLen = 12 + 8 + jsonChunk.length + 8 + binChunk.length;
  const header = Buffer.alloc(12);
  header.write("glTF", 0, "ascii");
  header.writeUInt32LE(2, 4);
  header.writeUInt32LE(totalLen, 8);

  const jsonHdr = Buffer.alloc(8);
  jsonHdr.writeUInt32LE(jsonChunk.length, 0);
  jsonHdr.writeUInt32LE(0x4e4f534a, 4);

  const binHdr = Buffer.alloc(8);
  binHdr.writeUInt32LE(binChunk.length, 0);
  binHdr.writeUInt32LE(0x004e4942, 4);

  return Buffer.concat([header, jsonHdr, jsonChunk, binHdr, binChunk]);
}

function redactResult(value, redactFields) {
  if (!redactFields || redactFields.length === 0 || !value || typeof value !== "object") {
    return value;
  }
  const fieldSet = new Set(redactFields);
  const ancestors = new Set();
  function walk(node) {
    if (
      !node ||
      typeof node !== "object" ||
      Buffer.isBuffer(node) ||
      ArrayBuffer.isView(node) ||
      node instanceof Date ||
      typeof node.toJSON === "function"
    ) {
      return node;
    }
    if (ancestors.has(node)) return "[Circular]";
    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        const arr = [];
        for (const item of node) {
          arr.push(walk(item));
        }
        return arr;
      }
      const clone = {};
      for (const [k, v] of Object.entries(node)) {
        if (!fieldSet.has(k)) {
          clone[k] = walk(v);
        }
      }
      return clone;
    } finally {
      ancestors.delete(node);
    }
  }
  return walk(value);
}

function createGateway(policy) {
  const gatewaySecret = Buffer.from(policy.signingSecret);
  const gatewayVeilbreakKey = policy.veilbreakKey ? Buffer.from(policy.veilbreakKey) : null;
  const leaseUses = new Map();
  const rateBuckets = new Map();
  let server = null;
  let baseUrl = null;

  const MAX_MAP_ENTRIES = 50_000;
  let reqCounter = 0;
  let lastPruneMs = 0;

  function pruneMaps(now) {
    reqCounter += 1;
    // Time-gated pruning eliminates per-request O(50k) scans when saturated (Loop 3 LOW-6)
    const periodic = (reqCounter & 255) === 0 && now - lastPruneMs >= 1_000;
    const saturatedDue = (leaseUses.size >= MAX_MAP_ENTRIES || rateBuckets.size >= MAX_MAP_ENTRIES) && now - lastPruneMs >= 5_000;
    if (!periodic && !saturatedDue) {
      return;
    }
    lastPruneMs = now;
    for (const [jti, entry] of leaseUses.entries()) {
      if (entry.exp <= now) leaseUses.delete(jti);
    }
    for (const [bucketKey, entry] of rateBuckets.entries()) {
      if (entry.resetAt <= now) rateBuckets.delete(bucketKey);
    }
  }

  function corsHeadersFor(action, reqOrigin) {
    if (!action || !reqOrigin || action.allowedOrigins.length === 0) return {};
    if (action.allowedOrigins.includes(reqOrigin)) {
      return { "access-control-allow-origin": reqOrigin, vary: "Origin" };
    }
    return {};
  }

  function checkOrigin(action, originHeader) {
    if (action.allowedOrigins.length === 0) return;
    if (!originHeader || !action.allowedOrigins.includes(originHeader)) {
      throw policyError("ORIGIN_DENIED", 403, "Origin is not permitted for this action");
    }
  }

  function checkRate(action, subjectKey, now) {
    if (!action.rateLimit) return;
    const key = `${action.name}:${subjectKey}`;
    let bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && rateBuckets.size >= MAX_MAP_ENTRIES) {
        throw policyError("RATE_LIMITER_SATURATED", 503, "Rate limiter capacity reached");
      }
      bucket = { count: 0, resetAt: now + action.rateLimit.windowMs };
      rateBuckets.set(key, bucket);
    }
    if (bucket.count >= action.rateLimit.max) {
      throw policyError("RATE_LIMITED", 429, `Rate limit exceeded for ${action.name}`);
    }
    bucket.count += 1;
  }

  function validateLeaseForAction(action, token, originHeader, now) {
    const claims = verifySignedToken(gatewaySecret, token);
    if (!claims || typeof claims !== "object" || Array.isArray(claims)) {
      throw policyError("BAD_LEASE_PAYLOAD", 401, "Malformed lease claims");
    }
    if (typeof claims.jti !== "string" || claims.jti.length === 0) {
      throw policyError("BAD_LEASE_PAYLOAD", 401, "Lease missing jti");
    }
    if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
      throw policyError("BAD_LEASE_PAYLOAD", 401, "Lease missing valid exp");
    }
    if (claims.exp <= now) {
      throw policyError("LEASE_EXPIRED", 401, "Lease has expired");
    }
    if (claims.act && claims.act !== action.name) {
      throw policyError("ACTION_MISMATCH", 403, "Lease is bound to a different action");
    }
    if (claims.org && claims.org !== originHeader) {
      throw policyError("ORIGIN_DENIED", 403, "Lease origin binding mismatch");
    }
    for (const reqScope of action.requiredScopes) {
      if (!Array.isArray(claims.scp) || !claims.scp.includes(reqScope)) {
        throw policyError("SCOPE_DENIED", 403, `Missing required scope ${reqScope}`);
      }
    }
    if (claims.max !== undefined && (!Number.isInteger(claims.max) || claims.max < 1)) {
      throw policyError("BAD_LEASE_PAYLOAD", 401, "Lease maxUses must be a positive integer");
    }
    const maxUses = Math.min(action.maxUses, claims.max ?? action.maxUses);
    if (!leaseUses.has(claims.jti) && leaseUses.size >= MAX_MAP_ENTRIES) {
      throw policyError("REPLAY_CACHE_SATURATED", 503, "Lease replay cache capacity reached");
    }
    const state = leaseUses.get(claims.jti) || {
      uses: 0,
      exp: Math.max(claims.exp, now + action.replayWindowMs),
    };
    if (state.uses >= maxUses) {
      throw policyError("LEASE_REPLAYED", 409, "Lease token usage limit reached");
    }
    return { claims, state };
  }

  function consumeLeaseUse(claims, state) {
    state.uses += 1;
    leaseUses.set(claims.jti, state);
  }

  function readJsonBody(req) {
    if (req.body !== undefined && req.body !== null && typeof req.body === "object" && !Buffer.isBuffer(req.body)) {
      return Promise.resolve(req.body);
    }
    if (Buffer.isBuffer(req.rawBody)) {
      if (req.rawBody.length > policy.maxBodyBytes) {
        return Promise.reject(policyError("BODY_TOO_LARGE", 413, "Request payload exceeds policy limit"));
      }
      const raw = req.rawBody.toString("utf8");
      try {
        return Promise.resolve(raw ? JSON.parse(raw) : {});
      } catch {
        return Promise.reject(policyError("BAD_JSON", 400, "Invalid JSON request body"));
      }
    }
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      let done = false;
      const finish = (fn, val) => {
        if (done) return;
        done = true;
        if (timer) clearTimeout(timer);
        fn(val);
      };
      const timer = setTimeout(() => {
        if (typeof req.pause === "function") req.pause();
        const err = policyError("BODY_TIMEOUT", 408, "Request body timed out");
        err.closeConnection = true;
        finish(reject, err);
      }, policy.bodyTimeoutMs ?? CONFIG.DEFAULT_BODY_TIMEOUT_MS);
      if (typeof timer.unref === "function") timer.unref();

      req.on("data", (chunk) => {
        if (done) return;
        total += chunk.length;
        if (total > policy.maxBodyBytes) {
          if (typeof req.pause === "function") req.pause();
          const err = policyError("BODY_TOO_LARGE", 413, "Request payload exceeds policy limit");
          err.closeConnection = true;
          finish(reject, err);
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        if (done) return;
        const raw = Buffer.concat(chunks).toString("utf8");
        try {
          finish(resolve, raw ? JSON.parse(raw) : {});
        } catch {
          finish(reject, policyError("BAD_JSON", 400, "Invalid JSON request body"));
        }
      });
      req.on("aborted", () => {
        finish(reject, policyError("REQUEST_ABORTED", 400, "Client aborted request body"));
      });
      req.on("close", () => {
        if (!done) {
          finish(reject, policyError("REQUEST_ABORTED", 400, "Connection closed before request body completed"));
        }
      });
      req.on("error", (err) => {
        finish(reject, err);
      });
    });
  }

  function decodeActionName(encoded) {
    try {
      return decodeURIComponent(encoded);
    } catch {
      throw policyError("BAD_ACTION_ENCODING", 400, "Malformed percent-encoding in action path");
    }
  }

  async function dispatch(req, res, { prefix = "/v1/action/" } = {}) {
    const now = Date.now();
    pruneMaps(now);
    if (!policy.enabled) {
      res.writeHead(503, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, code: "POLICY_DISABLED" }));
      return;
    }

    const rawUrl = String(req.originalUrl || req.url || "/");
    if (rawUrl.startsWith("//")) {
      throw policyError("BAD_URL", 400, "Protocol-relative request URL rejected");
    }
    let url;
    try {
      url = new URL(rawUrl, "http://localhost");
    } catch {
      throw policyError("BAD_URL", 400, "Malformed request URL");
    }
    const rawPathNoQuery = rawUrl.split(/[?#]/)[0] || "/";
    if (req.method === "OPTIONS" && url.pathname.startsWith(prefix)) {
      const name = decodeActionName(url.pathname.slice(prefix.length));
      const optAction = Object.hasOwn(policy.actions, name) ? policy.actions[name] : null;
      const reqOrigin = req.headers.origin || "";
      if (optAction && reqOrigin && optAction.allowedOrigins.length > 0 && optAction.allowedOrigins.includes(reqOrigin)) {
        res.writeHead(204, {
          "access-control-allow-origin": reqOrigin,
          "access-control-allow-methods": "POST, OPTIONS",
          "access-control-allow-headers": "content-type, authorization, x-vs-origin, x-vs-attest, x-vs-client-pub",
          "access-control-max-age": "600",
          vary: "Origin",
        });
        res.end();
        return;
      }
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, code: "ORIGIN_DENIED" }));
      return;
    }
    if (req.method !== "POST" || !url.pathname.startsWith(prefix)) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, code: "NOT_FOUND" }));
      return;
    }

    // Enforce VeilBreak upstream handoff at the VERY TOP of POST dispatch — BEFORE action
    // lookup, checkOrigin, and readJsonBody (prevents action enumeration and unauthenticated body buffering).
    if (gatewayVeilbreakKey) {
      const vbHdr = normalizeHeaderBag(req.headers)["x-veilbreak-verified"];
      const verifiedAtSec = req[VEILBREAK_VERIFIED_AT_SYM];
      const verifyOpts = Number.isInteger(verifiedAtSec) ? { nowSec: verifiedAtSec } : undefined;
      if (!verifyVeilBreakHandoff(gatewayVeilbreakKey, vbHdr, req.method, rawPathNoQuery, verifyOpts)) {
        throw policyError("VEILBREAK_HANDOFF_DENIED", 403, "Missing or invalid X-VeilBreak-Verified handoff header");
      }
    }

    const actionName = decodeActionName(url.pathname.slice(prefix.length));
    const action = Object.hasOwn(policy.actions, actionName) ? policy.actions[actionName] : null;
    if (!action) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, code: "UNKNOWN_ACTION" }));
      return;
    }

    // Prefer genuine browser `Origin` header; only fall back to `x-vs-origin` for non-browser callers
    const browserOrigin = req.headers.origin || "";
    const originHeader = browserOrigin || req.headers["x-vs-origin"] || "";
    const corsHdrs = corsHeadersFor(action, browserOrigin);
    req._vsCorsHdrs = corsHdrs;
    checkOrigin(action, originHeader);
    const body = await readJsonBody(req);
    let stealthVerdict;
    if (gatewayVeilbreakKey) {
      stealthVerdict = {
        mode: action.antiStealth,
        riskScore: 0,
        signals: ["VEILBREAK_VERIFIED"],
        blocked: false,
        veilbreakVerified: true,
      };
    } else {
      let attestObj = body && typeof body === "object" ? body.attest ?? null : null;
      if (!attestObj && req.headers["x-vs-attest"]) {
        try {
          attestObj = JSON.parse(String(req.headers["x-vs-attest"]));
        } catch {
          throw policyError("STEALTH_ATTEST_INVALID", 403, "Invalid x-vs-attest JSON header");
        }
      }
      stealthVerdict = verifyStealthRequest({
        mode: action.antiStealth,
        headers: req.headers,
        attest: attestObj,
        actionName: action.name,
        origin: originHeader,
        method: req.method,
        urlPath: rawPathNoQuery,
      });
    }
    if (policy.onDecision) {
      try {
        policy.onDecision({
          action: action.name,
          origin: originHeader,
          antiStealth: action.antiStealth,
          riskScore: stealthVerdict.riskScore,
          signals: stealthVerdict.signals,
          blocked: false,
          ts: now,
        });
      } catch {
        // never break request handling from user telemetry hook
      }
    }
    let rawParamCandidate =
      body && typeof body === "object" && !Array.isArray(body) && body.params !== undefined
        ? body.params
        : body;
    if (body && typeof body === "object" && !Array.isArray(body) && body.params === undefined) {
      const stripAttest = Object.prototype.hasOwnProperty.call(body, "attest");
      const stripClientPub =
        action.mode === "client-sealed" && Object.prototype.hasOwnProperty.call(body, "clientPubKeyB64");
      if (stripAttest || stripClientPub) {
        const cleaned = { ...body };
        if (stripAttest) delete cleaned.attest;
        if (stripClientPub) delete cleaned.clientPubKeyB64;
        rawParamCandidate = cleaned;
      }
    }
    const cleanParams = validateActionParams(action.params, rawParamCandidate);

    // For client-sealed actions, validate presence, canonical encoding, and P-256 curve membership
    // (pure BigInt <5us, zero keygen) BEFORE lease auth, rate limits, or single-use jti consumption.
    let sealedClientPub = null;
    if (action.mode === "client-sealed") {
      const hasBodyPub =
        body &&
        typeof body === "object" &&
        !Array.isArray(body) &&
        Object.prototype.hasOwnProperty.call(body, "clientPubKeyB64") &&
        body.clientPubKeyB64 !== undefined;
      const hdrPub = req.headers["x-vs-client-pub"];
      const hasHdrPub = hdrPub !== undefined;
      if (!hasBodyPub && !hasHdrPub) {
        throw policyError(
          "CLIENT_PUBKEY_REQUIRED",
          400,
          "client-sealed actions require a 65-byte uncompressed P-256 clientPubKeyB64 (body field or x-vs-client-pub header)"
        );
      }
      if (hasBodyPub && typeof body.clientPubKeyB64 !== "string") {
        throw policyError("INVALID_CLIENT_PUBKEY", 400, "clientPubKeyB64 must be a canonical base64/base64url string");
      }
      if (hasHdrPub && typeof hdrPub !== "string") {
        throw policyError("INVALID_CLIENT_PUBKEY", 400, "x-vs-client-pub header must be a single base64/base64url string");
      }
      const bodyPub = hasBodyPub ? body.clientPubKeyB64 : "";
      const headerPub = hasHdrPub ? hdrPub : "";
      if (hasBodyPub && bodyPub.length === 0) {
        throw policyError(
          "CLIENT_PUBKEY_REQUIRED",
          400,
          "client-sealed actions require a 65-byte uncompressed P-256 clientPubKeyB64 (body field or x-vs-client-pub header)"
        );
      }
      if (hasHdrPub && headerPub.length === 0 && !hasBodyPub) {
        throw policyError(
          "CLIENT_PUBKEY_REQUIRED",
          400,
          "client-sealed actions require a 65-byte uncompressed P-256 clientPubKeyB64 (body field or x-vs-client-pub header)"
        );
      }
      if (bodyPub && headerPub && bodyPub !== headerPub) {
        throw policyError("INVALID_CLIENT_PUBKEY", 400, "Conflicting clientPubKeyB64 body and x-vs-client-pub header");
      }
      sealedClientPub = parseP256PubKey(bodyPub || headerPub, "INVALID_CLIENT_PUBKEY", "clientPubKeyB64");
    }

    let claims = { sub: "anonymous", jti: "public" };
    let pendingLease = null;
    if (action.mode !== "public-preview") {
      const auth = req.headers.authorization || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      pendingLease = validateLeaseForAction(action, token, originHeader, now);
      claims = pendingLease.claims;
    }

    // Validate interoperable <= 1024-byte HKDF info length BEFORE rate-limit/lease consumption or handler execution
    // (Node 20 caps crypto.hkdfSync info at 1024 bytes).
    let sealedAad = null;
    if (action.mode === "client-sealed") {
      sealedAad = buildClientSealedAad(policy.version, action.name, claims.jti, originHeader);
      const hkdfInfoLen = SEALED_HKDF_INFO_PREFIX.length + 4 + Buffer.byteLength(sealedAad, "utf8") + 130;
      if (hkdfInfoLen > SEALED_HKDF_MAX_INFO_BYTES) {
        throw policyError(
          "SEALED_METADATA_TOO_LARGE",
          400,
          `client-sealed HKDF info (${hkdfInfoLen} bytes) exceeds interoperable ${SEALED_HKDF_MAX_INFO_BYTES}-byte limit`
        );
      }
    }

    // Never fall back to attacker-controlled Origin/X-Vs-Origin for rate-limit bucketing (Loop 3 HIGH-4)
    const clientIp = String(req.socket?.remoteAddress || req.ip || "anon").replace(/^::ffff:/i, "");
    const rateSubject = action.mode === "public-preview" ? `ip:${clientIp}` : (claims.sub || clientIp);
    // Check rate limit BEFORE burning single-use lease jti (Loop 3 MED-11)
    checkRate(action, rateSubject, now);
    if (pendingLease) {
      consumeLeaseUse(pendingLease.claims, pendingLease.state);
    }

    const rawOut = await action.handler({
      params: cleanParams,
      subject: claims.sub,
      origin: originHeader,
      leaseId: claims.jti,
    });

    if (action.mode === "public-preview" && rawOut && Buffer.isBuffer(rawOut.body)) {
      res.writeHead(200, {
        ...corsHdrs,
        "content-type": rawOut.contentType || "application/octet-stream",
        "cache-control": "public, max-age=60",
      });
      res.end(rawOut.body);
      return;
    }

    if (action.mode === "client-sealed") {
      const assetBytes = Buffer.isBuffer(rawOut?.assetBytes)
        ? rawOut.assetBytes
        : Buffer.from(JSON.stringify(redactResult(rawOut, action.redactFields)), "utf8");
      const aad = sealedAad;
      const serverEcdh = crypto.createECDH("prime256v1");
      serverEcdh.generateKeys();
      const sealedServerPub = serverEcdh.getPublicKey();
      let sealedSharedSecret;
      let keyBuf;
      let respJson;
      try {
        sealedSharedSecret = serverEcdh.computeSecret(sealedClientPub);
        const hkdfSalt = crypto.randomBytes(32);
        const infoBuf = buildClientSealedHkdfInfo(aad, sealedClientPub, sealedServerPub);
        keyBuf = Buffer.from(crypto.hkdfSync("sha256", sealedSharedSecret, hkdfSalt, infoBuf, 32));
        const env = sealAssetAes256Gcm(assetBytes, keyBuf, aad);
        respJson = JSON.stringify({
          ok: true,
          mode: "client-sealed",
          keyExchange: SEALED_KEY_EXCHANGE_V1,
          aad,
          serverPubKeyB64: sealedServerPub.toString("base64url"),
          hkdfSalt: hkdfSalt.toString("base64url"),
          iv: env.iv.toString("base64url"),
          tag: env.tag.toString("base64url"),
          ciphertext: env.ciphertext.toString("base64url"),
        });
      } finally {
        if (sealedSharedSecret) sealedSharedSecret.fill(0);
        if (keyBuf) keyBuf.fill(0);
      }
      res.writeHead(200, { ...corsHdrs, "content-type": "application/json", "cache-control": "no-store" });
      res.end(respJson);
      return;
    }

    const safeData = redactResult(rawOut, action.redactFields);
    const bodyJson = JSON.stringify({ ok: true, data: safeData });
    res.writeHead(200, { ...corsHdrs, "content-type": "application/json", "cache-control": "no-store" });
    res.end(bodyJson);
  }

  function handleNodeRequest(req, res, opts) {
    return dispatch(req, res, opts).catch((err) => {
      const status = err.status || 500;
      const code = err.code || "INTERNAL_ERROR";
      if (policy.onDecision) {
        try {
          policy.onDecision({
            action: req.originalUrl || req.url || "",
            origin: req.headers?.origin || req.headers?.["x-vs-origin"] || "",
            blocked: true,
            code,
            status,
            ts: Date.now(),
          });
        } catch {}
      }
      if (!res.headersSent) {
        const safeErr = status >= 500 ? "Internal server error" : err.message;
        const closeHdr = err.closeConnection ? { connection: "close" } : {};
        res.writeHead(status, { ...(req._vsCorsHdrs || {}), ...closeHdr, "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, code, error: safeErr }), () => {
          if (err.closeConnection && typeof req.destroy === "function") {
            req.destroy();
          }
        });
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  }

  return {
    get url() {
      return baseUrl;
    },
    get policy() {
      return policy;
    },
    handleNodeRequest,
    issueLease({ subject, scopes = [], origin = "", action = "", ttlMs, maxUses }) {
      const effTtl = ttlMs ?? policy.defaultLeaseTtlMs;
      if (typeof effTtl !== "number" || !Number.isFinite(effTtl)) {
        throw policyError("INVALID_LEASE_OPTIONS", 400, "ttlMs must be a finite number");
      }
      if (maxUses !== undefined && (!Number.isInteger(maxUses) || maxUses < 1)) {
        throw policyError("INVALID_LEASE_OPTIONS", 400, "maxUses must be a positive integer");
      }
      const now = Date.now();
      return signPayload(gatewaySecret, {
        jti: crypto.randomBytes(16).toString("base64url"),
        sub: subject,
        scp: scopes,
        org: origin,
        act: action,
        iat: now,
        exp: now + effTtl,
        max: maxUses,
      });
    },
    listen(port = 0, host = "127.0.0.1") {
      server = http.createServer((req, res) => {
        handleNodeRequest(req, res);
      });
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          const addr = server.address();
          const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
          baseUrl = `http://${urlHost}:${addr.port}`;
          resolve(baseUrl);
        });
      });
    },
    async close() {
      leaseUses.clear();
      rateBuckets.clear();
      gatewaySecret.fill(0);
      if (gatewayVeilbreakKey) gatewayVeilbreakKey.fill(0);
      if (!server) return;
      await new Promise((resolve) => server.close(() => resolve()));
      server = null;
      baseUrl = null;
    },
  };
}

function createClient({
  baseUrl,
  origin = "",
  leaseToken = "",
  antiStealth = "off",
  telemetry = null,
  extraHeaders = {},
  fetchImpl = globalThis.fetch,
}) {
  const stealthMode = normalizeAntiStealth(antiStealth);
  let extraOrigin = "";
  let extraVsOrigin = "";
  if (extraHeaders && typeof extraHeaders === "object") {
    for (const [k, v] of Object.entries(extraHeaders)) {
      const low = String(k).toLowerCase();
      if (low === "origin" && typeof v === "string") extraOrigin = v;
      else if (low === "x-vs-origin" && typeof v === "string") extraVsOrigin = v;
    }
  }
  const effectiveOrigin = origin || extraOrigin || extraVsOrigin || "";
  function headers() {
    const h = { "content-type": "application/json", ...extraHeaders };
    if (origin) h["x-vs-origin"] = origin;
    if (leaseToken) h.authorization = `Bearer ${leaseToken}`;
    return h;
  }

  async function postRaw(actionName, params, extraPayload = null) {
    const payload = { params };
    if (extraPayload && typeof extraPayload === "object") {
      Object.assign(payload, extraPayload);
    }
    if (stealthMode !== "off") {
      payload.attest = buildStealthAttestation({
        mode: stealthMode,
        actionName,
        origin: effectiveOrigin,
        telemetry: telemetry || {},
      });
    }
    const res = await fetchImpl(`${baseUrl}/v1/action/${encodeURIComponent(actionName)}`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      let detail = { code: `HTTP_${res.status}`, error: res.statusText };
      try {
        detail = await res.json();
      } catch {}
      throw policyError(detail.code || `HTTP_${res.status}`, res.status, detail.error || "Request failed");
    }
    return res;
  }

  return {
    async invoke(actionName, params = {}) {
      const res = await postRaw(actionName, params);
      const body = await res.json();
      return body.data;
    },
    async invokeBinary(actionName, params = {}) {
      const res = await postRaw(actionName, params);
      return Buffer.from(await res.arrayBuffer());
    },
    async invokeSealed(actionName, params = {}) {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      const clientPubKeyB64 = ecdh.getPublicKey().toString("base64url");
      const res = await postRaw(actionName, params, { clientPubKeyB64 });
      const body = await res.json();
      if (body?.mode !== "client-sealed") {
        throw policyError("INVALID_SEALED_ENVELOPE", 502, "Response is not a client-sealed envelope");
      }
      const parsedAad = parseClientSealedAad(body?.aad);
      const expectedJti = extractLeaseJtiUnverified(leaseToken);
      if (
        !parsedAad ||
        parsedAad.act !== actionName ||
        parsedAad.org !== effectiveOrigin ||
        (expectedJti && parsedAad.jti !== expectedJti)
      ) {
        throw policyError("AAD_MISMATCH", 502, "Client-sealed response AAD does not match invoked action, origin, or lease");
      }
      return unsealClientSealedEnvelope(body, ecdh);
    },
  };
}

/**
 * Express / Connect / Node `http` middleware adapter for a `createGateway(policy)` instance.
 * Handles `/v1/action/*` requests and delegates all other routes to `next()`.
 */
function createNodeMiddleware(gateway, { prefix = "/v1/action/" } = {}) {
  return function vibeslayerPolicyMiddleware(req, res, next) {
    const rawUrl = String(req.originalUrl || req.url || "/");
    let pathname = "";
    if (!rawUrl.startsWith("//")) {
      try {
        pathname = new URL(rawUrl, "http://localhost").pathname;
      } catch {
        pathname = "";
      }
    }
    if (pathname.startsWith(prefix)) {
      gateway.handleNodeRequest(req, res, { prefix });
      return;
    }
    if (typeof next === "function") next();
  };
}

/**
 * Web Fetch API adapter (`(request: Request) => Promise<Response>`) for Cloudflare Workers,
 * Deno, Bun, and Next.js Route Handlers backed by a `createGateway(policy)` instance.
 * Enforces `policy.maxBodyBytes` incrementally before buffering and handles null-body 204/304 statuses cleanly.
 */
function createFetchHandler(gateway, { prefix = "/v1/action/", getClientIp = null } = {}) {
  const { Readable } = require("node:stream");
  const maxBodyBytes = gateway.policy?.maxBodyBytes ?? CONFIG.DEFAULT_MAX_BODY_BYTES;
  const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

  return async function vibeslayerFetchHandler(request) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return new Response(
        JSON.stringify({ ok: false, code: "BAD_URL", error: "Malformed request URL" }),
        { status: 400, headers: { "content-type": "application/json" } }
      );
    }
    const headers = {};
    request.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });

    // Fail closed on VeilBreak upstream handoff BEFORE reading any request body or inspecting action names.
    // Capture one receipt timestamp so slow body reads cannot cause timestamp drift between pre-read and dispatch checks.
    let handoffCheckedAtSec = undefined;
    if (
      gateway.policy?.enabled &&
      gateway.policy?.veilbreakKey &&
      request.method === "POST" &&
      url.pathname.startsWith(prefix)
    ) {
      handoffCheckedAtSec = Math.floor(Date.now() / 1000);
      if (
        !verifyVeilBreakHandoff(gateway.policy.veilbreakKey, headers["x-veilbreak-verified"], "POST", url.pathname, {
          nowSec: handoffCheckedAtSec,
        })
      ) {
        if (gateway.policy.onDecision) {
          try {
            gateway.policy.onDecision({
              action: `${url.pathname}${url.search}`,
              origin: headers.origin || headers["x-vs-origin"] || "",
              blocked: true,
              code: "VEILBREAK_HANDOFF_DENIED",
              status: 403,
              ts: Date.now(),
            });
          } catch {}
        }
        return new Response(
          JSON.stringify({
            ok: false,
            code: "VEILBREAK_HANDOFF_DENIED",
            error: "VEILBREAK_HANDOFF_DENIED: Missing or invalid X-VeilBreak-Verified handoff header",
          }),
          { status: 403, headers: { "content-type": "application/json" } }
        );
      }
    }

    // Compute CORS headers for early 400/413 responses only when policy is enabled and origin is explicitly allowlisted.
    let earlyCors = {};
    const browserOrigin = headers.origin || "";
    if (gateway.policy?.enabled && browserOrigin && url.pathname.startsWith(prefix)) {
      try {
        const actName = decodeURIComponent(url.pathname.slice(prefix.length));
        const act = Object.hasOwn(gateway.policy.actions, actName) ? gateway.policy.actions[actName] : null;
        if (act && act.allowedOrigins.length > 0 && act.allowedOrigins.includes(browserOrigin)) {
          earlyCors = { "access-control-allow-origin": browserOrigin, vary: "Origin" };
        }
      } catch {}
    }

    let bodyBuf = Buffer.alloc(0);
    if (request.method !== "GET" && request.method !== "HEAD" && request.method !== "OPTIONS") {
      const bodyTimeoutMs = gateway.policy.bodyTimeoutMs ?? CONFIG.DEFAULT_BODY_TIMEOUT_MS;
      const deadlineAt = Date.now() + bodyTimeoutMs;
      const readWithDeadline = (promise, onTimeout) => {
        const remaining = deadlineAt - Date.now();
        if (remaining <= 0) {
          if (onTimeout) onTimeout();
          return Promise.reject(policyError("BODY_TIMEOUT", 408, "Request body timed out"));
        }
        let timer;
        const timeoutPromise = new Promise((_, reject) => {
          timer = setTimeout(() => {
            if (onTimeout) onTimeout();
            reject(policyError("BODY_TIMEOUT", 408, "Request body timed out"));
          }, remaining);
          if (typeof timer.unref === "function") timer.unref();
        });
        return Promise.race([promise, timeoutPromise]).finally(() => {
          if (timer) clearTimeout(timer);
        });
      };
      if (request.body && typeof request.body.getReader === "function") {
        const reader = request.body.getReader();
        const parts = [];
        let total = 0;
        try {
          while (true) {
            const { done, value } = await readWithDeadline(reader.read(), () => {
              reader.cancel().catch(() => {});
            });
            if (done) break;
            total += value.byteLength;
            if (total > maxBodyBytes) {
              await reader.cancel().catch(() => {});
              return new Response(
                JSON.stringify({ ok: false, code: "BODY_TOO_LARGE", error: "Request payload exceeds policy limit" }),
                { status: 413, headers: { ...earlyCors, "content-type": "application/json" } }
              );
            }
            parts.push(Buffer.from(value));
          }
        } catch (err) {
          if (err && err.code === "BODY_TIMEOUT") {
            return new Response(
              JSON.stringify({ ok: false, code: "BODY_TIMEOUT", error: "Request body timed out" }),
              { status: 408, headers: { ...earlyCors, "content-type": "application/json" } }
            );
          }
          return new Response(
            JSON.stringify({ ok: false, code: "BAD_BODY", error: "Failed reading request body" }),
            { status: 400, headers: { ...earlyCors, "content-type": "application/json" } }
          );
        }
        bodyBuf = Buffer.concat(parts);
      } else {
        let raw;
        try {
          raw = Buffer.from(await readWithDeadline(request.arrayBuffer()));
        } catch (err) {
          if (err && err.code === "BODY_TIMEOUT") {
            return new Response(
              JSON.stringify({ ok: false, code: "BODY_TIMEOUT", error: "Request body timed out" }),
              { status: 408, headers: { ...earlyCors, "content-type": "application/json" } }
            );
          }
          return new Response(
            JSON.stringify({ ok: false, code: "BAD_BODY", error: "Failed reading request body" }),
            { status: 400, headers: { ...earlyCors, "content-type": "application/json" } }
          );
        }
        if (raw.length > maxBodyBytes) {
          return new Response(
            JSON.stringify({ ok: false, code: "BODY_TOO_LARGE", error: "Request payload exceeds policy limit" }),
            { status: 413, headers: { ...earlyCors, "content-type": "application/json" } }
          );
        }
        bodyBuf = raw;
      }
    }

    const mockReq = Readable.from(bodyBuf.length > 0 ? [bodyBuf] : []);
    mockReq.method = request.method;
    mockReq.url = `${url.pathname}${url.search}`;
    mockReq.originalUrl = mockReq.url;
    mockReq.headers = headers;
    if (handoffCheckedAtSec !== undefined) {
      mockReq[VEILBREAK_VERIFIED_AT_SYM] = handoffCheckedAtSec;
    }
    let resolvedIp = "fetch-anon";
    if (typeof getClientIp === "function") {
      try {
        resolvedIp = String(getClientIp(request) || "fetch-anon");
      } catch {
        resolvedIp = "fetch-anon";
      }
    }
    mockReq.ip = resolvedIp;

    return new Promise((resolve) => {
      let status = 200;
      let respHeaders = {};
      const chunks = [];
      const mockRes = {
        headersSent: false,
        writeHead(code, hdrs = {}) {
          status = code;
          respHeaders = { ...hdrs };
          this.headersSent = true;
        },
        end(data) {
          if (data !== undefined) {
            chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8"));
          }
          try {
            const body = NULL_BODY_STATUSES.has(status) ? null : Buffer.concat(chunks);
            resolve(new Response(body, { status, headers: respHeaders }));
          } catch {
            resolve(
              new Response(JSON.stringify({ ok: false, code: "INTERNAL_ERROR" }), {
                status: 500,
                headers: { "content-type": "application/json" },
              })
            );
          }
        },
      };
      gateway.handleNodeRequest(mockReq, mockRes, { prefix });
    });
  };
}

module.exports = {
  CONFIG,
  definePolicy,
  validateActionParams,
  buildStealthAttestation,
  verifyVeilBreakHandoff,
  verifyStealthRequest,
  createGateway,
  createNodeMiddleware,
  createFetchHandler,
  createClient,
  buildBoundingBoxPreviewGlb,
  sealAssetAes256Gcm,
  unsealAssetAes256Gcm,
  unsealClientSealedEnvelope,
  unsealClientSealedEnvelopeWebCrypto,
};
