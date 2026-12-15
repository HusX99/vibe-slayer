"use strict";

function getSubtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) {
    throw new Error("WEBCRYPTO_UNAVAILABLE: WebCrypto subtle API requires HTTPS, localhost, or Node.js >= 20");
  }
  return s;
}

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8");
const _gopn = Object.getOwnPropertyNames;
const _gopd = Object.getOwnPropertyDescriptor;
const _gP = Object.getPrototypeOf;
const _fTS = Function.prototype.toString;
const _ra = Reflect.apply;
const _nIF = Number.isFinite;
const _nII = Number.isInteger;
const _NATIVE_FN_RE = /^function\s+(?:get\s+)?([A-Za-z0-9_$]+)\s*\(\s*\)\s*\{\s*\[native code\]\s*\}$/;
const AB_BYTE_LENGTH_GETTER = _gopd(ArrayBuffer.prototype, "byteLength")?.get;
const _STATIC_PROBE_CACHE = typeof WeakMap === "function" ? new WeakMap() : null;

function isNativeFn(fn, name) {
  if (typeof fn !== "function") return false;
  try {
    const m = _NATIVE_FN_RE.exec(_ra(_fTS, fn, []));
    return m !== null && m[1] === name;
  } catch {
    return false;
  }
}

function stackEngineState(stackStr) {
  if (!stackStr) return -1;
  const sl = String(stackStr).slice(0, 4096);
  if (/\n[ \t]+at /.test(sl)) return 1;
  return sl.indexOf("@") >= 0 ? 0 : -1;
}

function primaryLangTag(raw) {
  const s = String(raw || "");
  const d1 = s.indexOf("-");
  const d2 = s.indexOf("_");
  const cut = d1 >= 0 && d2 >= 0 ? Math.min(d1, d2) : (d1 >= 0 ? d1 : d2);
  return (cut >= 0 ? s.slice(0, cut) : s).toLowerCase();
}
const VALID_SUITE_PRODUCTS = new Set([
  "web",
  "wasm",
  "spatial-3d",
  "native",
  "desktop",
  "mobile",
  "data-ai",
]);

function isArrayBufferBrand(value) {
  if (value instanceof ArrayBuffer) return true;
  if (!value || typeof value !== "object" || !AB_BYTE_LENGTH_GETTER) return false;
  try {
    AB_BYTE_LENGTH_GETTER.call(value);
    return true;
  } catch {
    return false;
  }
}

function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (isArrayBufferBrand(input)) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new Error("EXPECTED_BYTE_BUFFER");
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function bytesToBase64Url(bytes) {
  const u8 = toUint8Array(bytes);
  let bin = "";
  const chunk = 8192;
  for (let i = 0; i < u8.length; i += chunk) {
    bin += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
  }
  return globalThis.btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(str) {
  if (typeof str !== "string") {
    throw new Error("BAD_BASE64URL");
  }
  const clean = str.replace(/[\t\n\r ]+/g, "");
  if (!/^[A-Za-z0-9+/_=-]*$/.test(clean)) {
    throw new Error("BAD_BASE64URL");
  }
  const b64 = clean.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (b64.length % 4)) % 4;
  if (b64.length % 4 === 1) {
    throw new Error("BAD_BASE64URL");
  }
  const bin = globalThis.atob(b64 + "=".repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

const ANTI_STEALTH_THRESHOLDS = Object.freeze({
  off: Infinity,
  balanced: 4,
  strict: 2,
});

function parseAntiStealthMode(mode = "off") {
  const norm = String(mode ?? "off").trim().toLowerCase();
  if (norm === "off" || norm === "none" || norm === "false" || norm === "0") return "off";
  if (norm === "balanced" || norm === "default") return "balanced";
  if (norm === "strict" || norm === "paranoid" || norm === "on" || norm === "true" || norm === "1") return "strict";
  throw new Error(`INVALID_ANTI_STEALTH_MODE: ${mode}`);
}

function osFamilyFromStr(val) {
  const s = String(val || "").replace(/"/g, "").trim().toLowerCase();
  if (!s) return null;
  if (s.includes("android")) return "android";
  if (s === "ios" || s.includes("iphone") || s.includes("ipad") || s.includes("ipod")) return "ios";
  if (s.includes("windows") || s.startsWith("win") || s.includes("win64") || s.includes("wow64")) return "win";
  if (s.includes("macintosh") || s.includes("mac os") || s.startsWith("mac") || s === "macos") return "mac";
  if (s.includes("cros") || s.includes("freebsd") || s.includes("openbsd") || s.includes("netbsd") || s.includes("sunos")) return null;
  if (s.includes("linux") || s.includes("x11")) return "linux";
  return null;
}

const STEALTH_FLAGS = Object.freeze({
  CANVAS2D_NOISE: 1 << 0,               // 1
  WEBGL_CLEAR_NOISE: 1 << 1,            // 2
  SILENT_AUDIO_NOISE: 1 << 2,           // 4
  DOMRECT_POISONING: 1 << 3,            // 8
  OS_CORE_FONT_LIE: 1 << 4,             // 16
  D3D11_EXT_MISMATCH: 1 << 5,           // 32
  ENGINE_IDENTITY_CONTRADICTION: 1 << 6, // 64
  UA_DATA_LIE: 1 << 7,                  // 128
  AUTOMATION_RUNTIME_ARTIFACT: 1 << 8,  // 256
  MEDIA_GEOMETRY_LIE: 1 << 9,           // 512
  WORKER_REALM_CONTRADICTION: 1 << 10,  // 1024
  HARDWARE_SPEC_LIE: 1 << 11,           // 2048
});
const STEALTH_FLAG_MASK = 0xfff;
const STEALTH_FLAG_WEIGHTS = Object.freeze([2, 2, 2, 2, 2, 1, 4, 4, 4, 2, 4, 2]);

const STEALTH_AUTOMATION_UA_RE =
  /(?:headlesschrome|playwright|puppeteer|phantomjs|selenium|webdriver|lightpanda|chromedp|go-rod|nodriver|zendriver|patchright|seleniumbase|drissionpage|botasaurus|pydoll|camoufox|cloakbrowser|botbrowser|headlessx|firecrawl|apify|crawlee|browserless|browserbase|hyperbrowser|steel-browser|stagehand|browser-use|crawl4ai|scrapling|skyvern|anchorbrowser|curl-impersonate|cycletls|\brquest\/|\bprimp\/|\bimpit\/)/i;

const STEALTH_CRAWLER_HEADER_PREFIXES = Object.freeze([
  "x-firecrawl-",
  "x-apify-",
  "x-browserless-",
  "x-scrapingbee-",
  "x-browserbase-",
  "x-hyperbrowser-",
  "x-steel-browser-",
  "x-zenrows-",
  "x-oxylabs-",
  "x-brightdata-",
  "x-zyte-",
  "x-scrapfly-",
  "x-crawl4ai-",
]);

const RUNTIME_ARTIFACT_RE =
  /^(\$?cdc_|__playwright|__pw_manual|__pwInitScripts|__pw_utility|__puppeteer|__webdriver|_selenium|_Selenium|__fxdriver|__driver_|domAutomation|callPhantom|_phantom|__nightmare|__lastWatir|__rebrowser_|__camoufox|__juggler|__rod_|__chromedp|__drission|__botasaurus|__pydoll|__uc_|\$wdc_|__lightpanda|__cypress|Cypress|__taiko|__cdp_binding__|\$?[a-z]{3}_[A-Za-z0-9]{18,}_(?:Array|Promise|Symbol|Object|Proxy|JSON)$)/i;

const EVAL_STACK_LEAK_RE =
  /__puppeteer_evaluation_script__|__playwright_evaluation_script__|__cdp_evaluate__|__rebrowser_|__drission|pptr:evaluate|playwright:evaluate|(?:^|[\s(@])evaluateOnNewDocument(?![/.\w-])/i;

function minScoreForAttestFlags(f) {
  let min = 0;
  for (let i = 0; i < STEALTH_FLAG_WEIGHTS.length; i++) {
    if ((f & (1 << i)) !== 0) min += STEALTH_FLAG_WEIGHTS[i];
  }
  return min;
}

function workerUaCoherent(mainUa, workerUa, maxTouchPoints = 0) {
  if (mainUa === workerUa) return true;
  if (/HeadlessChrome|Playwright|Puppeteer|Electron\/|Lightpanda|PhantomJS/i.test(workerUa)) return false;
  const osOf = (s) =>
    /iPhone|iPad|iPod/i.test(s) ? 1 :
    /Android/i.test(s) ? 2 :
    /Windows NT/i.test(s) ? 3 :
    /Mac/i.test(s) ? 4 :
    /Linux/i.test(s) ? 5 :
    /CrOS/i.test(s) ? 6 : 0;
  const a = osOf(mainUa);
  const b = osOf(workerUa);
  const mt = maxTouchPoints || 0;
  if (mt > 0 && a === 5 && b === 2 && !/Firefox\//.test(mainUa) && !/Firefox\//.test(workerUa)) return true;
  if (mt > 0 && a === 4 && b === 1 && /WebKit\//.test(mainUa) && /WebKit\//.test(workerUa)) return true;
  if (!a || a !== b || /Firefox\//.test(mainUa) !== /Firefox\//.test(workerUa) || /WebKit\//.test(mainUa) !== /WebKit\//.test(workerUa)) {
    return false;
  }
  const xm = /\bChrome\/(\d+)/.exec(mainUa);
  const ym = /\bChrome\/(\d+)/.exec(workerUa);
  if (Boolean(xm) !== Boolean(ym)) return false;
  if (xm) return xm[1] === ym[1];
  return a === 1 || a === 2 || (a === 4 && mt > 1);
}

function withPromiseTimeout(promise, ms) {
  return new Promise((resolve) => {
    let done = false;
    const t = setTimeout(() => {
      if (!done) {
        done = true;
        resolve(null);
      }
    }, ms);
    Promise.resolve(promise).then(
      (v) => {
        if (!done) {
          done = true;
          clearTimeout(t);
          resolve(v);
        }
      },
      () => {
        if (!done) {
          done = true;
          clearTimeout(t);
          resolve(null);
        }
      }
    );
  });
}

function probeWorkerRealm(timeoutMs = 500) {
  if (
    typeof Worker !== "function" ||
    typeof Blob !== "function" ||
    typeof URL !== "function" ||
    typeof URL.createObjectURL !== "function"
  ) {
    return Promise.resolve(null);
  }
  const workerSrc =
    "self.onmessage=()=>{const o={ua:navigator.userAgent||'',pl:navigator.platform||'',hw:navigator.hardwareConcurrency||0,dm:typeof navigator.deviceMemory==='number'?navigator.deviceMemory:0,lg:String(navigator.language||''),tz:'',up:'',es:-1,wd:Boolean(navigator.webdriver),wr:''};try{o.tz=String(Intl.DateTimeFormat().resolvedOptions().timeZone||'');}catch(_){}try{if(navigator.userAgentData&&navigator.userAgentData.platform)o.up=String(navigator.userAgentData.platform);}catch(_){}try{const es=String(new Error('x').stack||'').slice(0,4096);o.es=/\\n[ \\t]+at /.test(es)?1:(es.indexOf('@')>=0?0:-1);}catch(_){}try{if(typeof OffscreenCanvas!=='undefined'){const c=new OffscreenCanvas(16,16),g=c.getContext('webgl2')||c.getContext('webgl');if(g){try{const db=g.getExtension('WEBGL_debug_renderer_info');if(db)o.wr=String(g.getParameter(db.UNMASKED_RENDERER_WEBGL)||'');}finally{try{const lc=g.getExtension('WEBGL_lose_context');if(lc)lc.loseContext();}catch(_){}}}}}catch(_){}postMessage(o);};";
  return new Promise((resolve) => {
    let url = null;
    let worker = null;
    let timer = null;
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      if (worker) {
        try { worker.onmessage = worker.onerror = worker.onmessageerror = null; } catch {}
        try { worker.terminate(); } catch {}
        worker = null;
      }
      if (url) {
        try { URL.revokeObjectURL(url); } catch {}
        url = null;
      }
      resolve(val);
    };
    try {
      url = URL.createObjectURL(new Blob([workerSrc], { type: "application/javascript" }));
      worker = new Worker(url);
      timer = setTimeout(() => finish(null), timeoutMs);
      const onErr = (ev) => {
        if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
        finish(null);
      };
      worker.onmessage = (ev) => finish(ev && ev.data ? ev.data : null);
      worker.onerror = onErr;
      worker.onmessageerror = onErr;
      worker.postMessage(1);
    } catch {
      finish(null);
    }
  });
}

function ctEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256HexClient(text) {
  const bytes = UTF8_ENC.encode(text);
  const digest = await getSubtle().digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function runBrowserStaticProbes() {
  const nav = typeof navigator !== "undefined" ? navigator : {};
  const win = typeof window !== "undefined" ? window : globalThis;
  const ua = String(nav.userAgent || "");
  const plat = String(nav.platform || "").slice(0, 64);
  const uad = nav.userAgentData && typeof nav.userAgentData === "object" ? nav.userAgentData : null;
  let s = 0;
  let f = 0;

  const wkPromise = probeWorkerRealm(500);
  const hasCss = typeof CSS !== "undefined" && CSS && typeof CSS.supports === "function";
  const hasRealCss = Boolean(hasCss && CSS.supports("display", "block") && !CSS.supports("-vs-nonexistent-prop", "1"));
  const hasGeckoCss = Boolean(hasCss && CSS.supports("-moz-appearance", "none"));
  const hasBlinkCss = Boolean(hasRealCss && CSS.supports("-webkit-app-region", "drag"));
  const hasMozInner = typeof win.mozInnerScreenX === "number";
  const hasOscpu = typeof nav.oscpu === "string";
  const isGecko = /Firefox\//i.test(ua) || hasGeckoCss;
  const uW = /Windows NT/i.test(ua);
  const uM = /Macintosh/i.test(ua);
  const uA = /Android/i.test(ua);
  const uI = /iPhone|iPad|iPod/i.test(ua);
  const uL = /Linux/i.test(ua) && !uA;
  const uSm = /iPhone/i.test(ua) || (uA && /Mobile/i.test(ua));
  const isSaf =
    (/safari/i.test(ua) && !/chrome|android/i.test(ua)) ||
    (/AppleWebKit\//i.test(ua) && uI && !/Chrome|Android/i.test(ua)) ||
    (/AppleWebKit\//i.test(ua) && uM && (nav.maxTouchPoints || 0) > 1 && !/Chrome|Android/i.test(ua));
  const isBrave = Boolean(
    !_gopd(nav, "brave") &&
    nav.brave &&
    typeof nav.brave.isBrave === "function" &&
    isNativeFn(nav.brave.isBrave, "isBrave")
  );
  const audPromise = (() => {
    try {
      const OA = globalThis.OfflineAudioContext || globalThis.webkitOfflineAudioContext;
      if (!OA) return null;
      const ac = new OA(1, 256, 44100);
      const ab = ac.createBuffer(1, 256, 44100);
      const sr = ac.createBufferSource();
      sr.buffer = ab; sr.connect(ac.destination); sr.start(0);
      return withPromiseTimeout(ac.startRendering(), isSaf && ac.state === "suspended" ? 60 : 300);
    } catch {
      return null;
    }
  })();

  const errStack = (() => { try { return String(new Error("x").stack || "").slice(0, 4096); } catch { return ""; } })();
  const stackState = stackEngineState(errStack);
  const toStrFmt = (() => { try { return String(_ra(_fTS, Object.prototype.toString, [])); } catch { return ""; } })();
  const nativeSingleLine = /^function toString\(\) \{ \[native code\] \}$/.test(toStrFmt);
  const nativeMultiLine = /^function toString\(\) \{\n/.test(toStrFmt);
  const scr = typeof screen !== "undefined" ? screen : null;
  const root = document.documentElement || document.body;

  // Bit 8: Stealth / driverless runtime artifacts & spoofed navigator own-properties
  try {
    let rtHit = false;
    if (_gopd(nav, "webdriver")) rtHit = true;
    const navCtor = typeof Navigator === "function" ? Navigator : null;
    if (!rtHit && navCtor && navCtor.prototype && _gP(nav) === navCtor.prototype) {
      for (const prop of ["userAgent", "platform", "userAgentData"]) {
        if (_gopd(navCtor.prototype, prop) && _gopd(nav, prop)) { rtHit = true; break; }
      }
    }
    const docEl = document.documentElement;
    if (!rtHit && docEl && typeof docEl.getAttribute === "function") {
      const da = docEl.getAttribute("driver");
      if (
        docEl.getAttribute("webdriver") !== null ||
        docEl.getAttribute("selenium") !== null ||
        (da !== null && /^(?:true|1|selenium|chromedriver|geckodriver|edgedriver)$/i.test(String(da).trim()))
      ) {
        rtHit = true;
      }
    }
    if (!rtHit && EVAL_STACK_LEAK_RE.test(errStack)) rtHit = true;
    if (!rtHit) {
      for (const obj of [win, document]) {
        for (const k of _gopn(obj)) {
          if (RUNTIME_ARTIFACT_RE.test(k)) { rtHit = true; break; }
        }
        if (rtHit) break;
      }
    }
    if (rtHit) { s += 4; f |= STEALTH_FLAGS.AUTOMATION_RUNTIME_ARTIFACT; }
  } catch {}

  const blinkM = /(?:Chrome|Chromium)\/(\d+)/i.exec(ua);
  const claimsIos = /(?:iPhone|iPad|iPod|CriOS|FxiOS|EdgiOS|OPiOS)/i.test(ua);
  const claimsBlink = Boolean(blinkM && Number(blinkM[1]) >= 90 && !claimsIos);

  // Bit 6: Cross-engine identity contradiction (Blink / Gecko / WebKit / V8 / SVG Bezier)
  try {
    const claimsGecko = /Firefox\//i.test(ua) && !/Seamonkey|FxiOS/i.test(ua);
    const claimsDesktopSaf = /Safari\//i.test(ua) && !/Chrome|Chromium|CriOS|FxiOS|Edg|OPR|Android|HeadlessChrome|Firefox/i.test(ua);
    const hasDom = Boolean(hasRealCss || typeof document.createElementNS === "function");
    const isV8 = hasDom && nativeSingleLine && stackState === 1;
    const isNonV8 = hasDom && (nativeMultiLine || stackState === 0);
    let svgBad = false;
    if (typeof document.createElementNS === "function" && (claimsBlink || claimsDesktopSaf || claimsIos || typeof SVGPathElement === "function")) {
      try {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        if (!p || typeof p.getTotalLength !== "function") {
          if (claimsBlink || claimsDesktopSaf || claimsIos) svgBad = true;
        } else {
          p.setAttribute("d", "M 0 0 C 40 30 120 50 200 60");
          const len = Number(p.getTotalLength());
          if (!_nIF(len) || len < 207 || len > 215) svgBad = true;
        }
      } catch {
        if (claimsBlink || claimsDesktopSaf || claimsIos) svgBad = true;
      }
    }
    if (
      (claimsGecko && (hasBlinkCss || Boolean(uad) || (!hasGeckoCss && isV8))) ||
      ((claimsIos || claimsDesktopSaf) && (hasBlinkCss || hasGeckoCss || hasMozInner || hasOscpu || Boolean(uad) || isV8)) ||
      (claimsBlink && (hasGeckoCss || hasMozInner || hasOscpu || isNonV8 || (hasRealCss && !hasBlinkCss && !uad))) ||
      svgBad
    ) {
      s += 4; f |= STEALTH_FLAGS.ENGINE_IDENTITY_CONTRADICTION;
    }
  } catch {}

  // Bit 7: Client Hints / navigator.userAgentData lie
  try {
    if (uad) {
      let uLie = false;
      const uaMaj = blinkM ? Number(blinkM[1]) : 0;
      const brands = Array.isArray(uad.brands) ? uad.brands : [];
      for (const b of brands) {
        const bn = String(b && b.brand ? b.brand : "");
        const bv = String(b && b.version ? b.version : "");
        if (/HeadlessChrome|Playwright|Puppeteer|PhantomJS|Lightpanda/i.test(bn)) {
          uLie = true;
          break;
        }
        if (uaMaj >= 115 && bn === " Not A;Brand" && bv === "99") {
          uLie = true;
          break;
        }
        if (uaMaj >= 70 && (bn === "Chromium" || bn === "Google Chrome")) {
          const bm = Number(bv);
          if (_nIF(bm) && bm >= 70 && Math.abs(uaMaj - bm) >= 2) {
            uLie = true;
            break;
          }
        }
      }
      const upLo = String(uad.platform || "").trim().toLowerCase();
      if (!uLie && upLo) {
        if (
          (upLo === "linux" && (uW || uM || uI || uA || plat.startsWith("Win") || plat === "MacIntel")) ||
          (upLo === "windows" && (uL || uM || uA || uI || plat.startsWith("Linux") || plat === "MacIntel")) ||
          (upLo === "macos" && (uW || uL || uA || plat.startsWith("Win") || plat.startsWith("Linux"))) ||
          (upLo === "android" && (uW || uM || uI || plat.startsWith("Win") || plat === "MacIntel")) ||
          (upLo === "ios" && (uW || uL || uA || plat.startsWith("Win") || plat.startsWith("Linux")))
        ) {
          uLie = true;
        }
      }
      const smallMob = (uI && /iPhone/i.test(ua)) || (uSm && !/;\s*wv\b/i.test(ua) && (!scr || (scr.width > 0 && scr.width < 550)));
      if (
        !uLie &&
        ((uad.mobile === false && smallMob) ||
          (uad.mobile === true && (uW || uM) && !/iPhone|iPad|iPod|Mobile/i.test(ua)))
      ) {
        uLie = true;
      }
      if (uLie) { s += 4; f |= STEALTH_FLAGS.UA_DATA_LIE; }
    }
  } catch {}

  // Bit 9: CSS Media / DPR / Pointer geometry contradiction
  try {
    let mgLie = false;
    if (typeof win.matchMedia === "function") {
      const vvScale = win.visualViewport && typeof win.visualViewport.scale === "number" ? win.visualViewport.scale : 1;
      const iw = win.innerWidth;
      const noOv = !(root && typeof root.scrollWidth === "number" && root.scrollWidth > iw + 4);
      if (!uI && !uA && (nav.maxTouchPoints || 0) <= 1 && noOv && typeof iw === "number" && iw >= 100 && Math.abs(vvScale - 1) < 1e-2) {
        if (win.matchMedia(`(min-width: ${Math.ceil(iw) + 8}px)`).matches || win.matchMedia(`(max-width: ${Math.max(0, Math.floor(iw) - 8)}px)`).matches) {
          mgLie = true;
        }
      }
      const dpr = win.devicePixelRatio || 1;
      if (
        !mgLie &&
        dpr > 0 &&
        _nIF(dpr) &&
        win.matchMedia("(min-resolution: 0.1dppx)").matches &&
        (win.matchMedia(`(min-resolution: ${(dpr + 0.35).toFixed(2)}dppx)`).matches ||
          (dpr > 0.5 && win.matchMedia(`(max-resolution: ${Math.max(0.1, dpr - 0.35).toFixed(2)}dppx)`).matches))
      ) {
        mgLie = true;
      }
      if (
        !mgLie &&
        !isGecko &&
        uSm &&
        (!scr || (scr.width < 1200 && scr.height < 1200)) &&
        (nav.maxTouchPoints || 0) === 0 &&
        win.matchMedia("(pointer: fine)").matches &&
        win.matchMedia("(hover: hover)").matches &&
        !win.matchMedia("(any-pointer: coarse)").matches
      ) {
        mgLie = true;
      }
    }
    if (mgLie) { s += 2; f |= STEALTH_FLAGS.MEDIA_GEOMETRY_LIE; }
  } catch {}

  // Bit 0: Canvas2D solid-fill noise & determinism
  let canvasNoise = false;
  let canvasRepeatDiff = false;
  try {
    const drawSolid = () => {
      const c = document.createElement("canvas");
      c.width = 32; c.height = 32;
      const ctx = c.getContext("2d");
      if (!ctx) return null;
      ctx.fillStyle = "#808080";
      ctx.fillRect(0, 0, 32, 32);
      return ctx.getImageData(0, 0, 32, 32).data;
    };
    const d1 = drawSolid();
    const d2 = drawSolid();
    if (d1 && d2) {
      const r0 = d1[0], g0 = d1[1], b0 = d1[2];
      for (let i = 0; i < d1.length; i += 4) {
        if (!canvasNoise && (d1[i] !== r0 || d1[i + 1] !== g0 || d1[i + 2] !== b0)) canvasNoise = true;
        if (!canvasRepeatDiff && (d1[i] !== d2[i] || d1[i + 1] !== d2[i + 1] || d1[i + 2] !== d2[i + 2])) canvasRepeatDiff = true;
        if (canvasNoise && canvasRepeatDiff) break;
      }
    }
  } catch {}

  // Bits 1, 5, 11: WebGL clear noise, D3D11 extension mismatch & hardware spec coherence
  let webglNoise = false;
  let webglRenderer = "";
  let webglVendor = "";
  let webglMaxTex = 0;
  try {
    const c = document.createElement("canvas");
    c.width = 32; c.height = 32;
    const g = c.getContext("webgl2") || c.getContext("webgl");
    if (g) {
      try {
        g.disable(g.DITHER);
        g.clearColor(128 / 255, 128 / 255, 128 / 255, 1);
        g.clear(g.COLOR_BUFFER_BIT);
        const px = new Uint8Array(32 * 32 * 4);
        g.readPixels(0, 0, 32, 32, g.RGBA, g.UNSIGNED_BYTE, px);
        const r0 = px[0], g0 = px[1], b0 = px[2];
        for (let i = 4; i < px.length; i += 4) {
          if (px[i] !== r0 || px[i + 1] !== g0 || px[i + 2] !== b0) { webglNoise = true; break; }
        }
        const ext = g.getExtension("WEBGL_debug_renderer_info");
        webglRenderer = ext ? String(g.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "") : "";
        webglVendor = ext ? String(g.getParameter(ext.UNMASKED_VENDOR_WEBGL) || "") : "";
        webglMaxTex = Number(g.getParameter(g.MAX_TEXTURE_SIZE) || 0);
        const exts = g.getSupportedExtensions() || [];
        let hasKhr = false;
        for (let i = 0; i < exts.length; i++) if (exts[i] === "KHR_parallel_shader_compile") { hasKhr = true; break; }
        if (!isGecko && (webglRenderer.includes("Direct3D11") || webglRenderer.includes("D3D11")) && (webglRenderer.includes("NVIDIA") || webglRenderer.includes("RTX")) && !hasKhr && exts.length < 30) {
          s += 1; f |= STEALTH_FLAGS.D3D11_EXT_MISMATCH;
        }
      } finally {
        const lose = g.getExtension("WEBGL_lose_context");
        if (lose) lose.loseContext();
      }
    }
  } catch {}

  const tzOff = (() => { try { return new Date().getTimezoneOffset(); } catch { return NaN; } })();
  const isUtc = tzOff === 0;
  const mTz = (() => { try { return String(Intl.DateTimeFormat().resolvedOptions().timeZone || ""); } catch { return ""; } })();

  // Bit 11: Hardware specs, UTC timezone & WebGL vendor/renderer coherence
  try {
    const dm = nav.deviceMemory;
    const hc = nav.hardwareConcurrency;
    let hwLie =
      (typeof dm === "number" && (!_nIF(dm) || (dm !== 0.25 && dm !== 0.5 && dm !== 1 && dm !== 2 && dm !== 4 && dm !== 8 && dm !== 16 && dm !== 32 && dm !== 64))) ||
      (typeof hc === "number" && (!_nII(hc) || hc < 1 || hc > 1024));
    if (!hwLie && mTz && /^(?:utc|etc\/utc|etc\/gmt|gmt)$/i.test(mTz) && _nIF(tzOff) && tzOff !== 0) {
      hwLie = true;
    }
    if (!hwLie && webglRenderer) {
      const claimsMob = uI || uA;
      if (
        (claimsMob && /(?:NVIDIA\s+(?:GeForce|RTX|GTX|Quadro|Tesla|TITAN)|RTX\s*\d|GTX\s*\d|Direct3D11|D3D11|Direct3D9|Radeon\s+RX)/i.test(webglRenderer)) ||
        (uI && /Adreno|Mali-|Intel\(R\)|Mesa|llvmpipe|SwiftShader/i.test(webglRenderer)) ||
        (uA && /Apple GPU|Apple M\d/i.test(webglRenderer)) ||
        (/Apple/i.test(webglVendor) && /Direct3D|D3D11|SwiftShader|llvmpipe|Adreno|Mali-/i.test(webglRenderer)) ||
        (/NVIDIA/i.test(webglVendor) && /Apple GPU|Apple M\d|Intel\(R\)|Mali-|Adreno|SwiftShader|llvmpipe/i.test(webglRenderer)) ||
        (/Qualcomm/i.test(webglVendor) && /NVIDIA|GeForce|Apple M\d|SwiftShader|llvmpipe/i.test(webglRenderer)) ||
        (/(?:RTX\s*\d{4}|Radeon\s+RX\s*[6789]\d{3}|Apple\s+M[1-9])/i.test(webglRenderer) && webglMaxTex > 0 && webglMaxTex < 4096)
      ) {
        hwLie = true;
      }
    }
    if (hwLie) { s += 2; f |= STEALTH_FLAGS.HARDWARE_SPEC_LIE; }
  } catch {}

  // Bit 2: Silent OfflineAudioContext zero-invariance (started in parallel above)
  try {
    const rendered = audPromise ? await audPromise : null;
    if (rendered) {
      const ch = rendered.getChannelData(0);
      for (let i = 0; i < ch.length; i++) {
        if (Math.abs(ch[i]) > 1e-12) { s += 2; f |= STEALTH_FLAGS.SILENT_AUDIO_NOISE; break; }
      }
    }
  } catch {}

  // Bit 3: Integer-DPR DOMRect sub-pixel physics (unzoomed + Safari/Gecko 2-box differential)
  try {
    const dpr = win.devicePixelRatio || 1;
    const vvScale = win.visualViewport && typeof win.visualViewport.scale === "number" ? win.visualViewport.scale : 1;
    const rSt = root && typeof win.getComputedStyle === "function" ? win.getComputedStyle(root) : null;
    const zoomed = Boolean(Math.abs(vvScale - 1) > 1e-3 || (rSt && rSt.transform && rSt.transform !== "none") || (rSt && rSt.zoom && Math.abs(parseFloat(rSt.zoom) - 1) > 1e-3));
    if (Math.abs(dpr - Math.round(dpr)) < 1e-6 && root && !zoomed) {
      const mkBox = (top) => {
        const el = document.createElement("div");
        el.style.cssText = `all:initial;position:fixed;left:10px;top:${top}px;width:100px;height:50px;margin:0;padding:0;border:0;visibility:hidden`;
        return el;
      };
      const dv = mkBox(20);
      const useDiff = isSaf || isGecko;
      const dv2 = useDiff ? mkBox(80) : null;
      try {
        root.appendChild(dv);
        if (dv2) root.appendChild(dv2);
        const r = dv.getBoundingClientRect();
        if (useDiff && dv2) {
          const r2 = dv2.getBoundingClientRect();
          const sd = Math.max(Math.abs(r.width - r2.width), Math.abs(r.left - r2.left));
          if (sd > 1e-3 && sd < 1.5) { s += 2; f |= STEALTH_FLAGS.DOMRECT_POISONING; }
        } else if (Math.abs(r.width - 100) < 2 && Math.abs(r.height - 50) < 2 && Math.abs(r.left - 10) < 2 && Math.abs(r.top - 20) < 2) {
          const dl = Math.max(Math.abs(r.left - 10), Math.abs(r.top - 20), Math.abs(r.width - 100), Math.abs(r.height - 50));
          if (dl > 1e-3 && dl < 1.5) { s += 2; f |= STEALTH_FLAGS.DOMRECT_POISONING; }
        }
      } finally {
        try { dv.remove(); } catch {}
        if (dv2) try { dv2.remove(); } catch {}
      }
    }
  } catch {}

  // Bit 10: Web Worker cross-realm consistency (awaited BEFORE RFP/font checks so Worker lies prevent RFP exemption!)
  try {
    const w = await wkPromise;
    if (w && typeof w === "object") {
      const d3Re = /Direct3D11|D3D11|Direct3D9/i;
      const apRe = /Apple GPU|Apple M\d|Intel Iris OpenGL Engine/i;
      const mt = nav.maxTouchPoints || 0;
      const mUp = String((uad && uad.platform) || "");
      const mUpL = mUp.toLowerCase();
      const wUpL = String(w.up || "").toLowerCase();
      const mLg = String(nav.language || "");
      const notBrave = !isBrave;
      const plOk =
        !w.pl ||
        !plat ||
        w.pl === plat ||
        (mt > 0 && ((plat.startsWith("Linux") && w.pl.startsWith("Linux")) || (plat === "MacIntel" && (w.pl === "iPad" || w.pl === "iPhone"))));
      const upOk = !wUpL || !mUpL || wUpL === mUpL || (mt > 0 && mUpL === "linux" && wUpL === "android");
      const lgMis = Boolean(notBrave && w.lg && mLg && primaryLangTag(w.lg) !== primaryLangTag(mLg));
      const dmMis = Boolean(notBrave && w.dm > 0 && typeof nav.deviceMemory === "number" && nav.deviceMemory > 0 && w.dm !== nav.deviceMemory);
      const tzMis = Boolean(w.tz && mTz && w.tz !== mTz);
      const esMis = Boolean(w.es >= 0 && stackState >= 0 && w.es !== stackState);
      const wrMis = Boolean(notBrave && w.wr && webglRenderer && (d3Re.test(webglRenderer) !== d3Re.test(w.wr) || apRe.test(webglRenderer) !== apRe.test(w.wr)));
      if (
        !plOk ||
        (notBrave && w.hw && nav.hardwareConcurrency && w.hw !== nav.hardwareConcurrency) ||
        (w.ua && ua && !workerUaCoherent(ua, w.ua, mt)) ||
        wrMis ||
        (w.wd && !nav.webdriver) ||
        lgMis || dmMis || tzMis || !upOk || esMis
      ) {
        s += 4; f |= STEALTH_FLAGS.WORKER_REALM_CONTRADICTION;
      }
    }
  } catch {}

  // Bit 4: OS platform vs. core system fonts (exempt clean native Firefox RFP)
  const likelyRfp = Boolean(
    isGecko &&
    f === 0 &&
    ((scr && scr.width === win.innerWidth) || nav.hardwareConcurrency === 2 || (isUtc && (nav.hardwareConcurrency === 4 || !webglRenderer)))
  );
  try {
    const up = String((uad && uad.platform) || "");
    const claimsWin = plat.startsWith("Win") || up === "Windows";
    const claimsMac = (plat === "MacIntel" || up === "macOS") && (nav.maxTouchPoints || 0) <= 1;
    if (root && (claimsWin || claimsMac) && !(likelyRfp || (isGecko && f === 0 && canvasRepeatDiff))) {
      const sp = document.createElement("span");
      sp.textContent = "mmmmmmmmmmlliWWWW1234567890";
      sp.style.cssText = "all:initial;position:fixed;left:-9999px;top:0;font-size:72px;white-space:nowrap;visibility:hidden";
      try {
        root.appendChild(sp);
        const mw = (ff) => { sp.style.fontFamily = ff; return sp.offsetWidth; };
        const base = mw("monospace");
        const sw = mw("sans-serif");
        if (base > 0 && sw > 0 && sw !== base && !(mw('"Arial",monospace') === base && mw('"Times New Roman",monospace') === base)) {
          const list = claimsWin
            ? ['"Segoe UI",monospace', '"Tahoma",monospace', '"Consolas",monospace', '"Calibri",monospace']
            : ['"Helvetica Neue",monospace', '"Geneva",monospace', '"Menlo",monospace'];
          let diff = 0;
          for (const ff of list) if (mw(ff) !== base) { diff = 1; break; }
          if (diff === 0) { s += 2; f |= STEALTH_FLAGS.OS_CORE_FONT_LIE; }
        }
      } finally {
        try { sp.remove(); } catch {}
      }
    }
  } catch {}

  // Finalize Canvas2D / WebGL noise with clean native Brave/Safari/Gecko (and Brave plain-HTTP LAN) privacy-farbling exemptions
  const insecureCleanChromium = win.isSecureContext === false && claimsBlink && !isGecko && !isSaf && f === 0;
  const cleanPrivacyBrowser = f === 0 && (isBrave || isGecko || isSaf || (insecureCleanChromium && !canvasRepeatDiff));
  if (webglNoise && !cleanPrivacyBrowser) {
    s += 2; f |= STEALTH_FLAGS.WEBGL_CLEAR_NOISE;
  }
  const cleanDetCanvasFarble = cleanPrivacyBrowser && !canvasRepeatDiff;
  const cleanRfpCanvas = isGecko && f === 0;
  if ((canvasNoise || canvasRepeatDiff) && !cleanDetCanvasFarble && !cleanRfpCanvas) {
    s += canvasRepeatDiff ? 4 : 2;
    f |= STEALTH_FLAGS.CANVAS2D_NOISE;
  }

  return { s, f, plat };
}

function getCachedBrowserStaticProbes() {
  if (_STATIC_PROBE_CACHE && typeof document === "object" && document !== null) {
    const key = document;
    let p = _STATIC_PROBE_CACHE.get(key);
    if (!p) {
      p = runBrowserStaticProbes().catch((err) => {
        _STATIC_PROBE_CACHE.delete(key);
        throw err;
      });
      _STATIC_PROBE_CACHE.set(key, p);
    }
    return p;
  }
  return runBrowserStaticProbes();
}

/**
 * Evaluates 12-bit stealth, anti-detect, driverless CDP, clean-slate headless, and
 * cross-engine browser invariants (CloakBrowser, Patchright, Camoufox, Lightpanda,
 * Nodriver/Zendriver, DrissionPage, Botasaurus, GoLogin, AdsPower, Multilogin, etc.)
 * plus live CDP Runtime.enable & navigator.webdriver.
 * Safe in both browsers and Node.js (zero Node `Buffer` dependency).
 */
async function collectStealthAttestation({
  mode = "off",
  ticket = "",
  publicKey = "",
  telemetry = null,
} = {}) {
  const m = parseAntiStealthMode(mode);
  if (m === "off") return null;
  const thresh = ANTI_STEALTH_THRESHOLDS[m];
  let s = 0;
  let f = 0;
  let plat = "";

  if (telemetry && typeof telemetry === "object") {
    if (telemetry.webdriver || telemetry.cdpRuntimeEnable) {
      throw new Error("AUTOMATION_DENIED");
    }
    if ((telemetry.canvas2dUniqueColors ?? 1) > 1) { s += 2; f |= STEALTH_FLAGS.CANVAS2D_NOISE; }
    if ((telemetry.webglClearUniqueColors ?? 1) > 1) { s += 2; f |= STEALTH_FLAGS.WEBGL_CLEAR_NOISE; }
    if ((telemetry.silentAudioNonZeroSamples ?? 0) > 0) { s += 2; f |= STEALTH_FLAGS.SILENT_AUDIO_NOISE; }
    if (telemetry.domRectSubpixelDrift) { s += 2; f |= STEALTH_FLAGS.DOMRECT_POISONING; }
    if (telemetry.osFontLie) { s += 2; f |= STEALTH_FLAGS.OS_CORE_FONT_LIE; }
    if (telemetry.d3d11ExtMismatch) { s += 1; f |= STEALTH_FLAGS.D3D11_EXT_MISMATCH; }
    if (telemetry.engineIdentityContradiction) { s += 4; f |= STEALTH_FLAGS.ENGINE_IDENTITY_CONTRADICTION; }
    if (telemetry.uaDataLie) { s += 4; f |= STEALTH_FLAGS.UA_DATA_LIE; }
    if (telemetry.automationRuntimeArtifact) { s += 4; f |= STEALTH_FLAGS.AUTOMATION_RUNTIME_ARTIFACT; }
    if (telemetry.mediaGeometryLie) { s += 2; f |= STEALTH_FLAGS.MEDIA_GEOMETRY_LIE; }
    if (telemetry.workerRealmContradiction) { s += 4; f |= STEALTH_FLAGS.WORKER_REALM_CONTRADICTION; }
    if (telemetry.hardwareSpecLie) { s += 2; f |= STEALTH_FLAGS.HARDWARE_SPEC_LIE; }
    plat = String(telemetry.platform || "").slice(0, 64);
  } else if (typeof document !== "undefined") {
    const nav = typeof navigator !== "undefined" ? navigator : {};
    if (nav.webdriver) {
      throw new Error("AUTOMATION_DENIED");
    }
    if (m === "strict") {
      let cdpHit = false;
      const pd = _gopd(Error, "prepareStackTrace");
      if (pd && (!pd.writable || pd.get || pd.set)) {
        throw new Error("AUTOMATION_DENIED");
      }
      const orig = pd ? Error.prepareStackTrace : undefined;
      try {
        Error.prepareStackTrace = () => { cdpHit = true; return ""; };
        console.debug(new Error());
      } catch {} finally {
        try {
          if (pd) Error.prepareStackTrace = orig;
          else delete Error.prepareStackTrace;
        } catch {}
      }
      if (cdpHit) throw new Error("AUTOMATION_DENIED");
    }
    const base = await getCachedBrowserStaticProbes();
    s = base.s;
    f = base.f;
    plat = base.plat;
  }

  if (s >= thresh) {
    throw new Error("STEALTH_BROWSER_DENIED");
  }
  if (String(ticket).includes("|") || String(publicKey).includes("|") || plat.includes("|")) {
    throw new Error("STEALTH_ATTEST_INVALID");
  }
  const d = await sha256HexClient(`VS_ATTEST_V1|${ticket}|${publicKey}|${s}|${f}|${plat}`);
  return { s, f, p: plat, d };
}

function osPairCoherent(uaOs, chOrJsOs) {
  if (!uaOs || !chOrJsOs || uaOs === chOrJsOs) return true;
  if (uaOs === "android" && chOrJsOs === "linux") return true;
  if (uaOs === "linux" && chOrJsOs === "android") return true; // Android Desktop-Site mode
  if ((uaOs === "mac" && chOrJsOs === "ios") || (uaOs === "ios" && chOrJsOs === "mac")) return true; // iPadOS/iOS Desktop-Mode
  return false;
}

async function verifyStealthAttestation({
  mode = "off",
  headers = {},
  attest = null,
  ticket = "",
  publicKey = "",
} = {}) {
  const m = parseAntiStealthMode(mode);
  if (m === "off") return { ok: true };
  const lower = Object.create(null);
  let hasCrawlerHeader = false;
  for (const [k, v] of Object.entries(headers || {})) {
    const kl = k.toLowerCase();
    const sv = String(v ?? "");
    lower[kl] = kl in lower ? `${lower[kl]}, ${sv}` : sv;
    if (!hasCrawlerHeader && kl.startsWith("x-")) {
      for (const prefix of STEALTH_CRAWLER_HEADER_PREFIXES) {
        if (kl.startsWith(prefix)) { hasCrawlerHeader = true; break; }
      }
    }
  }
  const ua = lower["user-agent"] || "";
  const chUa = lower["sec-ch-ua"] || "";
  const chPlat = lower["sec-ch-ua-platform"] || "";
  const fUa = osFamilyFromStr(ua);
  const fCh = osFamilyFromStr(chPlat);

  if (ua && chPlat) {
    if (fUa && fCh && !osPairCoherent(fUa, fCh)) throw new Error("STEALTH_BROWSER_DENIED");
  }
  if (m === "strict" || m === "balanced") {
    if (hasCrawlerHeader) throw new Error("AUTOMATION_DENIED");
    if ((ua && STEALTH_AUTOMATION_UA_RE.test(ua)) || (chUa && STEALTH_AUTOMATION_UA_RE.test(chUa))) {
      throw new Error("AUTOMATION_DENIED");
    }
    const chromeM = /(?:Chrome|Chromium)\/(\d+)/i.exec(ua);
    if (m === "strict" && chromeM) {
      const uaMaj = Number(chromeM[1]);
      if (uaMaj >= 115 && chUa.includes('" Not A;Brand";v="99"')) {
        throw new Error("STEALTH_BROWSER_DENIED");
      }
      if (chUa && uaMaj >= 70) {
        const chBrandM = /"(?:Chromium|Google Chrome)";\s*v="(\d+)"/i.exec(chUa);
        if (chBrandM) {
          const chMaj = Number(chBrandM[1]);
          if (_nIF(chMaj) && chMaj >= 70 && Math.abs(uaMaj - chMaj) >= 2) {
            throw new Error("STEALTH_BROWSER_DENIED");
          }
        }
      }
    }
  }
  if (!attest) {
    if (m === "strict") throw new Error("STEALTH_ATTEST_REQUIRED");
    return { ok: true };
  }
  if (
    typeof attest !== "object" ||
    !_nII(attest.s) || attest.s < 0 || attest.s > 10_000 ||
    !_nII(attest.f) || attest.f < 0 || attest.f > STEALTH_FLAG_MASK ||
    attest.s < minScoreForAttestFlags(attest.f) ||
    typeof attest.p !== "string" || attest.p.length > 64 || attest.p.includes("|") ||
    String(ticket).includes("|") || String(publicKey).includes("|") ||
    typeof attest.d !== "string" || !/^[0-9a-f]{64}$/i.test(attest.d)
  ) {
    throw new Error("STEALTH_ATTEST_INVALID");
  }
  if (attest.s >= ANTI_STEALTH_THRESHOLDS[m]) {
    throw new Error("STEALTH_BROWSER_DENIED");
  }
  const expected = await sha256HexClient(`VS_ATTEST_V1|${ticket}|${publicKey}|${attest.s}|${attest.f}|${attest.p}`);
  if (!ctEqualHex(attest.d.toLowerCase(), expected)) {
    throw new Error("STEALTH_ATTEST_INVALID");
  }
  const fJs = osFamilyFromStr(attest.p);
  if (m === "strict" && !fJs && (fUa === "win" || fUa === "mac" || fUa === "linux")) {
    throw new Error("STEALTH_BROWSER_DENIED");
  }
  if (fJs) {
    if (fUa && !osPairCoherent(fUa, fJs)) throw new Error("STEALTH_BROWSER_DENIED");
    if (fCh && !osPairCoherent(fCh, fJs)) throw new Error("STEALTH_BROWSER_DENIED");
  }
  return { ok: true, score: attest.s, flags: attest.f };
}

function parseClientVspk(buf) {
  const b = toUint8Array(buf);
  if (
    b.byteLength < 36 ||
    b[0] !== 0x56 || // 'V'
    b[1] !== 0x53 || // 'S'
    b[2] !== 0x50 || // 'P'
    b[3] !== 0x4b    // 'K'
  ) {
    throw new Error("BAD_VSPK");
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const version = dv.getUint8(4);
  const cipherId = dv.getUint8(5);
  const hdrLen = dv.getUint16(6, true);
  if (version !== 1 || (cipherId !== 1 && cipherId !== 2) || 36 + hdrLen > b.byteLength) {
    throw new Error("BAD_VSPK_HEADER");
  }
  // Copy into fresh ArrayBuffer-backed Uint8Arrays so SharedArrayBuffer-backed inputs work in WebCrypto
  const iv = new Uint8Array(b.subarray(8, 20));
  const tag = new Uint8Array(b.subarray(20, 36));
  const hdrSlice = new Uint8Array(b.subarray(36, 36 + hdrLen));
  let header;
  try {
    header = JSON.parse(UTF8_DEC.decode(hdrSlice));
  } catch {
    throw new Error("BAD_VSPK_HEADER");
  }
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new Error("BAD_VSPK_HEADER");
  }
  const ciphertext = b.subarray(36 + hdrLen);
  return { version, cipherId, iv, tag, header, ciphertext };
}

async function verifyGrantEd25519Client(grant, authorityPublicKeySpkiB64) {
  const pubSpkiB64 =
    typeof authorityPublicKeySpkiB64 === "string"
      ? authorityPublicKeySpkiB64.replace(/[\t\n\r ]+/g, "")
      : "";
  if (!grant || typeof grant.token !== "string" || !pubSpkiB64) {
    throw new Error("MISSING_GRANT_SIGNATURE_KEY");
  }
  if (/\s/.test(grant.token)) {
    throw new Error("MALFORMED_GRANT_TOKEN");
  }
  const parts = grant.token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error("MALFORMED_GRANT_TOKEN");
  }
  const [bodyB64, sigB64] = parts;
  const verifyKey = await getSubtle().importKey(
    "spki",
    base64UrlToBytes(pubSpkiB64),
    { name: "Ed25519" },
    false,
    ["verify"]
  );
  const valid = await getSubtle().verify(
    { name: "Ed25519" },
    verifyKey,
    base64UrlToBytes(sigB64),
    UTF8_ENC.encode(bodyB64)
  );
  if (!valid) {
    throw new Error("BAD_GRANT_SIGNATURE");
  }
  let claims;
  try {
    claims = JSON.parse(UTF8_DEC.decode(base64UrlToBytes(bodyB64)));
  } catch {
    throw new Error("MALFORMED_GRANT_CLAIMS");
  }
  if (
    !claims ||
    typeof claims !== "object" ||
    Array.isArray(claims) ||
    typeof claims.v !== "string" ||
    typeof claims.jti !== "string" ||
    !claims.jti ||
    typeof claims.sub !== "string" ||
    typeof claims.act !== "string" ||
    typeof claims.prd !== "string" ||
    !VALID_SUITE_PRODUCTS.has(claims.prd) ||
    typeof claims.aid !== "string" ||
    typeof claims.org !== "string" ||
    !Number.isFinite(claims.iat) ||
    !Number.isFinite(claims.exp) ||
    typeof claims.wmId !== "string" ||
    (claims.ecdh !== null &&
      claims.ecdh !== undefined &&
      (typeof claims.ecdh !== "object" ||
        Array.isArray(claims.ecdh) ||
        typeof claims.ecdh.serverPublicKeySpkiB64 !== "string" ||
        typeof claims.ecdh.wrapIvB64 !== "string" ||
        typeof claims.ecdh.wrappedKeyWithTagB64 !== "string"))
  ) {
    throw new Error("MALFORMED_GRANT_CLAIMS");
  }
  if (claims.ecdh === undefined) {
    claims.ecdh = null;
  }
  if (claims.exp <= Date.now()) {
    throw new Error("LEASE_EXPIRED");
  }
  return claims;
}

async function createBrowserEphemeralSession({ antiStealth = "off", ticket = "", telemetry = null } = {}) {
  const kp = await getSubtle().generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const spki = new Uint8Array(await getSubtle().exportKey("spki", kp.publicKey));
  const publicKeySpkiB64 = bytesToBase64Url(spki);
  const attest = await collectStealthAttestation({
    mode: antiStealth,
    ticket,
    publicKey: publicKeySpkiB64,
    telemetry,
  });
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    privateKeyExtractable: kp.privateKey.extractable,
    publicKeySpkiB64,
    attest,
  };
}

async function unsealVspkClient({
  vspkBytes,
  grant,
  session,
  expectedProduct,
  expectedOrigin,
  authorityPublicKeySpkiB64,
  antiStealth = "off",
  telemetry = null,
}) {
  if (parseAntiStealthMode(antiStealth) !== "off") {
    await collectStealthAttestation({
      mode: antiStealth,
      ticket: grant?.claims?.jti || grant?.jti || "",
      publicKey: session?.publicKeySpkiB64 || "",
      telemetry,
    });
  }
  const { cipherId, iv, tag, header, ciphertext } = parseClientVspk(vspkBytes);
  if (cipherId !== 1) {
    throw new Error("UNSUPPORTED_WEBCRYPTO_CIPHER");
  }
  const claims = await verifyGrantEd25519Client(grant, authorityPublicKeySpkiB64);

  if (header.domain !== expectedProduct || claims.prd !== expectedProduct) {
    throw new Error("DOMAIN_MISMATCH");
  }
  if (header.assetId !== claims.aid) {
    throw new Error("ASSET_MISMATCH");
  }
  if (expectedOrigin !== undefined && (header.origin !== expectedOrigin || claims.org !== expectedOrigin)) {
    throw new Error("ORIGIN_DENIED");
  }
  if (claims.exp <= Date.now()) {
    throw new Error("LEASE_EXPIRED");
  }
  if (
    !claims.ecdh ||
    typeof claims.ecdh.serverPublicKeySpkiB64 !== "string" ||
    typeof claims.ecdh.wrapIvB64 !== "string" ||
    typeof claims.ecdh.wrappedKeyWithTagB64 !== "string" ||
    typeof claims.jti !== "string"
  ) {
    throw new Error("MALFORMED_GRANT_CLAIMS");
  }

  const sub = getSubtle();
  const serverPub = await sub.importKey(
    "spki",
    base64UrlToBytes(claims.ecdh.serverPublicKeySpkiB64),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await sub.deriveBits({ name: "ECDH", public: serverPub }, session.privateKey, 256);
  const hkdfBase = await sub.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  new Uint8Array(sharedBits).fill(0);

  const wrapInfo = UTF8_ENC.encode(`VS_ECDH_WRAP_V1|${claims.prd}|${claims.aid}|${claims.org}`);
  const wrapKey = await sub.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: UTF8_ENC.encode(claims.jti), info: wrapInfo },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["unwrapKey"]
  );

  const contentKey = await sub.unwrapKey(
    "raw",
    base64UrlToBytes(claims.ecdh.wrappedKeyWithTagB64),
    wrapKey,
    {
      name: "AES-GCM",
      iv: base64UrlToBytes(claims.ecdh.wrapIvB64),
      additionalData: wrapInfo,
      tagLength: 128,
    },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const aad = UTF8_ENC.encode(`VSPK1|${header.domain}|${header.assetId}|${header.origin}`);
  const plainAb = await sub.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    contentKey,
    concatBytes(ciphertext, tag)
  );
  return new Uint8Array(plainAb);
}

module.exports = {
  STEALTH_FLAGS,
  STEALTH_FLAG_MASK,
  parseAntiStealthMode,
  collectStealthAttestation,
  verifyStealthAttestation,
  createBrowserEphemeralSession,
  verifyGrantEd25519Client,
  unsealVspkClient,
  bytesToBase64Url,
  base64UrlToBytes,
};
