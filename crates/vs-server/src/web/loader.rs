//! Shell HTML builder, CSP policy, and closure-scoped WebCrypto JS loader runtime.

pub(super) const SHELL_CSP: &str = "default-src 'self'; script-src 'self' blob:; style-src 'self' 'unsafe-inline' blob:; img-src 'self' data: blob:; font-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn build_shell_html(site_id: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title></head><body><div id=\"app\"></div>\
         <script type=\"module\" src=\"/__vibeslayer/loader.js\"></script></body></html>",
        escape_html(site_id)
    )
}

// Closure-scoped non-extractable WebCrypto keys — ZERO global `window.__VS_MANIFEST__` leak (CRIT-01)
// Per-token cache clears rejected promises so transient errors never poison future calls (Loop 3 HIGH-2)
const LOADER_JS: &str = r#"(() => {
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toB64 = (u) => {
    let bin = '';
    const chunk = 8192;
    for (let i = 0; i < u.length; i += chunk) {
      bin += String.fromCharCode(...u.subarray(i, i + chunk));
    }
    return btoa(bin);
  };
  const leasesByToken = new Map();
  const liveLeaseEntries = new Set();
  const activeScriptBlobUrls = new Set();
  const activeRawBlobUrls = new Set();
  const activeScriptEls = new Set();
  let leaseSealed = false;
  let pendingSingleUseBearer = null;

  function wipeKeyMap(km) {
    if (!km) return;
    for (const meta of km.values()) {
      try { if (meta && meta.aad) meta.aad.fill(0); } catch (_) {}
    }
    km.clear();
  }

  function retireLeaseEntry(entry) {
    if (!entry) return;
    entry.retired = true;
    if (entry.active === 0 && entry.keys) {
      wipeKeyMap(entry.keys);
      entry.keys = null;
      liveLeaseEntries.delete(entry);
    }
  }

  function sealLease() {
    leaseSealed = true;
    pendingSingleUseBearer = null;
    leasesByToken.clear();
    for (const entry of liveLeaseEntries) {
      entry.retired = true;
      wipeKeyMap(entry.keys);
      entry.keys = null;
    }
    liveLeaseEntries.clear();
    for (const u of activeScriptBlobUrls) {
      try { URL.revokeObjectURL(u); } catch (_) {}
    }
    activeScriptBlobUrls.clear();
    for (const u of activeRawBlobUrls) {
      try { URL.revokeObjectURL(u); } catch (_) {}
    }
    activeRawBlobUrls.clear();
    for (const el of activeScriptEls) {
      try { el.remove(); } catch (_) {}
    }
    activeScriptEls.clear();
    return true;
  }

  function readStorage(key) {
    try { return sessionStorage.getItem(key) || null; } catch (_) { return null; }
  }
  function writeStorage(key, val) {
    try {
      if (val === null || val === undefined) sessionStorage.removeItem(key);
      else sessionStorage.setItem(key, val);
    } catch (_) {}
  }

  function consumeInitialBearerOnce() {
    if (pendingSingleUseBearer) {
      const tok = pendingSingleUseBearer;
      pendingSingleUseBearer = null;
      return tok;
    }
    try {
      const rawHash = String(location.hash || '').replace(/^#/, '');
      if (rawHash) {
        const params = new URLSearchParams(rawHash);
        const hashTok = params.get('vs_token');
        if (hashTok) {
          writeStorage('vs_token', null);
          params.delete('vs_token');
          const rest = params.toString();
          history.replaceState(null, '', location.pathname + location.search + (rest ? `#${rest}` : ''));
          return hashTok;
        }
      }
    } catch (_) {}
    const legacySingleUse = readStorage('vs_token');
    if (legacySingleUse) {
      writeStorage('vs_token', null);
      return legacySingleUse;
    }
    return null;
  }

  async function requestLeaseWithHeaders(extraHeaders) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const headers = Object.assign({ 'Content-Type': 'application/json' }, extraHeaders);
    const res = await fetch('/__vibeslayer/lease', {
      method: 'POST', headers,
      body: JSON.stringify({ client_pub_b64: toB64(pubRaw) })
    });
    return { res, kp, pubRaw };
  }

  async function initLease(explicitToken) {
    if (leaseSealed) throw new Error('lease sealed');
    let attempt;
    if (explicitToken) {
      attempt = await requestLeaseWithHeaders({ 'Authorization': `Bearer ${explicitToken}` });
    } else {
      const singleUseTok = consumeInitialBearerOnce();
      const storedResume = readStorage('vs_resume');
      if (singleUseTok) {
        try {
          attempt = await requestLeaseWithHeaders({ 'Authorization': `Bearer ${singleUseTok}` });
        } catch (err) {
          if (!leaseSealed && !pendingSingleUseBearer) pendingSingleUseBearer = singleUseTok;
          throw err;
        }
        if ((attempt.res.status === 503 || attempt.res.status === 429 || attempt.res.status === 500) && !leaseSealed && !pendingSingleUseBearer) {
          pendingSingleUseBearer = singleUseTok;
        } else if (attempt.res.status === 409 && storedResume) {
          attempt = await requestLeaseWithHeaders({ 'X-VibeSlayer-Resume': storedResume });
        }
      } else if (storedResume) {
        attempt = await requestLeaseWithHeaders({ 'X-VibeSlayer-Resume': storedResume });
        if (attempt.res.status === 401 || attempt.res.status === 403) {
          writeStorage('vs_resume', null);
        }
      } else {
        attempt = await requestLeaseWithHeaders({});
      }
    }
    const { res, kp, pubRaw } = attempt;
    if (!res.ok) throw new Error(`lease failed: ${res.status}`);
    const lease = await res.json();
    if (lease.resume_token) {
      writeStorage('vs_resume', lease.resume_token);
      writeStorage('vs_token', null);
    }
    const srvRaw = b64(lease.server_pub_b64);
    const srvPub = await crypto.subtle.importKey('raw', srvRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: srvPub }, kp.privateKey, 256);
    const infoPrefix = new TextEncoder().encode(lease.hkdf_info);
    const boundInfo = new Uint8Array(infoPrefix.length + pubRaw.length + srvRaw.length);
    boundInfo.set(infoPrefix, 0);
    boundInfo.set(pubRaw, infoPrefix.length);
    boundInfo.set(srvRaw, infoPrefix.length + pubRaw.length);
    let pt;
    try {
      const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      const wrapKey = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: b64(lease.hkdf_salt_b64), info: boundInfo },
        hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
      );
      pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64(lease.manifest_nonce_b64), additionalData: infoPrefix },
        wrapKey, b64(lease.manifest_ct_b64)
      );
    } finally {
      try { new Uint8Array(shared).fill(0); } catch (_) {}
      try { boundInfo.fill(0); } catch (_) {}
    }
    const ptBytes = new Uint8Array(pt);
    let entries;
    try {
      entries = JSON.parse(new TextDecoder().decode(ptBytes));
    } finally {
      ptBytes.fill(0);
    }
    const keys = new Map();
    for (const e of entries) {
      const rawKey = b64(e.asset_key_b64);
      let ck;
      try {
        ck = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
      } finally {
        rawKey.fill(0);
      }
      const etag = String(e.etag || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 16);
      keys.set(e.path, { key: ck, aad: b64(e.aad_b64), contentType: e.content_type, etag });
    }
    if (leaseSealed) {
      wipeKeyMap(keys);
      throw new Error('lease sealed');
    }
    return keys;
  }

  function getLeaseEntryForToken(token) {
    if (leaseSealed) return Promise.reject(new Error('lease sealed'));
    const cacheKey = token ? `tok:${token}` : 'session';
    let entry = leasesByToken.get(cacheKey);
    if (!entry) {
      if (leasesByToken.size >= 64) {
        const oldestKey = leasesByToken.keys().next().value;
        const oldestEntry = leasesByToken.get(oldestKey);
        leasesByToken.delete(oldestKey);
        retireLeaseEntry(oldestEntry);
      }
      entry = { keys: null, active: 0, retired: false, promise: null };
      entry.promise = initLease(token).then(
        (keys) => {
          if (leaseSealed || entry.retired) {
            wipeKeyMap(keys);
            throw new Error('lease sealed');
          }
          entry.keys = keys;
          liveLeaseEntries.add(entry);
          return entry;
        },
        (err) => {
          if (leasesByToken.get(cacheKey) === entry) leasesByToken.delete(cacheKey);
          liveLeaseEntries.delete(entry);
          throw err;
        }
      );
      leasesByToken.set(cacheKey, entry);
    }
    return entry.promise;
  }

  function getKeysForToken(token) {
    return getLeaseEntryForToken(token).then((entry) => entry.keys);
  }

  function normalizeBundlePath(rawPath, baseDir = '') {
    const trimmed = String(rawPath || '').trim();
    if (!trimmed || /^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(trimmed)) return null;
    const withoutQuery = trimmed.split(/[?#]/)[0];
    if (!withoutQuery) return null;
    const combined = withoutQuery.startsWith('/')
      ? withoutQuery.slice(1)
      : (baseDir ? `${baseDir}/${withoutQuery}` : withoutQuery);
    const out = [];
    for (const seg of combined.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        if (out.length === 0) return null;
        out.pop();
      } else {
        out.push(seg);
      }
    }
    return out.length > 0 ? out.join('/') : null;
  }

  function dirnameOf(bundlePath) {
    const idx = bundlePath.lastIndexOf('/');
    return idx >= 0 ? bundlePath.slice(0, idx) : '';
  }

  async function decryptAsset(assetPath, token, opts) {
    if (leaseSealed) throw new Error('lease sealed');
    const entry = await getLeaseEntryForToken(token);
    if (leaseSealed || !entry.keys) throw new Error('lease sealed');
    entry.active += 1;
    let aadCopy = null;
    try {
      const keys = entry.keys;
      const clean = normalizeBundlePath(assetPath, '') || String(assetPath || '').replace(/^\/+/, '');
      const meta = keys.get(clean);
      if (!meta) throw new Error(`asset not leased: ${clean}`);
      aadCopy = new Uint8Array(meta.aad);
      const qs = meta.etag ? `?v=${meta.etag}` : '';
      const encodedPath = clean.split('/').map(encodeURIComponent).join('/');
      const res = await fetch(`/assets/${encodedPath}${qs}`);
      if (!res.ok) throw new Error(`fetch failed: ${res.status}`);
      if (leaseSealed) throw new Error('lease sealed');
      const blob = new Uint8Array(await res.arrayBuffer());
      if (leaseSealed) throw new Error('lease sealed');
      const iv = new Uint8Array(blob.subarray(0, 12));
      const ct = blob.subarray(12);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadCopy }, meta.key, ct);
      const plainBytes = new Uint8Array(plain);
      if (leaseSealed) {
        plainBytes.fill(0);
        throw new Error('lease sealed');
      }
      if (opts && opts.burn === true) {
        try { meta.aad.fill(0); } catch (_) {}
        keys.delete(clean);
      }
      return { bytes: plainBytes, contentType: meta.contentType };
    } finally {
      if (aadCopy) { try { aadCopy.fill(0); } catch (_) {} }
      entry.active -= 1;
      if (entry.retired && entry.active === 0 && entry.keys) {
        wipeKeyMap(entry.keys);
        entry.keys = null;
        liveLeaseEntries.delete(entry);
      }
    }
  }

  Object.defineProperty(window, 'vibeSlayerDecryptAsset', {
    value: decryptAsset,
    writable: false,
    configurable: false
  });
  Object.defineProperty(window, 'vibeSlayerSeal', {
    value: sealLease,
    writable: false,
    configurable: false
  });

  async function autoRenderIndex() {
    const mount = typeof document !== 'undefined' ? document.getElementById('app') : null;
    if (!mount) return;
    try {
      const keys = await getKeysForToken(undefined);
      if (!keys.has('index.html')) return;

      const decCache = new Map();
      const rawBlobUrls = new Map();
      const jsBlobUrls = new Map();

      const getDecrypted = (p) => {
        let pr = decCache.get(p);
        if (!pr) {
          pr = decryptAsset(p, undefined);
          decCache.set(p, pr);
        }
        return pr;
      };

      const ensureRawBlobUrl = async (p, fallbackMime) => {
        if (rawBlobUrls.has(p)) return rawBlobUrls.get(p);
        const dec = await getDecrypted(p);
        if (leaseSealed) throw new Error('lease sealed');
        const url = URL.createObjectURL(
          new Blob([dec.bytes], { type: dec.contentType || fallbackMime || 'application/octet-stream' })
        );
        rawBlobUrls.set(p, url);
        activeRawBlobUrls.add(url);
        return url;
      };

      const scanRelativeImportSpans = (code) => {
        // Strictly O(N) syntax-aware ESM specifier scanner: skips strings, template literals, and comments so
        // values like `export const label = "from './theme.js'"` are never rewritten while arbitrarily large
        // formatted or minified import/export clauses are handled in linear time.
        const spans = [];
        const n = code.length;
        const isIdentStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
        const isIdentCont = (c) => isIdentStart(c) || (c >= 48 && c <= 57);
        const skipWsAndComments = (pos) => {
          while (pos < n) {
            const c = code.charCodeAt(pos);
            if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 160) { pos++; continue; }
            if (c === 47 && pos + 1 < n) {
              const nx = code.charCodeAt(pos + 1);
              if (nx === 47) {
                pos += 2;
                while (pos < n && code.charCodeAt(pos) !== 10 && code.charCodeAt(pos) !== 13) pos++;
                continue;
              }
              if (nx === 42) {
                const close = code.indexOf('*/', pos + 2);
                pos = close < 0 ? n : close + 2;
                continue;
              }
            }
            break;
          }
          return pos;
        };
        const readQuoted = (pos) => {
          const q = code.charCodeAt(pos);
          if (q !== 34 && q !== 39) return null;
          let j = pos + 1;
          while (j < n) {
            const c = code.charCodeAt(j);
            if (c === 92) { j += 2; continue; }
            if (c === 10 || c === 13) return null;
            if (c === q) return { start: pos + 1, end: j, next: j + 1, spec: code.slice(pos + 1, j) };
            j++;
          }
          return null;
        };
        const regexPreKeywords = new Set([
          'return', 'throw', 'case', 'in', 'instanceof', 'typeof', 'void',
          'delete', 'new', 'yield', 'await', 'else', 'do'
        ]);
        const braceExprKeywords = new Set([
          'return', 'throw', 'case', 'in', 'instanceof', 'typeof', 'void',
          'delete', 'new', 'yield', 'await'
        ]);
        const declKeywords = new Set(['var', 'let', 'const']);
        const skipRegexLiteral = (pos) => {
          let inClass = false;
          while (pos < n) {
            const rc = code.charCodeAt(pos);
            if (rc === 92) { pos += 2; continue; }
            if (rc === 10 || rc === 13) return pos;
            if (rc === 91) { inClass = true; pos++; continue; }
            if (rc === 93) { inClass = false; pos++; continue; }
            if (rc === 47 && !inClass) {
              pos++;
              while (pos < n && isIdentCont(code.charCodeAt(pos))) pos++;
              return pos;
            }
            pos++;
          }
          return n;
        };
        let i = 0;
        let inClause = false;
        let prevDot = false;
        let exprAllowed = true;
        let braceStartsExpr = false;
        let bracketDepth = 0;
        let pendingForParen = false;
        const ternaryStack = [];
        const parenStack = [];
        const braceExprStack = [];
        const tmplBraceStack = [];
        const topParen = () => (parenStack.length > 0 ? parenStack[parenStack.length - 1] : null);
        const setForPrevTarget = (val) => {
          const tp = topParen();
          if (tp && tp.isFor) tp.prevTarget = val;
        };
        const skipTemplateSegment = (pos) => {
          while (pos < n) {
            const tc = code.charCodeAt(pos);
            if (tc === 92) { pos += 2; continue; }
            if (tc === 96) { exprAllowed = false; braceStartsExpr = false; return pos + 1; }
            if (tc === 36 && pos + 1 < n && code.charCodeAt(pos + 1) === 123) {
              tmplBraceStack.push(0);
              exprAllowed = true;
              braceStartsExpr = true;
              return pos + 2;
            }
            pos++;
          }
          return n;
        };
        while (i < n) {
          const c = code.charCodeAt(i);
          if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12) { i++; continue; }
          if (c === 47) {
            if (i + 1 < n) {
              const nx = code.charCodeAt(i + 1);
              if (nx === 47) {
                i += 2;
                while (i < n && code.charCodeAt(i) !== 10 && code.charCodeAt(i) !== 13) i++;
                continue;
              }
              if (nx === 42) {
                const close = code.indexOf('*/', i + 2);
                i = close < 0 ? n : close + 2;
                continue;
              }
            }
            pendingForParen = false;
            setForPrevTarget(false);
            if (exprAllowed) {
              i = skipRegexLiteral(i + 1);
              prevDot = false;
              exprAllowed = false;
              braceStartsExpr = false;
              continue;
            }
            prevDot = false;
            exprAllowed = true;
            braceStartsExpr = true;
            i++;
            continue;
          }
          if (c === 34 || c === 39) {
            const qs = readQuoted(i);
            i = qs ? qs.next : i + 1;
            prevDot = false;
            exprAllowed = false;
            braceStartsExpr = false;
            pendingForParen = false;
            setForPrevTarget(false);
            continue;
          }
          if (c === 96) {
            i = skipTemplateSegment(i + 1);
            prevDot = false;
            pendingForParen = false;
            setForPrevTarget(false);
            continue;
          }
          if (c === 40) {
            parenStack.push({ isFor: pendingForParen, seenSemi: false, seenOf: false, prevTarget: false });
            pendingForParen = false;
            prevDot = false;
            exprAllowed = true;
            braceStartsExpr = true;
            i++;
            continue;
          }
          if (c === 41) {
            if (parenStack.length > 0) parenStack.pop();
            pendingForParen = false;
            prevDot = false;
            exprAllowed = false;
            braceStartsExpr = false;
            setForPrevTarget(false);
            i++;
            continue;
          }
          if (c === 123) {
            braceExprStack.push(braceStartsExpr);
            if (tmplBraceStack.length > 0) tmplBraceStack[tmplBraceStack.length - 1]++;
            pendingForParen = false;
            prevDot = false;
            exprAllowed = true;
            braceStartsExpr = false;
            setForPrevTarget(false);
            i++;
            continue;
          }
          if (c === 125) {
            pendingForParen = false;
            if (tmplBraceStack.length > 0 && tmplBraceStack[tmplBraceStack.length - 1] === 0) {
              tmplBraceStack.pop();
              i = skipTemplateSegment(i + 1);
              prevDot = false;
              setForPrevTarget(false);
              continue;
            }
            if (tmplBraceStack.length > 0) tmplBraceStack[tmplBraceStack.length - 1]--;
            const wasExprBrace = braceExprStack.length > 0 ? braceExprStack.pop() : false;
            prevDot = false;
            exprAllowed = !wasExprBrace;
            braceStartsExpr = false;
            setForPrevTarget(true);
            i++;
            continue;
          }
          if (c === 59) {
            inClause = false;
            prevDot = false;
            exprAllowed = true;
            braceStartsExpr = false;
            pendingForParen = false;
            const tp = topParen();
            if (tp && tp.isFor) { tp.seenSemi = true; tp.prevTarget = false; }
            i++;
            continue;
          }
          if (c === 58) {
            pendingForParen = false;
            prevDot = false;
            exprAllowed = true;
            const inObjLiteral = braceExprStack.length > 0 && braceExprStack[braceExprStack.length - 1];
            const topTern = ternaryStack.length > 0 ? ternaryStack[ternaryStack.length - 1] : null;
            if (
              topTern &&
              topTern[0] === parenStack.length &&
              topTern[1] === braceExprStack.length &&
              topTern[2] === bracketDepth
            ) {
              ternaryStack.pop();
              braceStartsExpr = true;
            } else {
              braceStartsExpr = inObjLiteral;
            }
            setForPrevTarget(false);
            i++;
            continue;
          }
          if (c === 63) {
            pendingForParen = false;
            setForPrevTarget(false);
            const nextC = i + 1 < n ? code.charCodeAt(i + 1) : 0;
            const afterDot = i + 2 < n ? code.charCodeAt(i + 2) : 0;
            if (nextC === 46 && !(afterDot >= 48 && afterDot <= 57)) {
              prevDot = true;
              exprAllowed = false;
              braceStartsExpr = false;
              i += 2;
              continue;
            }
            if (nextC === 63) {
              prevDot = false;
              exprAllowed = true;
              braceStartsExpr = true;
              i += 2;
              continue;
            }
            prevDot = false;
            exprAllowed = true;
            braceStartsExpr = true;
            ternaryStack.push([parenStack.length, braceExprStack.length, bracketDepth]);
            i++;
            continue;
          }
          if (c === 46) { prevDot = true; exprAllowed = false; braceStartsExpr = false; pendingForParen = false; setForPrevTarget(false); i++; continue; }
          if (isIdentStart(c)) {
            const start = i;
            i++;
            while (i < n && isIdentCont(code.charCodeAt(i))) i++;
            const word = code.slice(start, i);
            const wasDot = prevDot;
            prevDot = false;
            if (!wasDot && word === 'for') {
              pendingForParen = true;
            } else if (!(!wasDot && word === 'await' && pendingForParen)) {
              pendingForParen = false;
            }
            const tp = topParen();
            const isForOfOp = !wasDot && word === 'of' && tp && tp.isFor && !tp.seenSemi && !tp.seenOf && tp.prevTarget;
            if (isForOfOp) {
              tp.seenOf = true;
              tp.prevTarget = false;
              exprAllowed = true;
              braceStartsExpr = true;
              continue;
            }
            if (tp && tp.isFor) {
              tp.prevTarget = wasDot || (!declKeywords.has(word) && !regexPreKeywords.has(word));
            }
            exprAllowed = !wasDot && regexPreKeywords.has(word);
            braceStartsExpr = !wasDot && braceExprKeywords.has(word);
            if (wasDot) continue;
            if (word === 'import') {
              const p = skipWsAndComments(i);
              const pc = p < n ? code.charCodeAt(p) : 0;
              if (pc === 34 || pc === 39) {
                const qs = readQuoted(p);
                if (qs) {
                  if (qs.spec.startsWith('./') || qs.spec.startsWith('../')) spans.push(qs);
                  i = qs.next;
                  inClause = false;
                  exprAllowed = false;
                  braceStartsExpr = false;
                  continue;
                }
              } else if (pc === 40) {
                const p2 = skipWsAndComments(p + 1);
                const qs = p2 < n ? readQuoted(p2) : null;
                if (qs) {
                  const p3 = skipWsAndComments(qs.next);
                  if (p3 < n && code.charCodeAt(p3) === 41) {
                    if (qs.spec.startsWith('./') || qs.spec.startsWith('../')) spans.push(qs);
                    i = p3 + 1;
                    exprAllowed = false;
                    braceStartsExpr = false;
                    continue;
                  }
                }
              } else if (pc !== 46) {
                inClause = true;
              }
            } else if (word === 'export') {
              const p = skipWsAndComments(i);
              const pc = p < n ? code.charCodeAt(p) : 0;
              inClause = (pc === 123 || pc === 42);
            } else if (inClause && word === 'from') {
              const p = skipWsAndComments(i);
              const qs = p < n ? readQuoted(p) : null;
              if (qs) {
                if (qs.spec.startsWith('./') || qs.spec.startsWith('../')) spans.push(qs);
                i = qs.next;
                inClause = false;
                exprAllowed = false;
                braceStartsExpr = false;
                continue;
              }
            }
            continue;
          }
          prevDot = false;
          pendingForParen = false;
          if (c === 61 && i + 1 < n && code.charCodeAt(i + 1) === 62) {
            exprAllowed = true;
            braceStartsExpr = false;
            setForPrevTarget(false);
            i += 2;
            continue;
          }
          if ((c === 43 || c === 45) && i + 1 < n && code.charCodeAt(i + 1) === c) {
            exprAllowed = false;
            braceStartsExpr = false;
            setForPrevTarget(false);
            i += 2;
            continue;
          }
          if (c === 91) {
            bracketDepth++;
            exprAllowed = true;
            braceStartsExpr = true;
            setForPrevTarget(false);
            i++;
            continue;
          }
          if ((c >= 48 && c <= 57) || c === 93) {
            if (c === 93 && bracketDepth > 0) bracketDepth--;
            exprAllowed = false;
            braceStartsExpr = false;
            setForPrevTarget(c === 93);
          } else {
            exprAllowed = true;
            braceStartsExpr = true;
            setForPrevTarget(false);
          }
          i++;
        }
        return spans;
      };

      const rewriteRelativeImports = async (code, baseDir, visiting) => {
        const spans = scanRelativeImportSpans(code);
        if (spans.length === 0) return code;
        const specs = new Set(spans.map((s) => s.spec));
        const resolvedMap = new Map();
        for (const spec of specs) {
          const dep = normalizeBundlePath(spec, baseDir);
          // shortcut: cyclic ESM back-edges are left unrewritten to prevent infinite recursion;
          // upgrade to a pre-registered <script type="importmap"> if cyclic ESM graphs need blob rewriting.
          if (dep && keys.has(dep) && !visiting.has(dep)) {
            resolvedMap.set(spec, await ensureJsBlobUrl(dep, visiting));
          }
        }
        if (resolvedMap.size === 0) return code;
        const parts = [];
        let cursor = 0;
        for (const sp of spans) {
          const rep = resolvedMap.get(sp.spec);
          if (!rep) continue;
          parts.push(code.slice(cursor, sp.start), rep);
          cursor = sp.end;
        }
        parts.push(code.slice(cursor));
        return parts.join('');
      };

      const ensureJsBlobUrl = async (p, visiting = new Set()) => {
        if (jsBlobUrls.has(p)) return jsBlobUrls.get(p);
        const nextVisit = new Set(visiting);
        nextVisit.add(p);
        const dec = await getDecrypted(p);
        const rawCode = new TextDecoder().decode(dec.bytes);
        const rewritten = await rewriteRelativeImports(rawCode, dirnameOf(p), nextVisit);
        if (leaseSealed) throw new Error('lease sealed');
        const url = URL.createObjectURL(new Blob([rewritten], { type: 'text/javascript' }));
        jsBlobUrls.set(p, url);
        activeScriptBlobUrls.add(url);
        return url;
      };

      const ensureCssBlobUrl = async (p) => {
        if (rawBlobUrls.has(p)) return rawBlobUrls.get(p);
        const dec = await getDecrypted(p);
        let css = new TextDecoder().decode(dec.bytes);
        const urlRe = /url\(\s*(['"]?)([^'")]+)\1\s*\)/g;
        const cssBase = dirnameOf(p);
        const deps = new Map();
        let um;
        while ((um = urlRe.exec(css)) !== null) {
          const dep = normalizeBundlePath(um[2], cssBase);
          if (dep && keys.has(dep) && !deps.has(um[2])) {
            deps.set(um[2], await ensureRawBlobUrl(dep));
          }
        }
        if (deps.size > 0) {
          css = css.replace(urlRe, (full, q, rawRef) =>
            deps.has(rawRef) ? `url("${deps.get(rawRef)}")` : full
          );
        }
        if (leaseSealed) throw new Error('lease sealed');
        const url = URL.createObjectURL(new Blob([css], { type: 'text/css' }));
        rawBlobUrls.set(p, url);
        activeRawBlobUrls.add(url);
        return url;
      };

      const { bytes } = await getDecrypted('index.html');
      const html = new TextDecoder().decode(bytes);
      const parsed = new DOMParser().parseFromString(html, 'text/html');
      if (parsed.title) document.title = parsed.title;

      for (const node of Array.from(parsed.head.children)) {
        const tag = node.tagName.toLowerCase();
        if (tag === 'style') {
          document.head.appendChild(node.cloneNode(true));
        } else if (tag === 'link') {
          const rel = (node.getAttribute('rel') || '').toLowerCase();
          const href = node.getAttribute('href');
          if (rel.split(/\s+/).includes('stylesheet') && href) {
            const cleanHref = normalizeBundlePath(href, '');
            const linkEl = node.cloneNode(true);
            if (cleanHref && keys.has(cleanHref)) {
              linkEl.setAttribute('href', await ensureCssBlobUrl(cleanHref));
            }
            document.head.appendChild(linkEl);
          }
        }
      }

      const rewriteMediaAttrs = async (root) => {
        for (const el of Array.from(root.querySelectorAll('img[src], source[src], video[src], audio[src]'))) {
          const rawSrc = el.getAttribute('src');
          const clean = normalizeBundlePath(rawSrc, '');
          if (clean && keys.has(clean)) {
            el.setAttribute('src', await ensureRawBlobUrl(clean));
          }
        }
        for (const el of Array.from(root.querySelectorAll('video[poster]'))) {
          const rawPoster = el.getAttribute('poster');
          const clean = normalizeBundlePath(rawPoster, '');
          if (clean && keys.has(clean)) {
            el.setAttribute('poster', await ensureRawBlobUrl(clean));
          }
        }
      };

      await rewriteMediaAttrs(parsed.body);
      mount.replaceChildren(...Array.from(parsed.body.childNodes).map((n) => n.cloneNode(true)));

      const isExecutableScript = (el) => {
        const rawType = (el.getAttribute('type') || '').trim().toLowerCase();
        const mimeType = rawType.split(';', 1)[0].trim();
        return !mimeType || /^(?:module|(?:text|application)\/(?:x-)?(?:java|ecma)script(?:1\.[0-5])?|text\/(?:j|live)script)$/.test(mimeType);
      };

      const buildExecutableScript = async (oldScript) => {
        if (leaseSealed) return null;
        const src = oldScript.getAttribute('src');
        const nextScript = document.createElement('script');
        for (const attr of Array.from(oldScript.attributes)) {
          if (attr.name !== 'src') nextScript.setAttribute(attr.name, attr.value);
        }
        if (!oldScript.hasAttribute('async')) {
          nextScript.async = false;
        }
        if (src) {
          const cleanSrc = normalizeBundlePath(src, '');
          if (cleanSrc && keys.has(cleanSrc)) {
            const url = await ensureJsBlobUrl(cleanSrc);
            if (leaseSealed) {
              try { URL.revokeObjectURL(url); } catch (_) {}
              activeScriptBlobUrls.delete(url);
              return null;
            }
            nextScript.src = url;
          } else {
            nextScript.src = src;
          }
        } else {
          const inlineCode = await rewriteRelativeImports(oldScript.textContent || '', '', new Set());
          if (leaseSealed) return null;
          const inlineUrl = URL.createObjectURL(new Blob([inlineCode], { type: 'text/javascript' }));
          if (leaseSealed) {
            try { URL.revokeObjectURL(inlineUrl); } catch (_) {}
            return null;
          }
          activeScriptBlobUrls.add(inlineUrl);
          nextScript.src = inlineUrl;
        }
        if (leaseSealed) return null;
        activeScriptEls.add(nextScript);
        return nextScript;
      };

      const autoSealMeta = parsed.head.querySelector('meta[name="vs-auto-seal"]');
      for (const headScript of Array.from(parsed.head.querySelectorAll('script'))) {
        if (leaseSealed) break;
        if (!isExecutableScript(headScript)) {
          document.head.appendChild(headScript.cloneNode(true));
          continue;
        }
        const built = await buildExecutableScript(headScript);
        if (!built || leaseSealed) break;
        document.head.appendChild(built);
      }
      for (const bodyScript of Array.from(mount.querySelectorAll('script'))) {
        if (leaseSealed) break;
        if (!isExecutableScript(bodyScript)) continue;
        const built = await buildExecutableScript(bodyScript);
        if (!built || leaseSealed) break;
        bodyScript.replaceWith(built);
      }
      if (autoSealMeta) {
        const delayMs = Number(autoSealMeta.getAttribute('content') || '0');
        if (Number.isFinite(delayMs) && delayMs >= 0) {
          setTimeout(sealLease, Math.min(delayMs, 300000));
        }
      }
    } catch (_) {
      // Unauthenticated shell waits until caller supplies a token via vibeSlayerDecryptAsset or #vs_token
    }
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => { autoRenderIndex(); }, { once: true });
    } else {
      autoRenderIndex();
    }
  }
})();
"#;

pub(super) fn build_loader_js() -> &'static str {
    LOADER_JS
}
