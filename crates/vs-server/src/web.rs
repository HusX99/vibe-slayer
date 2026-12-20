//! Hardened async web asset delivery (`vs-server::web`):
//!
//! Security and concurrency design:
//! - **Fail-closed `/__vibeslayer/lease` authentication:** requires `auth_signing_key`
//!   with `expected_aud = site_id`, `"web:lease"` scope, optional `asset_id` filtering, and `jti`
//!   replay rejection unless explicit `allow_anonymous_public_site: true` opt-in is set.
//! - **Closure-scoped key handling:** `loader.js` keeps non-extractable
//!   `CryptoKey` handles closure-scoped inside an IIFE with full ECDH `clientPub || serverPub`
//!   HKDF transcript binding (never exposes key material on `window`).
//! - **Authenticated `.vsweb` v2 bundle:** HMAC-SHA256 over serialized manifest verified
//!   in constant time in `WebBundle::from_bytes`, plus length-prefixed AAD binding `site_id`,
//!   `path`, and `content_type` (defeats MIME spoofing & `|` delimiter injection).
//! - **O(1) `HashSet` lease filtering, `16 KiB` body cap, `TimeoutLayer`, and ref-counted `Bytes`
//!   asset storage.**

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;
use vs_crypto::{
    aead_seal, ct_eq, ecdh_p256_agree_ephemeral, hkdf_sha256_32, hmac_sha256_parts,
    mint_session_grant, now_unix_secs, random_bytes, sha256, verify_session_grant, AeadAlg,
    SecretKey32, SessionAead, SessionGrantClaims,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardMode {
    Off,
    Observe,
}

/// Serialize sealed asset blobs compactly as Base64 strings (3.6x smaller than JSON byte arrays)
/// while transparently deserializing BOTH Base64 strings and legacy `[u8]` arrays.
mod blob_serde {
    use super::B64;
    use base64::Engine;
    use serde::{de, Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BlobVisitor;
        impl<'de> de::Visitor<'de> for BlobVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or byte array")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                B64.decode(v).map_err(E::custom)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16 * 1024 * 1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(BlobVisitor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedAssetDisk {
    path: String,
    content_type: String,
    etag: String,
    #[serde(with = "blob_serde")]
    blob: Vec<u8>,
    asset_salt: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct SealedAsset {
    pub path: String,
    pub content_type: String,
    pub etag: String,
    /// `nonce12 || ciphertext || tag16` encrypted under per-asset key.
    pub blob: Bytes,
    pub asset_salt: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct WebBundleDisk {
    version: u32,
    site_id: String,
    assets: Vec<SealedAssetDisk>,
}

#[derive(Debug, Clone)]
pub struct WebBundle {
    pub site_id: String,
    pub master_key: SecretKey32,
    pub assets: HashMap<String, SealedAsset>,
}

const VSWEB_V2_MAGIC: &[u8; 8] = b"VSWEBV02";

/// Unambiguous length-prefixed AAD/HKDF info binding `site_id`, `path`, and `content_type`.
fn encode_asset_info(site_id: &str, path: &str, content_type: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 12 + site_id.len() + path.len() + content_type.len());
    out.extend_from_slice(b"VSWEB_V2_ASSET");
    out.extend_from_slice(&(site_id.len() as u32).to_le_bytes());
    out.extend_from_slice(site_id.as_bytes());
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(content_type.len() as u32).to_le_bytes());
    out.extend_from_slice(content_type.as_bytes());
    out
}

fn bundle_mac(master_key: &SecretKey32, json_bytes: &[u8]) -> Result<[u8; 32], String> {
    let mac_key = hkdf_sha256_32(
        master_key.as_bytes(),
        b"VSWEB_V2_BUNDLE_MAC_SALT",
        b"VSWEB_V2_BUNDLE_MAC_V2",
    )
    .map_err(|_| "bundle mac key derivation failed".to_string())?;
    Ok(hmac_sha256_parts(
        mac_key.as_bytes(),
        &[b"VSWEB_V2_MAC|", json_bytes],
    ))
}

impl WebBundle {
    /// Serialize the sealed `.vsweb` v2 bundle with a 32-byte keyed HMAC-SHA256 authenticator:
    /// `VSWEBV02 (8B) || mac32 (32B) || json_bytes`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut assets: Vec<SealedAssetDisk> = self
            .assets
            .values()
            .map(|a| SealedAssetDisk {
                path: a.path.clone(),
                content_type: a.content_type.clone(),
                etag: a.etag.clone(),
                blob: a.blob.to_vec(),
                asset_salt: a.asset_salt,
            })
            .collect();
        assets.sort_by(|a, b| a.path.cmp(&b.path));
        let disk = WebBundleDisk {
            version: 2,
            site_id: self.site_id.clone(),
            assets,
        };
        let json_bytes = serde_json::to_vec(&disk).map_err(|e| format!("serialize failed: {e}"))?;
        let mac = bundle_mac(&self.master_key, &json_bytes)?;
        let mut out = Vec::with_capacity(8 + 32 + json_bytes.len());
        out.extend_from_slice(VSWEB_V2_MAGIC);
        out.extend_from_slice(&mac);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    /// Authenticate and load a `.vsweb` v2 bundle from disk using the site's `master_key`.
    pub fn from_bytes(master_key: SecretKey32, raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 40 || &raw[..8] != VSWEB_V2_MAGIC {
            return Err("invalid .vsweb v2 bundle".into());
        }
        let provided_mac = &raw[8..40];
        let json_bytes = &raw[40..];
        let expected_mac = bundle_mac(&master_key, json_bytes)?;
        if !ct_eq(provided_mac, &expected_mac) {
            return Err("bundle authentication failed".into());
        }
        let disk: WebBundleDisk = serde_json::from_slice(json_bytes)
            .map_err(|e| format!("invalid .vsweb v2 json: {e}"))?;
        if disk.version != 2 {
            return Err(format!("unsupported .vsweb version {}", disk.version));
        }
        let mut assets = HashMap::with_capacity(disk.assets.len());
        for a in disk.assets {
            assets.insert(
                a.path.clone(),
                SealedAsset {
                    path: a.path,
                    content_type: a.content_type,
                    etag: a.etag,
                    blob: Bytes::from(a.blob),
                    asset_salt: a.asset_salt,
                },
            );
        }
        Ok(Self {
            site_id: disk.site_id,
            master_key,
            assets,
        })
    }

    /// Seal `(relative_path, content_type, plaintext)` entries into content-hashed `.vsweb` v2 blobs.
    pub fn seal_files(
        site_id: impl Into<String>,
        master_key: SecretKey32,
        files: Vec<(String, String, Vec<u8>)>,
    ) -> Result<Self, vs_crypto::CryptoError> {
        Self::seal_files_with_progress(site_id, master_key, files, |_, _, _| {})
    }

    /// Seal `(relative_path, content_type, plaintext)` entries into `.vsweb` v2 blobs,
    /// invoking `on_file(completed, total, normalized_path)` after each asset is sealed.
    pub fn seal_files_with_progress<F>(
        site_id: impl Into<String>,
        master_key: SecretKey32,
        files: Vec<(String, String, Vec<u8>)>,
        mut on_file: F,
    ) -> Result<Self, vs_crypto::CryptoError>
    where
        F: FnMut(usize, usize, &str),
    {
        let site_id = site_id.into();
        let total = files.len();
        let mut assets = HashMap::with_capacity(total);
        for (idx, (rel, ct_type, plain)) in files.into_iter().enumerate() {
            let norm = rel.trim_start_matches('/').to_string();
            let asset_salt = random_bytes::<32>()?;
            let info = encode_asset_info(&site_id, &norm, &ct_type);
            let asset_key = hkdf_sha256_32(master_key.as_bytes(), &asset_salt, &info)?;
            let nonce = random_bytes::<12>()?;
            let ct = aead_seal(
                AeadAlg::Aes256Gcm,
                asset_key.as_bytes(),
                &nonce,
                &info,
                &plain,
            )?;
            let mut blob = Vec::with_capacity(12 + ct.len());
            blob.extend_from_slice(&nonce);
            blob.extend_from_slice(&ct);
            let digest = sha256(&blob);
            let etag = format!("\"{}\"", hex::encode(&digest[..12]));
            on_file(idx + 1, total, &norm);
            assets.insert(
                norm.clone(),
                SealedAsset {
                    path: norm,
                    content_type: ct_type,
                    etag,
                    blob: Bytes::from(blob),
                    asset_salt,
                },
            );
        }
        Ok(Self {
            site_id,
            master_key,
            assets,
        })
    }
}

const MAX_WEB_USED_JTIS: usize = 50_000;
const MAX_WEB_RATE_BUCKETS: usize = 20_000;
const MAX_RESUME_TTL_SECS: u64 = 900;
const SHELL_CSP: &str = "default-src 'self'; script-src 'self' blob:; style-src 'self' 'unsafe-inline' blob:; img-src 'self' data: blob:; font-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";

struct WebRateBucket {
    tokens: f64,
    last_refill: Instant,
}

struct WebLeaseGuardState {
    jti_entries: HashMap<String, u64>,
    last_jti_prune: Instant,
    ip_buckets: HashMap<String, WebRateBucket>,
    global_bucket: WebRateBucket,
    last_rate_prune: Instant,
}

impl WebLeaseGuardState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            jti_entries: HashMap::new(),
            last_jti_prune: now,
            ip_buckets: HashMap::new(),
            global_bucket: WebRateBucket {
                tokens: 200.0,
                last_refill: now,
            },
            last_rate_prune: now,
        }
    }

    fn allow_lease_rate(&mut self, ip_key: &str, now: Instant) -> bool {
        let g_elapsed = now
            .duration_since(self.global_bucket.last_refill)
            .as_secs_f64();
        self.global_bucket.tokens = (self.global_bucket.tokens + g_elapsed * 50.0).min(200.0);
        self.global_bucket.last_refill = now;
        if self.global_bucket.tokens < 1.0 {
            return false;
        }

        if self.ip_buckets.len() >= MAX_WEB_RATE_BUCKETS && !self.ip_buckets.contains_key(ip_key) {
            if now.duration_since(self.last_rate_prune) >= Duration::from_secs(10) {
                self.last_rate_prune = now;
                self.ip_buckets
                    .retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(60));
            }
            if self.ip_buckets.len() >= MAX_WEB_RATE_BUCKETS {
                return false;
            }
        }
        let bucket = self
            .ip_buckets
            .entry(ip_key.to_string())
            .or_insert(WebRateBucket {
                tokens: 20.0,
                last_refill: now,
            });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * 4.0).min(20.0);
        bucket.last_refill = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        self.global_bucket.tokens -= 1.0;
        bucket.tokens -= 1.0;
        true
    }
}

#[derive(Clone)]
pub struct WebServerState {
    pub bundle: Arc<WebBundle>,
    pub auth_signing_key: Option<SecretKey32>,
    /// Optional shared secret (>= 32 UTF-8 bytes) requiring `X-VeilBreak-Verified` (`VB_VERIFIED_V1`)
    /// on sensitive fetch routes (`POST /__vibeslayer/lease` and `GET /assets/*`) while keeping the
    /// empty HTML shell (`/`, `/__vibeslayer/loader.js`, `/healthz`, SPA fallback) reachable for
    /// VeilBreak gate injection.
    pub require_veilbreak_key: Option<Arc<Zeroizing<String>>>,
    /// Must be explicitly `true` to serve `/__vibeslayer/lease` without a signed bearer grant.
    pub allow_anonymous_public_site: bool,
    pub spa_fallback: bool,
    pub guard_mode: GuardMode,
    pub trusted_proxies: Vec<IpNet>,
    resume_signing_key: SecretKey32,
    guard_state: Arc<Mutex<WebLeaseGuardState>>,
    lease_sem: Arc<Semaphore>,
}

impl WebServerState {
    pub fn new(
        bundle: Arc<WebBundle>,
        auth_signing_key: Option<SecretKey32>,
        allow_anonymous_public_site: bool,
        spa_fallback: bool,
        guard_mode: GuardMode,
    ) -> Self {
        let resume_signing_key = match SecretKey32::generate() {
            Ok(k) => k,
            Err(_) => {
                let fallback = hmac_sha256_parts(
                    bundle.master_key.as_bytes(),
                    &[b"VSWEB_V2_RESUME_SIGNING|", bundle.site_id.as_bytes()],
                );
                SecretKey32::from_bytes(fallback)
            }
        };
        let lease_permits = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 32))
            .unwrap_or(8);
        Self {
            bundle,
            auth_signing_key,
            require_veilbreak_key: None,
            allow_anonymous_public_site,
            spa_fallback,
            guard_mode,
            trusted_proxies: Vec::new(),
            resume_signing_key,
            guard_state: Arc::new(Mutex::new(WebLeaseGuardState::new())),
            lease_sem: Arc::new(Semaphore::new(lease_permits)),
        }
    }

    pub fn with_trusted_proxies(mut self, trusted_proxies: Vec<IpNet>) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    pub fn with_require_veilbreak_key(mut self, key: impl Into<String>) -> Result<Self, String> {
        let key = Zeroizing::new(key.into());
        crate::validate_veilbreak_key(key.as_str())?;
        self.require_veilbreak_key = Some(Arc::new(key));
        Ok(self)
    }
}

#[derive(Deserialize)]
struct LeaseRequest {
    client_pub_b64: String,
    #[serde(default)]
    asset_paths: Vec<String>,
}

#[derive(Serialize)]
struct LeaseAssetEntry {
    path: String,
    content_type: String,
    etag: String,
    asset_key_b64: String,
    aad_b64: String,
}

impl Drop for LeaseAssetEntry {
    fn drop(&mut self) {
        self.asset_key_b64.zeroize();
    }
}

#[derive(Serialize)]
struct LeaseResponse {
    server_pub_b64: String,
    hkdf_salt_b64: String,
    hkdf_info: String,
    manifest_nonce_b64: String,
    manifest_ct_b64: String,
    guard_mode: GuardMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    resume_token: Option<String>,
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn handle_shell(State(st): State<WebServerState>) -> impl IntoResponse {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title></head><body><div id=\"app\"></div>\
         <script type=\"module\" src=\"/__vibeslayer/loader.js\"></script></body></html>",
        escape_html(&st.bundle.site_id)
    );
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(SHELL_CSP));
    (StatusCode::OK, headers, Html(html))
}

#[derive(Debug, Deserialize)]
struct AssetVersionQuery {
    v: Option<String>,
}

async fn handle_asset(
    State(st): State<WebServerState>,
    Path(asset_path): Path<String>,
    Query(query): Query<AssetVersionQuery>,
) -> Response {
    let key = asset_path.trim_start_matches('/');
    let Some(asset) = st.bundle.assets.get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(req_v) = query.v.as_deref() {
        let expected_v: String = asset
            .etag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect();
        if !expected_v.is_empty() && req_v != expected_v {
            let mut err_headers = HeaderMap::new();
            err_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return (StatusCode::CONFLICT, err_headers).into_response();
        }
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CACHE_CONTROL,
        if query.v.is_some() {
            HeaderValue::from_static("public, max-age=31536000, immutable")
        } else {
            HeaderValue::from_static("public, max-age=300, must-revalidate")
        },
    );
    if let Ok(ev) = HeaderValue::from_str(&asset.etag) {
        headers.insert(axum::http::header::ETAG, ev);
    }
    (StatusCode::OK, headers, asset.blob.clone()).into_response()
}

fn origin_matches_host(headers: &HeaderMap, require_https: bool) -> bool {
    let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let origin = origin.trim();
    let rest = if require_https {
        origin.strip_prefix("https://")
    } else {
        origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
    };
    match rest {
        Some(authority)
            if !authority.is_empty() && !authority.contains('/') && !authority.contains('@') =>
        {
            authority.eq_ignore_ascii_case(host)
        }
        _ => false,
    }
}

async fn handle_lease(
    State(st): State<WebServerState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(req): Json<LeaseRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    if req.asset_paths.len() > 256 {
        return Err(StatusCode::BAD_REQUEST);
    }

    // CRIT-01 fix: fail closed unless auth succeeds OR explicit `allow_anonymous_public_site` opt-in.
    let mut allowed_asset_filter: Option<String> = None;
    let mut verified_jti_exp: Option<(String, u64)> = None;
    let mut verified_resume_exp: Option<u64> = None;
    let mut mint_resume_claims: Option<(String, String, u64)> = None;
    let mut bypass_cross_site_check = false;
    if let Some(ref signing_key) = st.auth_signing_key {
        let now = now_unix_secs();
        let bearer_opt = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        let resume_hdr_opt = headers
            .get("x-vibeslayer-resume")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(auth) = bearer_opt {
            if let Ok(claims) =
                verify_session_grant(signing_key, auth, Some(&st.bundle.site_id), None, Some(now))
            {
                if !claims.scopes.iter().any(|s| s == "web:lease") {
                    return Err(StatusCode::FORBIDDEN);
                }
                // Reject empty jti so single-use replay tracking cannot be bypassed (Loop 3 LOW-1)
                if claims.jti.is_empty() {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                if !claims.asset_id.is_empty() {
                    allowed_asset_filter = Some(claims.asset_id.clone());
                }
                verified_jti_exp = Some((claims.jti, claims.exp));
                mint_resume_claims = Some((claims.sub, claims.asset_id, claims.exp));
                bypass_cross_site_check = true;
            } else {
                let resume_claims = verify_session_grant(
                    &st.resume_signing_key,
                    auth,
                    Some(&st.bundle.site_id),
                    None,
                    Some(now),
                )
                .map_err(|_| StatusCode::UNAUTHORIZED)?;
                if !resume_claims.scopes.iter().any(|s| s == "web:resume") {
                    return Err(StatusCode::FORBIDDEN);
                }
                if !resume_claims.asset_id.is_empty() {
                    allowed_asset_filter = Some(resume_claims.asset_id);
                }
                verified_resume_exp = Some(resume_claims.exp);
            }
        } else if let Some(res_tok) = resume_hdr_opt {
            let resume_claims = verify_session_grant(
                &st.resume_signing_key,
                res_tok,
                Some(&st.bundle.site_id),
                None,
                Some(now),
            )
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
            if !resume_claims.scopes.iter().any(|s| s == "web:resume") {
                return Err(StatusCode::FORBIDDEN);
            }
            if !resume_claims.asset_id.is_empty() {
                allowed_asset_filter = Some(resume_claims.asset_id);
            }
            verified_resume_exp = Some(resume_claims.exp);
        } else {
            return Err(StatusCode::UNAUTHORIZED);
        }
    } else if !st.allow_anonymous_public_site {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let peer_is_trusted_proxy = connect
        .as_ref()
        .map(|Extension(ConnectInfo(addr))| {
            st.trusted_proxies
                .iter()
                .any(|net| net.contains(&addr.ip()))
        })
        .unwrap_or(false);
    let behind_https_proxy = peer_is_trusted_proxy
        && headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .map(|s| s.trim().eq_ignore_ascii_case("https"))
            .unwrap_or(false);

    if !bypass_cross_site_check {
        let has_origin = headers.contains_key(ORIGIN);
        let is_cross_site = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().eq_ignore_ascii_case("cross-site"))
            .unwrap_or(false);
        if (has_origin || is_cross_site) && !origin_matches_host(&headers, behind_https_proxy) {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    // Validate client_pub_b64 structure BEFORE consuming rate budget or burning single-use jti.
    let client_pub = B64
        .decode(req.client_pub_b64.trim())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if client_pub.len() != 65 || client_pub[0] != 0x04 {
        return Err(StatusCode::BAD_REQUEST);
    }

    // Bounded per-IP + global token-bucket rate limit & pre-check BEFORE P-256 ECDH.
    let client_ip = crate::extract_xff_client_ip(connect, &headers, &st.trusted_proxies);
    {
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();
        let mut gs = st
            .guard_state
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if !gs.allow_lease_rate(&client_ip, now_inst) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if let Some((ref jti, _)) = verified_jti_exp {
            if now_inst.duration_since(gs.last_jti_prune) >= Duration::from_secs(30) {
                gs.last_jti_prune = now_inst;
                gs.jti_entries.retain(|_, e| *e > now_unix);
            }
            if let Some(&existing_exp) = gs.jti_entries.get(jti) {
                if existing_exp > now_unix {
                    return Err(StatusCode::CONFLICT);
                }
            }
            if !gs.jti_entries.contains_key(jti) && gs.jti_entries.len() >= MAX_WEB_USED_JTIS {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }

    // Offload P-256 ECDH + per-asset HKDF + manifest sealing to spawn_blocking under bounded semaphore.
    let permit = tokio::time::timeout(Duration::from_secs(5), st.lease_sem.clone().acquire_owned())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    // Recheck resume grant expiry after waiting for admission permit (CWE-613).
    if let Some(res_exp) = verified_resume_exp {
        if res_exp <= now_unix_secs() {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }

    let bundle = Arc::clone(&st.bundle);
    let requested_paths = req.asset_paths;
    let (server_pub, salt, hkdf_info, nonce, ct) = tokio::task::spawn_blocking(move || {
        let _p = permit;
        let salt = random_bytes::<32>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let lease_id =
            hex::encode(random_bytes::<12>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?);
        let hkdf_info = format!("VSWEB_V2_LEASE|{}|{lease_id}", bundle.site_id);

        let (server_pub, wrap_key) =
            ecdh_p256_agree_ephemeral(&client_pub, &salt, hkdf_info.as_bytes())
                .map_err(|_| StatusCode::BAD_REQUEST)?;
        let sess_aead = SessionAead::new(AeadAlg::Aes256Gcm, wrap_key)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        let requested_set: HashSet<&str> = requested_paths
            .iter()
            .map(|p| p.trim_start_matches('/'))
            .collect();

        let mut entries = Vec::new();
        for asset in bundle.assets.values() {
            if let Some(ref only_asset) = allowed_asset_filter {
                if asset.path != *only_asset {
                    continue;
                }
            }
            if !requested_set.is_empty() && !requested_set.contains(asset.path.as_str()) {
                continue;
            }
            let info = encode_asset_info(&bundle.site_id, &asset.path, &asset.content_type);
            let asset_key = hkdf_sha256_32(bundle.master_key.as_bytes(), &asset.asset_salt, &info)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            entries.push(LeaseAssetEntry {
                path: asset.path.clone(),
                content_type: asset.content_type.clone(),
                etag: asset.etag.clone(),
                asset_key_b64: B64.encode(asset_key.as_bytes()),
                aad_b64: B64.encode(&info),
            });
        }

        let manifest_bytes = Zeroizing::new(
            serde_json::to_vec(&entries).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
        let (nonce, ct) = sess_aead
            .seal_next(hkdf_info.as_bytes(), &manifest_bytes)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok::<_, StatusCode>((server_pub, salt, hkdf_info, nonce, ct))
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)??;

    // Prepare optional resume token BEFORE burning the single-use jti so a signing/RNG error cannot consume the grant.
    let resume_token = if let Some((sub, asset_id, exp)) = mint_resume_claims {
        let now_unix = now_unix_secs();
        if exp <= now_unix {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let capped_exp = exp.min(now_unix.saturating_add(MAX_RESUME_TTL_SECS));
        let resume_jti =
            hex::encode(random_bytes::<12>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?);
        let tok = mint_session_grant(
            &st.resume_signing_key,
            &SessionGrantClaims {
                sub,
                aud: st.bundle.site_id.clone(),
                asset_id,
                jti: resume_jti,
                iat: now_unix,
                exp: capped_exp,
                scopes: vec!["web:resume".into()],
            },
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Some(tok)
    } else {
        None
    };

    // Atomically burn single-use jti ONLY after ECDH, manifest sealing, and resume minting succeed.
    if let Some((jti, exp)) = verified_jti_exp {
        let now_unix = now_unix_secs();
        if exp <= now_unix {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let mut gs = st
            .guard_state
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(&existing_exp) = gs.jti_entries.get(&jti) {
            if existing_exp > now_unix {
                return Err(StatusCode::CONFLICT);
            }
        }
        if !gs.jti_entries.contains_key(&jti) && gs.jti_entries.len() >= MAX_WEB_USED_JTIS {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        gs.jti_entries.insert(jti, exp);
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Ok((
        StatusCode::OK,
        resp_headers,
        Json(LeaseResponse {
            server_pub_b64: B64.encode(server_pub),
            hkdf_salt_b64: B64.encode(salt),
            hkdf_info,
            manifest_nonce_b64: B64.encode(nonce),
            manifest_ct_b64: B64.encode(ct),
            guard_mode: st.guard_mode,
            resume_token,
        }),
    ))
}

async fn handle_loader_js() -> impl IntoResponse {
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
        if ((attempt.res.status === 503 || attempt.res.status === 429) && !leaseSealed && !pendingSingleUseBearer) {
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
        let i = 0;
        let inClause = false;
        let prevDot = false;
        while (i < n) {
          const c = code.charCodeAt(i);
          if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12) { i++; continue; }
          if (c === 47 && i + 1 < n) {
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
          if (c === 34 || c === 39) {
            const qs = readQuoted(i);
            i = qs ? qs.next : i + 1;
            prevDot = false;
            continue;
          }
          if (c === 96) {
            i++;
            while (i < n) {
              const tc = code.charCodeAt(i);
              if (tc === 92) { i += 2; continue; }
              if (tc === 96) { i++; break; }
              i++;
            }
            prevDot = false;
            continue;
          }
          if (c === 59) { inClause = false; prevDot = false; i++; continue; }
          if (c === 46) { prevDot = true; i++; continue; }
          if (isIdentStart(c)) {
            const start = i;
            i++;
            while (i < n && isIdentCont(code.charCodeAt(i))) i++;
            const word = code.slice(start, i);
            const wasDot = prevDot;
            prevDot = false;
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
                continue;
              }
            }
            continue;
          }
          prevDot = false;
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

      const buildExecutableScript = async (oldScript) => {
        if (leaseSealed) return null;
        const src = oldScript.getAttribute('src');
        const nextScript = document.createElement('script');
        for (const attr of Array.from(oldScript.attributes)) {
          if (attr.name !== 'src') nextScript.setAttribute(attr.name, attr.value);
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
        const built = await buildExecutableScript(headScript);
        if (!built || leaseSealed) break;
        document.head.appendChild(built);
      }
      for (const bodyScript of Array.from(mount.querySelectorAll('script'))) {
        if (leaseSealed) break;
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
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    (StatusCode::OK, headers, LOADER_JS)
}

async fn handle_web_health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "vs-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn handle_spa_fallback(State(st): State<WebServerState>) -> Response {
    if st.spa_fallback {
        handle_shell(State(st)).await.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub fn build_web_router(mut state: WebServerState) -> Router {
    let veilbreak_verifier = state
        .require_veilbreak_key
        .take()
        .map(|k| Arc::new(crate::VeilBreakVerifier::new(k.as_str())));

    let mut gated_routes = Router::new()
        .route(
            "/__vibeslayer/lease",
            post(handle_lease).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/assets/{*asset_path}", get(handle_asset));

    if let Some(verifier) = veilbreak_verifier {
        gated_routes = gated_routes.layer(axum::middleware::from_fn_with_state(
            verifier,
            crate::veilbreak_handoff_middleware,
        ));
    }

    Router::new()
        .route("/", get(handle_shell))
        .route("/healthz", get(handle_web_health))
        .route("/__vibeslayer/loader.js", get(handle_loader_js))
        .merge(gated_routes)
        .fallback(get(handle_spa_fallback))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(20),
        ))
        .with_state(state)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vs_crypto::{mint_session_grant, SessionGrantClaims};

    #[tokio::test]
    async fn web_router_enforces_fail_closed_auth_bundle_mac_spa_fallback_and_immutable_assets() {
        let mk = SecretKey32::generate().unwrap();
        let auth_key = SecretKey32::generate().unwrap();
        let bundle = WebBundle::seal_files(
            "demo-site",
            mk.clone(),
            vec![(
                "app.abc123.js".into(),
                "application/javascript".into(),
                b"console.log('sealed');".to_vec(),
            )],
        )
        .unwrap();

        // MED-02: bundle serialization uses compact base64, authenticates manifest, and stays backward-compatible
        let raw = bundle.to_bytes().unwrap();
        let disk_json: serde_json::Value = serde_json::from_slice(&raw[40..]).unwrap();
        assert!(
            disk_json["assets"][0]["blob"].is_string(),
            "expected compact base64 blob encoding"
        );
        assert!(WebBundle::from_bytes(mk.clone(), &raw).is_ok());
        // Verify legacy JSON byte-array `[u8]` blobs still deserialize cleanly
        let mut legacy_json = disk_json.clone();
        let orig_bytes = bundle.assets.get("app.abc123.js").unwrap().blob.to_vec();
        legacy_json["assets"][0]["blob"] = serde_json::json!(orig_bytes);
        let legacy_json_bytes = serde_json::to_vec(&legacy_json).unwrap();
        let legacy_mac = bundle_mac(&mk, &legacy_json_bytes).unwrap();
        let mut legacy_raw = Vec::new();
        legacy_raw.extend_from_slice(VSWEB_V2_MAGIC);
        legacy_raw.extend_from_slice(&legacy_mac);
        legacy_raw.extend_from_slice(&legacy_json_bytes);
        assert!(WebBundle::from_bytes(mk.clone(), &legacy_raw).is_ok());
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(WebBundle::from_bytes(mk, &tampered).is_err());

        let state = WebServerState::new(
            Arc::new(bundle),
            Some(auth_key.clone()),
            false,
            true,
            GuardMode::Observe,
        );
        let app = build_web_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. SPA deep-link fallback returns 200 HTML shell + CSP header
        let resp_spa = raw_http(
            addr,
            "GET /products/watch-42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp_spa.contains("200 OK"));
        assert!(resp_spa.contains("/__vibeslayer/loader.js"));
        assert!(resp_spa
            .to_ascii_lowercase()
            .contains("content-security-policy:"));

        // 1b. loader.js includes vibeSlayerDecryptAsset, vibeSlayerSeal, and #app / index.html / vs_token bootstrap
        let resp_loader = raw_http(
            addr,
            "GET /__vibeslayer/loader.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp_loader.contains("vibeSlayerDecryptAsset"));
        assert!(resp_loader.contains("vibeSlayerSeal"));
        assert!(resp_loader.contains("lease sealed"));
        assert!(resp_loader.contains("index.html"));
        assert!(resp_loader.contains("vs_token"));

        // 2. Versioned asset gets immutable cache header; unversioned uses must-revalidate
        let asset_etag = state
            .bundle
            .assets
            .get("app.abc123.js")
            .unwrap()
            .etag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect::<String>();
        let resp_asset_v = raw_http(
            addr,
            &format!(
                "GET /assets/app.abc123.js?v={asset_etag} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp_asset_v.contains("200 OK"));
        assert!(resp_asset_v
            .to_ascii_lowercase()
            .contains("max-age=31536000, immutable"));
        let resp_asset_unver = raw_http(
            addr,
            "GET /assets/app.abc123.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp_asset_unver.contains("200 OK"));
        assert!(resp_asset_unver
            .to_ascii_lowercase()
            .contains("must-revalidate"));

        // 3. CRIT-01: unauthenticated lease request MUST fail closed with 401!
        let rng = ring::rand::SystemRandom::new();
        let kp = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
            .unwrap();
        let pub_b64 = B64.encode(kp.compute_public_key().unwrap().as_ref());
        let lease_body = format!("{{\"client_pub_b64\":\"{pub_b64}\"}}");
        let resp_unauth = raw_http(
            addr,
            &format!("POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}", lease_body.len()),
        ).await;
        assert!(resp_unauth.contains("401"));

        // 4. Malformed client_pub_b64 returns 400 WITHOUT burning single-use jti;
        //    valid request succeeds ONCE and rejects jti replay (409)!
        let now = now_unix_secs();
        let tok = mint_session_grant(
            &auth_key,
            &SessionGrantClaims {
                sub: "user-1".into(),
                aud: "demo-site".into(),
                asset_id: "app.abc123.js".into(),
                jti: "lease-jti-1".into(),
                iat: now,
                exp: now + 120,
                scopes: vec!["web:lease".into()],
            },
        )
        .unwrap();
        let bad_pub_body = r#"{"client_pub_b64":"AAAA"}"#;
        let bad_pub_req = format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_pub_body}",
            bad_pub_body.len()
        );
        let resp_bad_pub = raw_http(addr, &bad_pub_req).await;
        assert!(
            resp_bad_pub.contains("400"),
            "expected 400 on bad pubkey, got: {resp_bad_pub}"
        );

        let auth_req = format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        );
        let resp_ok = raw_http(addr, &auth_req).await;
        assert!(resp_ok.contains("200 OK"), "expected 200, got: {resp_ok}");
        let body_start = resp_ok.find("\r\n\r\n").unwrap() + 4;
        let lease_json: serde_json::Value = serde_json::from_str(&resp_ok[body_start..]).unwrap();
        let resume_tok = lease_json["resume_token"]
            .as_str()
            .expect("authenticated lease must return resume_token");

        let resp_replay = raw_http(addr, &auth_req).await;
        assert!(
            resp_replay.contains("409"),
            "expected 409 on jti replay, got: {resp_replay}"
        );

        // 5. Reloads using X-VibeSlayer-Resume succeed cleanly without resending single-use jti,
        //    while cross-site resume requests are blocked with 403!
        let resume_req = format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nX-VibeSlayer-Resume: {resume_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        );
        let resp_resume_1 = raw_http(addr, &resume_req).await;
        assert!(
            resp_resume_1.contains("200 OK"),
            "expected 200 on reload #1, got: {resp_resume_1}"
        );
        let resp_resume_2 = raw_http(addr, &resume_req).await;
        assert!(
            resp_resume_2.contains("200 OK"),
            "expected 200 on reload #2, got: {resp_resume_2}"
        );

        let resume_cross_evil = format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nX-VibeSlayer-Resume: {resume_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        );
        let resp_resume_evil = raw_http(addr, &resume_cross_evil).await;
        assert!(
            resp_resume_evil.contains("403"),
            "expected 403 on cross-site resume, got: {resp_resume_evil}"
        );

        assert!(!resp_loader.contains("nextScript.textContent ="));
        assert!(resp_loader.contains("vs_resume"));
        assert!(resp_loader.contains("ensureCssBlobUrl"));
        assert!(resp_loader.contains("rewriteRelativeImports"));

        srv.abort();
    }

    #[tokio::test]
    async fn web_lease_enforces_cross_site_rejection_and_ecdh_rate_limiting() {
        let mk = SecretKey32::generate().unwrap();
        let bundle = WebBundle::seal_files(
            "anon-site",
            mk,
            vec![(
                "index.html".into(),
                "text/html; charset=utf-8".into(),
                b"<h1>Hello</h1>".to_vec(),
            )],
        )
        .unwrap();
        let state = WebServerState::new(Arc::new(bundle), None, true, true, GuardMode::Observe);
        let app = build_web_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let rng = ring::rand::SystemRandom::new();
        let kp = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
            .unwrap();
        let pub_b64 = B64.encode(kp.compute_public_key().unwrap().as_ref());
        let lease_body = format!("{{\"client_pub_b64\":\"{pub_b64}\"}}");

        // Cross-site request with mismatched Origin MUST be rejected with 403 (even without Sec-Fetch-Site)
        let cross_bad_no_sfs = raw_http(
            addr,
            &format!(
                "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                lease_body.len()
            ),
        )
        .await;
        assert!(
            cross_bad_no_sfs.contains("403"),
            "expected 403 without Sec-Fetch-Site, got: {cross_bad_no_sfs}"
        );

        let cross_bad = raw_http(
            addr,
            &format!(
                "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                lease_body.len()
            ),
        )
        .await;
        assert!(cross_bad.contains("403"), "expected 403, got: {cross_bad}");

        // Matching Origin/Host succeeds
        let same_host = raw_http(
            addr,
            &format!(
                "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                lease_body.len()
            ),
        )
        .await;
        assert!(
            same_host.contains("200 OK"),
            "expected 200, got: {same_host}"
        );

        // Burst flood hits per-IP ECDH rate limit (429)
        let mut saw_429 = false;
        for _ in 0..30 {
            let r = raw_http(
                addr,
                &format!(
                    "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                    lease_body.len()
                ),
            )
            .await;
            if r.contains("429") {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "expected 429 from lease token-bucket rate limiter");

        srv.abort();
    }

    #[tokio::test]
    async fn web_router_enforces_veilbreak_handoff_on_lease_and_assets_while_allowing_shell_boot() {
        let mk = SecretKey32::generate().unwrap();
        let bundle = Arc::new(
            WebBundle::seal_files(
                "vb-site",
                mk,
                vec![(
                    "app.js".into(),
                    "application/javascript".into(),
                    b"console.log('ok');".to_vec(),
                )],
            )
            .unwrap(),
        );
        // Key < 32 UTF-8 bytes fails closed at config init
        assert!(
            WebServerState::new(Arc::clone(&bundle), None, true, true, GuardMode::Observe,)
                .with_require_veilbreak_key("short-key-under-32-bytes")
                .is_err()
        );

        let secret = "vb-web-router-shared-secret-32b!";
        let state = WebServerState::new(Arc::clone(&bundle), None, true, true, GuardMode::Observe)
            .with_require_veilbreak_key(secret)
            .unwrap();
        let app = build_web_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let now = now_unix_secs();
        let sign = |ts: u64, method: &str, path: &str| -> String {
            let msg = format!("VB_VERIFIED_V1|{ts}|{method}|{path}");
            let mac = vs_crypto::hmac_sha256(secret.as_bytes(), msg.as_bytes());
            format!("v1.{ts}.{}", hex::encode(mac))
        };

        // 1. Public shell & health routes stay reachable without X-VeilBreak-Verified so
        //    VeilBreak can inject /__veilbreak/gate.js on initial browser load (no plaintext secrets!).
        for public_path in ["/healthz", "/", "/__vibeslayer/loader.js", "/pricing"] {
            let resp = raw_http(
                addr,
                &format!(
                    "GET {public_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.contains("200 OK"),
                "expected 200 on public shell route {public_path}, got: {resp}"
            );
            assert!(
                !resp.contains("console.log('ok')"),
                "public route {public_path} must never leak sealed plaintext"
            );
        }

        // 2. Missing header on GET /assets/* -> 403 fail-closed
        let asset_etag: String = state
            .bundle
            .assets
            .get("app.js")
            .unwrap()
            .etag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect();
        let resp_asset_no_hdr = raw_http(
            addr,
            &format!("GET /assets/app.js?v={asset_etag} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            resp_asset_no_hdr.contains("403"),
            "expected 403 on unsigned asset: {resp_asset_no_hdr}"
        );

        // 3. Valid handoff (case-insensitive header name, query string excluded from MAC) -> 200
        let asset_hdr = sign(now, "GET", "/assets/app.js");
        let resp_asset = raw_http(
            addr,
            &format!("GET /assets/app.js?v={asset_etag} HTTP/1.1\r\nHost: localhost\r\nx-veilbreak-verified: {asset_hdr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            resp_asset.contains("200 OK"),
            "expected 200 on signed versioned asset: {resp_asset}"
        );

        // 4. Tampered MAC, wrong path, wrong method, expired timestamp, duplicate headers on /assets/* -> 403
        let mut tampered = asset_hdr.clone();
        let flip = if tampered.ends_with('0') { '1' } else { '0' };
        tampered.pop();
        tampered.push(flip);
        let resp_tampered = raw_http(
            addr,
            &format!("GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {tampered}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp_tampered.contains("403"));

        let wrong_path = sign(now, "GET", "/assets/other.js");
        let resp_wrong_path = raw_http(
            addr,
            &format!("GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {wrong_path}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp_wrong_path.contains("403"));

        let wrong_method = sign(now, "POST", "/assets/app.js");
        let resp_wrong_method = raw_http(
            addr,
            &format!("GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {wrong_method}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp_wrong_method.contains("403"));

        let expired = sign(now.saturating_sub(31), "GET", "/assets/app.js");
        let resp_expired = raw_http(
            addr,
            &format!("GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {expired}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp_expired.contains("403"));

        let resp_dup = raw_http(
            addr,
            &format!("GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {asset_hdr}\r\nX-VeilBreak-Verified: {asset_hdr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp_dup.contains("403"));

        // 5. POST /__vibeslayer/lease blocked without header (or wrong method/path), allowed with valid POST header
        let rng = ring::rand::SystemRandom::new();
        let kp = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
            .unwrap();
        let pub_b64 = B64.encode(kp.compute_public_key().unwrap().as_ref());
        let lease_body = format!("{{\"client_pub_b64\":\"{pub_b64}\"}}");
        let resp_lease_no_hdr = raw_http(
            addr,
            &format!(
                "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                lease_body.len()
            ),
        )
        .await;
        assert!(resp_lease_no_hdr.contains("403"));

        let lease_hdr = sign(now, "POST", "/__vibeslayer/lease");
        let resp_lease_ok = raw_http(
            addr,
            &format!(
                "POST /__vibeslayer/lease HTTP/1.1\r\nHost: localhost\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
                lease_body.len()
            ),
        )
        .await;
        assert!(
            resp_lease_ok.contains("200 OK"),
            "expected 200 on signed lease: {resp_lease_ok}"
        );

        srv.abort();
    }

    async fn raw_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }
}
