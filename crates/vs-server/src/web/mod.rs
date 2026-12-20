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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore};
use tower_http::timeout::TimeoutLayer;
use vs_crypto::{
    aead_seal, ct_eq, hkdf_sha256_32, hmac_sha256_parts, random_bytes, sha256, AeadAlg, SecretKey32,
};
use zeroize::Zeroizing;

mod handlers;
mod loader;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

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

pub fn build_web_router(mut state: WebServerState) -> Router {
    let veilbreak_verifier = state
        .require_veilbreak_key
        .take()
        .map(|k| Arc::new(crate::VeilBreakVerifier::new(k.as_str())));

    let mut gated_routes = Router::new()
        .route(
            "/__vibeslayer/lease",
            post(handlers::handle_lease).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/assets/{*asset_path}", get(handlers::handle_asset));

    if let Some(verifier) = veilbreak_verifier {
        gated_routes = gated_routes.layer(axum::middleware::from_fn_with_state(
            verifier,
            crate::veilbreak_handoff_middleware,
        ));
    }

    Router::new()
        .route("/", get(handlers::handle_shell))
        .route("/healthz", get(handlers::handle_web_health))
        .route("/__vibeslayer/loader.js", get(handlers::handle_loader_js))
        .merge(gated_routes)
        .fallback(get(handlers::handle_spa_fallback))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(20),
        ))
        .with_state(state)
}
