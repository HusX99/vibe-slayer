//! Axum HTTP handlers and origin/CSRF/token validation helpers for `vs-server::web`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HOST, IF_NONE_MATCH,
    ORIGIN, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use vs_crypto::{
    ecdh_p256_agree_ephemeral, mint_session_grant, now_unix_secs, random_bytes, sha256,
    verify_session_grant, AeadAlg, SecretKey32, SessionAead, SessionGrantClaims,
};
use zeroize::{Zeroize, Zeroizing};

use super::loader::{build_loader_js, SHELL_CSP};
use super::{GuardMode, WebServerState, MAX_RESUME_TTL_SECS, MAX_WEB_USED_JTIS};

const PUBLIC_ASSET_CSP: &str = "default-src 'none'; sandbox";

/// RFC 9110 `If-None-Match` matcher supporting `*`, comma-separated lists, and `W/` weak prefixes.
fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    let target_raw = current_etag.trim();
    let target = target_raw.strip_prefix("W/").unwrap_or(target_raw);
    if target.is_empty() {
        return false;
    }
    for hv in headers.get_all(IF_NONE_MATCH) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            let mut in_quote = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' {
                    in_quote = !in_quote;
                    i += 1;
                } else if b == b',' && !in_quote {
                    break;
                } else {
                    i += 1;
                }
            }
            let token = raw[start..i].trim();
            if token == "*" {
                return true;
            }
            let candidate = token.strip_prefix("W/").unwrap_or(token);
            if candidate == target {
                return true;
            }
        }
    }
    false
}

fn loader_js_etag() -> &'static str {
    static ETAG: OnceLock<String> = OnceLock::new();
    ETAG.get_or_init(|| {
        let d = sha256(build_loader_js().as_bytes());
        format!("\"{}\"", hex::encode(&d[..12]))
    })
}

#[derive(Deserialize)]
pub(super) struct LeaseRequest {
    client_pub_b64: String,
    #[serde(default)]
    asset_paths: Vec<String>,
}

#[derive(Serialize)]
struct LeaseAssetEntry<'a> {
    path: &'a str,
    content_type: &'a str,
    etag: &'a str,
    asset_key_b64: String,
    aad_b64: &'a str,
}

impl Drop for LeaseAssetEntry<'_> {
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

#[derive(Debug, Deserialize)]
pub(super) struct AssetVersionQuery {
    v: Option<String>,
}

pub(super) async fn handle_shell(State(st): State<WebServerState>) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(SHELL_CSP));
    (StatusCode::OK, headers, st.shell_html.clone())
}

pub(super) async fn handle_asset(
    State(st): State<WebServerState>,
    Path(asset_path): Path<String>,
    Query(query): Query<AssetVersionQuery>,
    req_headers: HeaderMap,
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
        headers.insert(ETAG, ev);
    }
    if if_none_match_matches(&req_headers, &asset.etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    (StatusCode::OK, headers, asset.blob.clone()).into_response()
}

fn parse_origin_authority(headers: &HeaderMap, require_https: bool) -> Option<&str> {
    let origin = headers.get(ORIGIN).and_then(|v| v.to_str().ok())?.trim();
    let rest = if require_https {
        origin.strip_prefix("https://")
    } else {
        origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
    };
    rest.filter(|authority| {
        !authority.is_empty() && !authority.contains('/') && !authority.contains('@')
    })
}

fn origin_matches_host(
    headers: &HeaderMap,
    require_https: bool,
    peer_is_trusted_proxy: bool,
) -> bool {
    let Some(authority) = parse_origin_authority(headers, require_https) else {
        return false;
    };
    let matches_host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(|h| authority.eq_ignore_ascii_case(h))
        .unwrap_or(false);
    if matches_host {
        return true;
    }
    if peer_is_trusted_proxy {
        let forwarded_host = headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .map(str::trim)
            .filter(|h| !h.is_empty());
        if let Some(fh) = forwarded_host {
            return authority.eq_ignore_ascii_case(fh);
        }
    }
    false
}

fn verify_resume_grant(
    resume_signing_key: &SecretKey32,
    site_id: &str,
    token: &str,
    now: u64,
) -> Result<(Option<String>, u64), StatusCode> {
    let resume_claims =
        verify_session_grant(resume_signing_key, token, Some(site_id), None, Some(now))
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if !resume_claims.scopes.iter().any(|s| s == "web:resume") {
        return Err(StatusCode::FORBIDDEN);
    }
    let asset_filter = (!resume_claims.asset_id.is_empty()).then_some(resume_claims.asset_id);
    Ok((asset_filter, resume_claims.exp))
}

pub(super) async fn handle_lease(
    State(st): State<WebServerState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    vb_verified: Option<Extension<crate::VeilBreakVerified>>,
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
                let (asset_filter, exp) =
                    verify_resume_grant(&st.resume_signing_key, &st.bundle.site_id, auth, now)?;
                allowed_asset_filter = asset_filter;
                verified_resume_exp = Some(exp);
            }
        } else if let Some(res_tok) = resume_hdr_opt {
            let (asset_filter, exp) =
                verify_resume_grant(&st.resume_signing_key, &st.bundle.site_id, res_tok, now)?;
            allowed_asset_filter = asset_filter;
            verified_resume_exp = Some(exp);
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
        let sec_fetch_site = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let is_cross_site = sec_fetch_site
            .map(|s| s.eq_ignore_ascii_case("cross-site"))
            .unwrap_or(false);
        if vb_verified.is_some() {
            // VeilBreak rewrites `Host` to the internal upstream target (e.g. `vibe-slayer:8080`).
            // Require `Origin` to match `Host`/`X-Forwarded-Host`, OR—when proxied without a
            // forwarded public host—require browser-enforced `Sec-Fetch-Site: same-origin` (which
            // rejects both `cross-site` AND `same-site` sibling subdomains such as `other.example.com`).
            let has_forwarded_host =
                peer_is_trusted_proxy && headers.contains_key("x-forwarded-host");
            let is_same_origin_fetch = sec_fetch_site
                .map(|s| s.eq_ignore_ascii_case("same-origin"))
                .unwrap_or(false);
            let non_same_origin_fetch = sec_fetch_site.is_some() && !is_same_origin_fetch;
            if non_same_origin_fetch {
                return Err(StatusCode::FORBIDDEN);
            }
            if has_origin {
                let valid_origin = parse_origin_authority(&headers, behind_https_proxy).is_some();
                let matches_authority =
                    origin_matches_host(&headers, behind_https_proxy, peer_is_trusted_proxy);
                if !valid_origin
                    || (has_forwarded_host && !matches_authority)
                    || (!matches_authority && !is_same_origin_fetch)
                {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
        } else if (has_origin || is_cross_site)
            && !origin_matches_host(&headers, behind_https_proxy, peer_is_trusted_proxy)
        {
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
        let mut gs = st.guard_state.lock().await;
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

    // Offload P-256 ECDH + manifest sealing (using pre-derived asset keys) to spawn_blocking under bounded semaphore.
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

        let cap = if allowed_asset_filter.is_some() {
            1
        } else if !requested_set.is_empty() {
            requested_set.len().min(bundle.assets.len())
        } else {
            bundle.assets.len()
        };
        let mut entries: Vec<LeaseAssetEntry<'_>> = Vec::with_capacity(cap);
        if let Some(ref only_asset) = allowed_asset_filter {
            if let Some(asset) = bundle.assets.get(only_asset.as_str()) {
                if requested_set.is_empty() || requested_set.contains(asset.path.as_str()) {
                    entries.push(LeaseAssetEntry {
                        path: asset.path.as_str(),
                        content_type: asset.content_type.as_str(),
                        etag: asset.etag.as_str(),
                        asset_key_b64: B64.encode(asset.asset_key.as_bytes()),
                        aad_b64: asset.aad_b64.as_str(),
                    });
                }
            }
        } else {
            for asset in bundle.assets.values() {
                if !requested_set.is_empty() && !requested_set.contains(asset.path.as_str()) {
                    continue;
                }
                entries.push(LeaseAssetEntry {
                    path: asset.path.as_str(),
                    content_type: asset.content_type.as_str(),
                    etag: asset.etag.as_str(),
                    asset_key_b64: B64.encode(asset.asset_key.as_bytes()),
                    aad_b64: asset.aad_b64.as_str(),
                });
            }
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
        let mut gs = st.guard_state.lock().await;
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

pub(super) async fn handle_loader_js(req_headers: HeaderMap) -> Response {
    let etag = loader_js_etag();
    let mut headers = HeaderMap::new();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    if let Ok(ev) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, ev);
    }
    if if_none_match_matches(&req_headers, etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    (StatusCode::OK, headers, build_loader_js()).into_response()
}

pub(super) async fn handle_web_health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "vs-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn decode_public_asset_rel_path(raw: &str) -> Option<String> {
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        let bytes = seg.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                decoded.push(((hi << 4) | lo) as u8);
                i += 3;
            } else {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
        let s = String::from_utf8(decoded).ok()?;
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.contains('/')
            || s.contains('\\')
            || s.contains('\0')
        {
            return None;
        }
        segs.push(s);
    }
    if segs.is_empty() {
        None
    } else {
        Some(segs.join("/"))
    }
}

pub(super) async fn handle_spa_fallback(
    State(st): State<WebServerState>,
    uri: Uri,
    req_headers: HeaderMap,
) -> Response {
    let rel_path = uri.path().trim_start_matches('/');
    if !rel_path.is_empty() {
        let lookup = st.public_assets.get(rel_path).or_else(|| {
            decode_public_asset_rel_path(rel_path).and_then(|dec| st.public_assets.get(&dec))
        });
        if let Some(pub_asset) = lookup {
            let mut headers = HeaderMap::new();
            headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            headers.insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(PUBLIC_ASSET_CSP),
            );
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            );
            if let Ok(ev) = HeaderValue::from_str(&pub_asset.etag) {
                headers.insert(ETAG, ev);
            }
            if if_none_match_matches(&req_headers, &pub_asset.etag) {
                return (StatusCode::NOT_MODIFIED, headers).into_response();
            }
            let ct = HeaderValue::from_str(&pub_asset.content_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            headers.insert(CONTENT_TYPE, ct);
            return (StatusCode::OK, headers, pub_asset.body.clone()).into_response();
        }
    }
    if st.spa_fallback {
        handle_shell(State(st)).await.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}
