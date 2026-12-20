//! Axum HTTP handlers and origin/CSRF/token validation helpers for `vs-server::web`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use vs_crypto::{
    ecdh_p256_agree_ephemeral, hkdf_sha256_32, mint_session_grant, now_unix_secs, random_bytes,
    verify_session_grant, AeadAlg, SecretKey32, SessionAead, SessionGrantClaims,
};
use zeroize::{Zeroize, Zeroizing};

use super::loader::{build_loader_js, build_shell_html, SHELL_CSP};
use super::{encode_asset_info, GuardMode, WebServerState, MAX_RESUME_TTL_SECS, MAX_WEB_USED_JTIS};

#[derive(Deserialize)]
pub(super) struct LeaseRequest {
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

#[derive(Debug, Deserialize)]
pub(super) struct AssetVersionQuery {
    v: Option<String>,
}

pub(super) async fn handle_shell(State(st): State<WebServerState>) -> impl IntoResponse {
    let html = build_shell_html(&st.bundle.site_id);
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(SHELL_CSP));
    (StatusCode::OK, headers, Html(html))
}

pub(super) async fn handle_asset(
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

pub(super) async fn handle_loader_js() -> impl IntoResponse {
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
    (StatusCode::OK, headers, build_loader_js())
}

pub(super) async fn handle_web_health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "vs-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

pub(super) async fn handle_spa_fallback(State(st): State<WebServerState>) -> Response {
    if st.spa_fallback {
        handle_shell(State(st)).await.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}
