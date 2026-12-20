use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vs_crypto::{mint_session_grant, now_unix_secs, SecretKey32, SessionGrantClaims};

use super::*;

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
    let kp =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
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
    let kp =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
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
            &format!("GET {public_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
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

    // 3b. Signed If-None-Match under VeilBreak returns 304 + private Cache-Control; unsigned If-None-Match -> 403
    let resp_asset_304_unauth = raw_http(
        addr,
        &format!("GET /assets/app.js?v={asset_etag} HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        resp_asset_304_unauth.contains("403"),
        "unsigned If-None-Match probe must fail closed with 403: {resp_asset_304_unauth}"
    );
    let resp_asset_304_vb = raw_http(
        addr,
        &format!("GET /assets/app.js?v={asset_etag} HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: *\r\nX-VeilBreak-Verified: {asset_hdr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        resp_asset_304_vb.starts_with("HTTP/1.1 304 Not Modified")
            && resp_asset_304_vb
                .to_ascii_lowercase()
                .contains("cache-control: private, max-age=31536000, immutable"),
        "expected VeilBreak-signed 304 with private cache-control, got: {resp_asset_304_vb}"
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
    let kp =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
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

    // 6. Reverse-proxied VeilBreak handoff rewrites Host (e.g. vibe-slayer:8080) while browser sends
    // public Origin (e.g. http://localhost:8081): same-origin succeeds, cross-site & Origin: null fail closed.
    let resp_lease_proxied = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: vibe-slayer:8080\r\nOrigin: http://localhost:8081\r\nSec-Fetch-Site: same-origin\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        ),
    )
    .await;
    assert!(
        resp_lease_proxied.contains("200 OK"),
        "expected 200 on VeilBreak-verified proxied Origin: {resp_lease_proxied}"
    );

    let resp_lease_xsite = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: vibe-slayer:8080\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        ),
    )
    .await;
    assert!(
        resp_lease_xsite.contains("403"),
        "expected 403 on Sec-Fetch-Site: cross-site even with VeilBreak header: {resp_lease_xsite}"
    );

    let resp_lease_same_site = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: vibe-slayer:8080\r\nOrigin: https://other.example.com\r\nSec-Fetch-Site: same-site\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        ),
    )
    .await;
    assert!(
        resp_lease_same_site.contains("403"),
        "expected 403 on Sec-Fetch-Site: same-site sibling origin: {resp_lease_same_site}"
    );

    let resp_lease_missing_sfs = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: vibe-slayer:8080\r\nOrigin: https://other.example.com\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        ),
    )
    .await;
    assert!(
        resp_lease_missing_sfs.contains("403"),
        "expected 403 when Origin mismatches Host without Sec-Fetch-Site: same-origin: {resp_lease_missing_sfs}"
    );

    let resp_lease_null_origin = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: vibe-slayer:8080\r\nOrigin: null\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            lease_body.len()
        ),
    )
    .await;
    assert!(
        resp_lease_null_origin.contains("403"),
        "expected 403 on Origin: null even with VeilBreak header: {resp_lease_null_origin}"
    );

    srv.abort();
}

#[tokio::test]
async fn web_lease_trusted_forwarded_host_origin_check() {
    let mk = SecretKey32::generate().unwrap();
    let bundle = WebBundle::seal_files(
        "site-xfh",
        mk,
        vec![("app.js".into(), "text/javascript".into(), b"1".to_vec())],
    )
    .unwrap();
    let state = WebServerState::new(Arc::new(bundle), None, true, false, GuardMode::Off)
        .with_trusted_proxies(vec!["127.0.0.1/32".parse().unwrap()]);
    let app = build_web_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let rng = ring::rand::SystemRandom::new();
    let kp =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let pub_b64 = B64.encode(kp.compute_public_key().unwrap().as_ref());
    let body = format!("{{\"client_pub_b64\":\"{pub_b64}\"}}");

    let ok_resp = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: internal:8080\r\nX-Forwarded-Host: public.example\r\nX-Forwarded-Proto: https\r\nOrigin: https://public.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(
        ok_resp.contains("200 OK"),
        "expected 200 via trusted X-Forwarded-Host: {ok_resp}"
    );

    let downgrade_resp = raw_http(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: internal:8080\r\nX-Forwarded-Host: public.example\r\nX-Forwarded-Proto: https\r\nOrigin: http://public.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(
        downgrade_resp.contains("403"),
        "expected 403 on http Origin behind https proxy: {downgrade_resp}"
    );

    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn web_public_meta_public_assets_304_not_modified_and_loader_ux_invariants() {
    let mk = SecretKey32::generate().unwrap();
    let index_html = r##"<!doctype html>
<html lang="en" class="dark" data-theme="dark">
<head>
  <!--><!--->
  <script>if (a < b) { const fake = '<title>LEAKED_SCRIPT_TITLE</title><meta property="og:title" content="LEAKED_SCRIPT_OG"></head>'; }</script>
  <style>/* <meta name="description" content="LEAKED_STYLE_META"> */</style>
  <title>Acme &amp; Co &lt;script&gt;alert(1)&lt;/script&gt;</title>
  <meta name="description" content='Secure "Vault" &amp; Demo"><script>alert(1)</script>'>
  <meta property="og:title" content="Acme OG Title">
  <meta property="og:image" content="/og-card.png">
  <meta property="og:url" content="https://acme.example/app">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="javascript:alert(1)">
  <meta property="og:image" content="//evil.example/steal.png">
  <meta name="secret-token" content="DO_NOT_EXPOSE_THIS">
  <meta name="theme-color" content="#0058E6">
  <link rel="icon" href="/favicon.svg">
  <link rel="canonical" href="https://acme.example/">
  <link rel="stylesheet" href="/secret-app.css">
</head>
<body class="bg-slate-950"><h1>SECRET_BODY_CONTENT</h1></body>
</html>"##;

    // Verify </head> terminates even without a <body> tag, and unquoted trailing '/' + </scriptable> cannot bypass <script> skip
    let bodyless_html = r##"<!doctype html><head><script src=https://example.com/>const s = "</scriptable><meta property=\"og:title\" content=\"LEAKED_JS\">";</script><meta property="og:title" content="Real Head OG"></head><main><svg><title>LEAKED_BODY_SVG</title></svg><meta name="description" content="LEAKED_AFTER_HEAD"></main>"##;
    let bodyless_meta = extract_public_meta_from_html(bodyless_html).expect("real head OG");
    assert_eq!(
        bodyless_meta.title, None,
        "must not leak <svg><title> after </head>"
    );
    assert_eq!(bodyless_meta.meta_tags.len(), 1);
    assert_eq!(bodyless_meta.meta_tags[0].content, "Real Head OG");

    // 1. Validate --public-assets path guard rejects code extensions, traversal & reserved routes
    for bad in [
        "",
        "../secret.txt",
        "a/../b.png",
        "index.html",
        "page.xht",
        "page.shtml",
        "app.js",
        "chunk.mjs",
        "mod.wasm",
        "app.js.map",
        "assets/og.png",
        "__vibeslayer/loader.js",
        "__veilbreak/gate.js",
        "healthz",
    ] {
        assert!(
            validate_public_asset_path(bad).is_err(),
            "expected validate_public_asset_path to reject '{bad}'"
        );
    }
    assert_eq!(
        validate_public_asset_path("/og-card.png").unwrap(),
        "og-card.png"
    );
    // Reject executable MIME on an extensionless asset even if path looks benign
    let mime_sneak_bundle = WebBundle::seal_files(
        "mime-sneak",
        mk.clone(),
        vec![(
            "payload.dat".into(),
            "application/javascript; charset=utf-8".into(),
            b"alert(1)".to_vec(),
        )],
    )
    .unwrap();
    assert!(
        mime_sneak_bundle
            .with_public_assets(&["payload.dat".into()])
            .is_err(),
        "executable MIME on non-JS extension must be rejected for --public-assets"
    );
    // Reject oversized (>8 MiB) public asset fail-closed at bundle build time
    let big_bundle = WebBundle::seal_files(
        "big-pub",
        mk.clone(),
        vec![(
            "huge.png".into(),
            "image/png".into(),
            vec![0u8; MAX_PUBLIC_ASSET_BYTES + 1],
        )],
    )
    .unwrap();
    assert!(
        big_bundle.with_public_assets(&["huge.png".into()]).is_err(),
        "oversized (>8 MiB) --public-assets must fail closed at seal time"
    );

    // Verify `</head>` without explicit `<body>` stops scanning, `<script src=.../>` stays raw-text,
    // AND `</script_foo>` does not prematurely exit `<script>`.
    let head_no_body = r##"<!doctype html><head>
      <script src=https://example.com/>const x = '</script_foo><meta name="description" content="LEAKED_SCRIPT_PREFIX">';</script>
      <title>HeadOnly</title>
    </head><main><meta name="description" content="LEAKED_AFTER_HEAD"><svg><title>LEAKED_SVG</title></svg></main>"##;
    let pm_head_only = extract_public_meta_from_html(head_no_body).expect("HeadOnly meta");
    assert_eq!(pm_head_only.title.as_deref(), Some("HeadOnly"));
    assert!(
        pm_head_only.meta_tags.is_empty(),
        "must not leak tags from </script_foo> or after </head> without <body>: {:?}",
        pm_head_only.meta_tags
    );

    // 2. Fail-closed default: without --public-meta or --public-assets, ZERO HTML metadata or files leak
    let default_bundle = WebBundle::seal_files(
        "acme-site",
        mk.clone(),
        vec![
            (
                "index.html".into(),
                "text/html; charset=utf-8".into(),
                index_html.as_bytes().to_vec(),
            ),
            (
                "og-card.png".into(),
                "image/png".into(),
                b"PNGDATA".to_vec(),
            ),
            (
                "robots.txt".into(),
                "text/plain; charset=utf-8".into(),
                b"User-agent: *\nAllow: /\n".to_vec(),
            ),
        ],
    )
    .unwrap();
    assert!(default_bundle.public_meta.is_none());
    assert!(default_bundle.public_assets.is_empty());

    let default_state = WebServerState::new(
        Arc::new(default_bundle.clone()),
        None,
        true,
        false,
        GuardMode::Off,
    );
    let default_app = build_web_router(default_state);
    let l0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a0 = l0.local_addr().unwrap();
    let s0 = tokio::spawn(async move {
        let _ = axum::serve(l0, default_app).await;
    });
    let r_shell_def = raw_http(
        a0,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_shell_def.contains("<title>acme-site</title>"));
    assert!(!r_shell_def.contains("Acme OG Title"));
    assert!(!r_shell_def.contains("SECRET_BODY_CONTENT"));
    assert!(r_shell_def.contains("<noscript>"));
    let r_og_def = raw_http(
        a0,
        "GET /og-card.png HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_og_def.contains("404"),
        "default mode must not expose /og-card.png: {r_og_def}"
    );
    s0.abort();
    let _ = s0.await;

    // 3. Opt-in --public-meta + --public-assets baked into .vsweb v2 roundtrip (HMAC authenticated)
    let extracted = extract_public_meta_from_html(index_html).expect("extracted public meta");
    let optin_bundle = default_bundle
        .with_public_meta(Some(extracted))
        .with_public_assets(&["og-card.png".into(), "robots.txt".into()])
        .unwrap();
    let raw_bytes = optin_bundle.to_bytes().unwrap();
    let reloaded = WebBundle::from_bytes(mk.clone(), &raw_bytes).unwrap();
    assert!(reloaded.public_meta.is_some());
    assert_eq!(reloaded.public_assets, vec!["og-card.png", "robots.txt"]);
    // Pre-derived asset_key + aad_info decrypts asset cleanly without re-running HKDF
    assert_eq!(reloaded.decrypt_asset("og-card.png").unwrap(), b"PNGDATA");

    let state = WebServerState::new(Arc::new(reloaded), None, true, false, GuardMode::Off);
    let app = build_web_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 4. Shell HTML escapes XSS attempts, omits disallowed tags/URLs, preserves allowlisted OG/link tags
    let shell_resp = raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(shell_resp.contains("200 OK"));
    assert!(
        shell_resp.contains("<title>Acme &amp; Co &lt;script&gt;alert(1)&lt;/script&gt;</title>")
    );
    assert!(shell_resp
        .contains("<meta data-vs-shell-meta property=\"og:title\" content=\"Acme OG Title\">"));
    assert!(shell_resp
        .contains("<meta data-vs-shell-meta property=\"og:image\" content=\"/og-card.png\">"));
    assert!(
        shell_resp.contains("<meta data-vs-shell-meta name=\"theme-color\" content=\"#0058E6\">")
    );
    assert!(shell_resp.contains("<link data-vs-shell-meta rel=\"icon\" href=\"/favicon.svg\">"));
    assert!(!shell_resp.contains("<script>alert(1)</script>"));
    assert!(!shell_resp.contains("LEAKED_SCRIPT_TITLE"));
    assert!(!shell_resp.contains("LEAKED_SCRIPT_OG"));
    assert!(!shell_resp.contains("LEAKED_STYLE_META"));
    assert!(!shell_resp.contains("javascript:alert(1)"));
    assert!(shell_resp.contains("data-vs-shell-style"));
    assert!(shell_resp.contains("data-vs-shell-meta"));
    assert!(!shell_resp.contains("evil.example"));
    assert!(!shell_resp.contains("DO_NOT_EXPOSE_THIS"));
    assert!(!shell_resp.contains("secret-app.css"));
    assert!(!shell_resp.contains("SECRET_BODY_CONTENT"));

    // 5. Public asset serves plaintext with sandbox CSP + nosniff + ETag + 304 Not Modified
    let og_resp = raw_http(
        addr,
        "GET /og-card.png HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(og_resp.contains("200 OK"));
    assert!(og_resp
        .to_ascii_lowercase()
        .contains("content-type: image/png"));
    assert!(og_resp
        .to_ascii_lowercase()
        .contains("content-security-policy: default-src 'none'; sandbox"));
    assert!(og_resp.ends_with("PNGDATA"));
    let og_etag = state.public_assets.get("og-card.png").unwrap().etag.clone();
    let og_304 = raw_http(
        addr,
        &format!(
            "GET /og-card.png HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: W/{og_etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        og_304.starts_with("HTTP/1.1 304 Not Modified"),
        "got: {og_304}"
    );

    // 6. Sealed /assets/* and /__vibeslayer/loader.js return 304 Not Modified on If-None-Match
    let sealed_etag = state.bundle.assets.get("index.html").unwrap().etag.clone();
    let asset_304 = raw_http(
        addr,
        &format!(
            "GET /assets/index.html HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"other\", {sealed_etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        asset_304.starts_with("HTTP/1.1 304 Not Modified"),
        "expected 304 on /assets/index.html, got: {asset_304}"
    );
    // ?v= mismatch STILL returns 409 Conflict even if If-None-Match is sent
    let asset_409 = raw_http(
        addr,
        &format!(
            "GET /assets/index.html?v=stale000 HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {sealed_etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        asset_409.contains("409"),
        "expected 409 on stale ?v=, got: {asset_409}"
    );

    let loader_resp = raw_http(
        addr,
        "GET /__vibeslayer/loader.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(loader_resp.contains("200 OK"));
    for tok in [
        "resolveEntryHtmlPath",
        "copySafeElementAttrs",
        "cssReady",
        "vs-lease-error",
        "renderShellError",
        "vibeSlayerDecryptAsset",
        "vibeSlayerSeal",
    ] {
        assert!(loader_resp.contains(tok), "loader.js missing token: {tok}");
    }
    let loader_etag_line = loader_resp
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("etag:"))
        .expect("loader.js must emit ETag header");
    let loader_etag = loader_etag_line.split_once(':').unwrap().1.trim();
    let loader_304 = raw_http(
        addr,
        &format!(
            "GET /__vibeslayer/loader.js HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {loader_etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        loader_304.starts_with("HTTP/1.1 304 Not Modified"),
        "expected 304 on loader.js, got: {loader_304}"
    );

    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn coderabbit_public_meta_nested_template_malformed_attr_and_percent_decoded_public_asset() {
    // 1. Nested <template>, <script> containing "</template>", bogus `< /template>` / `1 < 2`,
    //    legacy head elements (<basefont>/<bgsound>/<noframes>), malformed quoted '>',
    //    and implicit body start (<main><svg><title>) must neither leak PRIVATE nor hang
    let tricky_html = r#"<!doctype html><html><head>
<basefont size=3><noframes><title>PRIVATE_NOFRAMES</title></noframes>
<meta name=description content=ok ">">
<template><template></template><meta name="description" content="PRIVATE_TEMPLATE_LEAK"></template>
<template><! </template> ><meta name="description" content="PRIVATE_BOGUS_COMMENT"></template>
<template><svg><![CDATA[<template></template>]]></svg><meta name=description content=PRIVATE_CDATA_LEAK></template>
<template><math><annotation-xml encoding="text&#x2f;html"><template/></template><meta name=description content=PRIVATE_ANN_ENTITY></annotation-xml></math></template>
<template><svg><foreignObject><div></foreignObject><script/>const s = "</template><meta name=description content=PRIVATE_FO_DIV>";</script></div></foreignObject></svg></template>
<template>< /template>1 < 2<script>const s = "</template>";</script><meta name="description" content="PRIVATE_SCRIPT_TPL"></template>
<meta property="og:title" content="Safe Public Title">
</head><body></body></html>"#;
    let meta = extract_public_meta_from_html(tricky_html).expect("extracted safe meta");
    let rendered = format!("{meta:?}");
    assert!(
        rendered.contains("Safe Public Title"),
        "expected Safe Public Title, got: {rendered}"
    );
    assert!(
        !rendered.contains("PRIVATE_TEMPLATE_LEAK")
            && !rendered.contains("PRIVATE_BOGUS_COMMENT")
            && !rendered.contains("PRIVATE_CDATA_LEAK")
            && !rendered.contains("PRIVATE_ANN_ENTITY")
            && !rendered.contains("PRIVATE_FO_DIV")
            && !rendered.contains("PRIVATE_SCRIPT_TPL")
            && !rendered.contains("PRIVATE_NOFRAMES"),
        "template/noframes content leaked into public_meta: {rendered}"
    );
    for breakout_html in [
        "<head><template><svg></p><![CDATA[></template><title>PublicBreakP</title>]]></head>",
        "<head><template><svg></br><![CDATA[></template><title>PublicBreakBr</title>]]></head>",
        "<head><template><svg><font color=red><![CDATA[></template><title>PublicBreakFont</title>]]></head>",
        "<head><template><svg><foreignObject><p>A<p>B</p></foreignObject><script/></svg></template><title>PublicBreakImpP</title></head>",
        "<head><template><svg><foreignObject><svg/></foreignObject><script/></svg></template><title>PublicBreakSelfSvg</title></head>",
    ] {
        let bm = extract_public_meta_from_html(breakout_html)
            .expect("foreign breakout must resume HTML parsing and extract title");
        assert!(
            bm.title.as_deref().is_some_and(|t| t.starts_with("PublicBreak")),
            "expected PublicBreak* title for {breakout_html}, got: {bm:?}"
        );
    }
    let implicit_body_html =
        "<html><head><main><svg><title>PRIVATE_SVG_TITLE</title></svg></main></html>";
    assert!(
        extract_public_meta_from_html(implicit_body_html).is_none(),
        "implicit body <main><svg><title> must not leak into public_meta"
    );

    // 2. Percent-encoded public asset (/brand%20card.png -> "brand card.png") serves 200
    let key = SecretKey32::generate().unwrap();
    let bundle = WebBundle::seal_files(
        "cr-pct-site",
        key.clone(),
        vec![
            (
                "index.html".into(),
                "text/html; charset=utf-8".into(),
                b"<html><body>ok</body></html>".to_vec(),
            ),
            (
                "brand card.png".into(),
                "image/png".into(),
                b"\x89PNG\r\n\x1a\nCARD".to_vec(),
            ),
        ],
    )
    .unwrap()
    .with_public_assets(&["brand card.png".into()])
    .unwrap();
    let raw = bundle.to_bytes().unwrap();
    let reloaded = WebBundle::from_bytes(key, &raw).unwrap();
    let state = WebServerState::new(Arc::new(reloaded), None, true, true, GuardMode::Off)
        .with_public_assets(&[])
        .unwrap();
    let app = build_web_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ok_resp = raw_http(
        addr,
        "GET /brand%20card.png HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK") && ok_resp.contains("CARD"),
        "expected 200 for /brand%20card.png, got: {ok_resp}"
    );

    let loader_resp = raw_http(
        addr,
        "GET /__vibeslayer/loader.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        loader_resp.contains("decodeSegments = true")
            && loader_resp.contains("literalNorm && keys.has(literalNorm)")
            && loader_resp.contains("decodedNorm && keys.has(decodedNorm)"),
        "loader.js must select normalized paths by keys.has() membership"
    );

    srv.abort();
    let _ = srv.await;
}

async fn raw_http(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}
