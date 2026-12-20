#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use vs_crypto::{
    mint_session_grant, now_unix_secs, verify_session_grant, SecretKey32, SessionGrantClaims,
};
use vs_server::resolve_client_ip;

/// Deterministic xorshift64* PRNG (zero external dependencies).
struct Xorshift64Star(u64);

impl Xorshift64Star {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0;
        while i < dst.len() {
            let w = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&w[..take]);
            i += take;
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }
}

#[test]
fn fuzz_resolve_client_ip_and_session_grant_parsers_fail_closed() {
    let mut rng = Xorshift64Star::new(0x5653_5352_5600_0001);
    let trusted: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().unwrap(),
        "172.16.0.0/12".parse().unwrap(),
        "fd00::/8".parse().unwrap(),
    ];
    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let trusted_v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));

    // 1. 1,000 seeded adversarial X-Forwarded-For headers
    let tokens = [
        "198.51.100.7",
        "10.1.2.3",
        "2001:db8::42",
        "fd00::99",
        "not-an-ip",
        "",
        "   ",
        "999.999.999.999",
        "1.2.3.4:8080",
        "1.2.3.4\0evil",
        "1.2.3.4\r\nX-Injected: 1",
        "unknown",
        "::::",
        "[::1]",
    ];
    for iter in 0..1_000usize {
        let header = if iter % 3 == 0 {
            let parts = 1 + rng.next_usize(12);
            let mut s = String::new();
            for p in 0..parts {
                if p > 0 {
                    s.push(',');
                }
                s.push_str(tokens[rng.next_usize(tokens.len())]);
            }
            s
        } else {
            let raw = rng.random_vec(96);
            String::from_utf8_lossy(&raw).into_owned()
        };

        // Untrusted peer ALWAYS ignores XFF
        assert_eq!(
            resolve_client_ip(untrusted_peer, Some(&header), &trusted),
            untrusted_peer
        );
        // Trusted peer NEVER panics on malformed XFF
        let _ = resolve_client_ip(trusted_peer, Some(&header), &trusted);
        let _ = resolve_client_ip(trusted_v6, Some(&header), &trusted);

        // Trailing malformed hop ALWAYS fails closed to peer
        let poisoned = format!("198.51.100.77, {header}, bad-hop-token");
        assert_eq!(
            resolve_client_ip(trusted_peer, Some(&poisoned), &trusted),
            trusted_peer
        );
    }

    // 2. Session grant parser: valid roundtrip + 1,000 seeded malformed/forged tokens
    let signing_key = SecretKey32::from_bytes([0x6Du8; 32]);
    let now = now_unix_secs();
    let valid_tok = mint_session_grant(
        &signing_key,
        &SessionGrantClaims {
            sub: "user-1".into(),
            aud: "demo-site".into(),
            asset_id: "app.js".into(),
            jti: "jti-baseline-1".into(),
            iat: now,
            exp: now + 300,
            scopes: vec!["web:lease".into()],
        },
    )
    .unwrap();
    let parsed = verify_session_grant(
        &signing_key,
        &valid_tok,
        Some("demo-site"),
        Some("app.js"),
        Some(now),
    )
    .unwrap();
    assert_eq!(parsed.sub, "user-1");

    let valid_bytes = valid_tok.as_bytes();
    for iter in 0..1_000usize {
        let candidate = match iter % 5 {
            0 => String::new(),
            1 => {
                let mut b = valid_bytes.to_vec();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 1u8 << rng.next_usize(6);
                String::from_utf8_lossy(&b).into_owned()
            }
            2 => {
                let cut = rng.next_usize(valid_bytes.len());
                String::from_utf8_lossy(&valid_bytes[..cut]).into_owned()
            }
            3 => {
                let raw = rng.random_vec(256);
                let s = String::from_utf8_lossy(&raw);
                format!("{s}.{s}.{s}")
            }
            _ => {
                let raw = rng.random_vec(512);
                String::from_utf8_lossy(&raw).into_owned()
            }
        };
        if candidate != valid_tok {
            assert!(
                verify_session_grant(
                    &signing_key,
                    &candidate,
                    Some("demo-site"),
                    Some("app.js"),
                    Some(now),
                )
                .is_err(),
                "session grant iter={iter} unexpectedly verified"
            );
        }
    }
}

#[cfg(feature = "web")]
mod web_fuzz {
    use super::Xorshift64Star;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vs_crypto::{hkdf_sha256_32, hmac_sha256_parts, SecretKey32};
    use vs_server::ux_audit::{parse_css_color, parse_hex_color};
    use vs_server::web::{build_web_router, GuardMode, WebBundle, WebServerState};

    fn sign_vsweb_payload(master_key: &SecretKey32, json_bytes: &[u8]) -> Vec<u8> {
        let mac_key = hkdf_sha256_32(
            master_key.as_bytes(),
            b"VSWEB_V2_BUNDLE_MAC_SALT",
            b"VSWEB_V2_BUNDLE_MAC_V2",
        )
        .unwrap();
        let mac = hmac_sha256_parts(mac_key.as_bytes(), &[b"VSWEB_V2_MAC|", json_bytes]);
        let mut out = Vec::with_capacity(40 + json_bytes.len());
        out.extend_from_slice(b"VSWEBV02");
        out.extend_from_slice(&mac);
        out.extend_from_slice(json_bytes);
        out
    }

    async fn send_raw_http_bytes(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn parse_status_code(resp: &str) -> Option<u16> {
        resp.lines()
            .next()?
            .split_whitespace()
            .nth(1)?
            .parse::<u16>()
            .ok()
    }

    #[test]
    fn fuzz_vsweb_bundle_from_bytes_and_ux_color_parsers() {
        let mut rng = Xorshift64Star::new(0x5653_5745_4200_0002);
        let mk = SecretKey32::from_bytes([0x4Bu8; 32]);
        let bundle = WebBundle::seal_files(
            "fuzz-site",
            mk.clone(),
            vec![(
                "index.html".into(),
                "text/html".into(),
                b"<h1>ok</h1>".to_vec(),
            )],
        )
        .unwrap();
        let valid_raw = bundle.to_bytes().unwrap();
        let roundtrip = WebBundle::from_bytes(mk.clone(), &valid_raw).unwrap();
        assert_eq!(roundtrip.site_id, "fuzz-site");
        assert!(roundtrip.assets.contains_key("index.html"));

        // Every truncated prefix fails closed
        for cut in 0..=45.min(valid_raw.len()) {
            assert!(WebBundle::from_bytes(mk.clone(), &valid_raw[..cut]).is_err());
        }

        // MAC-valid payloads carrying malformed JSON / invalid UTF-8 / bad versions / corrupt blobs
        let malformed_signed_payloads: &[&[u8]] = &[
            b"",
            b"{",
            &[0xFF, 0xFE, 0xFD, 0xFC],
            br#"{"version":1,"site_id":"x","assets":[]}"#,
            br#"{"version":3,"site_id":"x","assets":[]}"#,
            br#"{"version":4294967295,"site_id":"x","assets":[]}"#,
            br#"{"version":2,"site_id":"x","assets":[{"path":"a","content_type":"t","etag":"e","blob":"!!!not-base64!!!","asset_salt":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}]}"#,
            br#"{"version":2,"site_id":"x","assets":[{"path":"a","content_type":"t","etag":"e","blob":[999,-1],"asset_salt":[0]}]}"#,
            br#"{"version":2,"site_id":"x","assets":[{"path":"a","content_type":"t","etag":"e","blob":{},"asset_salt":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}]}"#,
        ];
        for (idx, payload) in malformed_signed_payloads.iter().enumerate() {
            let framed = sign_vsweb_payload(&mk, payload);
            assert!(
                WebBundle::from_bytes(mk.clone(), &framed).is_err(),
                "signed malformed payload[{idx}] unexpectedly parsed"
            );
        }

        // 1,000 seeded byte mutations on .vsweb v2 containers -> never panics, always Err
        for iter in 0..1_000usize {
            let candidate = match iter % 6 {
                0 => Vec::new(),
                1 => {
                    let mut m = valid_raw.clone();
                    let pos = rng.next_usize(m.len());
                    m[pos] ^= 1u8 << rng.next_usize(8);
                    m
                }
                2 => {
                    let cut = rng.next_usize(valid_raw.len());
                    valid_raw[..cut].to_vec()
                }
                3 => {
                    let mut m = valid_raw.clone();
                    let extra_len = 1 + rng.next_usize(64);
                    let mut extra = vec![0u8; extra_len];
                    rng.fill_bytes(&mut extra);
                    m.extend_from_slice(&extra);
                    m
                }
                4 => {
                    // Valid MAC over arbitrary random bytes -> exercises serde_json error paths
                    let body = rng.random_vec(256);
                    sign_vsweb_payload(&mk, &body)
                }
                _ => {
                    let mut m = rng.random_vec(512);
                    if m.len() >= 8 {
                        m[..8].copy_from_slice(b"VSWEBV02");
                    }
                    m
                }
            };
            assert!(
                WebBundle::from_bytes(mk.clone(), &candidate).is_err(),
                "vsweb iter={iter} unexpectedly succeeded"
            );
        }

        // 600 seeded adversarial CSS color strings into ux_audit parsers -> never panics
        let prefixes = ["#", "rgb(", "rgba(", "RGBA(", "  #", ""];
        for iter in 0..600usize {
            let raw = rng.random_vec(48);
            let s = format!(
                "{}{}",
                prefixes[iter % prefixes.len()],
                String::from_utf8_lossy(&raw)
            );
            let _ = parse_hex_color(&s);
            let _ = parse_css_color(&s, (255, 255, 255));
        }
    }

    fn build_http_req(method: &str, path: &str, extra_headers: &[u8], body: &[u8]) -> Vec<u8> {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n").into_bytes();
        req.extend_from_slice(extra_headers);
        if !body.is_empty() || method == "POST" {
            req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        req.extend_from_slice(b"Connection: close\r\n\r\n");
        req.extend_from_slice(body);
        req
    }

    #[tokio::test]
    async fn fuzz_web_router_rejects_malformed_lease_headers_and_bodies() {
        let mk = SecretKey32::from_bytes([0x19u8; 32]);
        let auth_key = SecretKey32::from_bytes([0x28u8; 32]);
        let bundle = WebBundle::seal_files(
            "fuzz-web",
            mk,
            vec![(
                "app.js".into(),
                "application/javascript".into(),
                b"console.log(1);".to_vec(),
            )],
        )
        .unwrap();
        let state = WebServerState::new(
            Arc::new(bundle),
            Some(auth_key),
            false,
            false,
            GuardMode::Observe,
        );
        let app = build_web_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let huge_paths: Vec<String> = (0..300).map(|i| format!("a{i}.js")).collect();
        let huge_paths_body = serde_json::json!({
            "client_pub_b64": "AAAA",
            "asset_paths": huge_paths
        })
        .to_string();
        let oversized_body = format!("{{\"client_pub_b64\":\"{}\"}}", "A".repeat(20_000));
        let json_hdr = b"Content-Type: application/json\r\n";
        let bad_utf8_hdr = [
            &b"Authorization: Bearer "[..],
            &[0xFF, 0xFE, 0x80],
            &b"\r\nX-VibeSlayer-Resume: "[..],
            &[0xC0, 0xAF],
            &b"\r\nContent-Type: application/json\r\n"[..],
        ]
        .concat();

        let malformed_requests: Vec<Vec<u8>> = vec![
            // Malformed JSON body
            build_http_req("POST", "/__vibeslayer/lease", json_hdr, b"{bad!"),
            // Unauthenticated valid-JSON lease request -> 401
            build_http_req(
                "POST",
                "/__vibeslayer/lease",
                json_hdr,
                br#"{"client_pub_b64":"invalid"}"#,
            ),
            // Invalid UTF-8 bytes in Authorization & X-VibeSlayer-Resume headers -> 401
            build_http_req(
                "POST",
                "/__vibeslayer/lease",
                &bad_utf8_hdr,
                br#"{"client_pub_b64":"invalid"}"#,
            ),
            // Too many asset_paths (> 256) -> 400
            build_http_req(
                "POST",
                "/__vibeslayer/lease",
                json_hdr,
                huge_paths_body.as_bytes(),
            ),
            // Oversized JSON body (> 16 KiB DefaultBodyLimit) -> 413
            build_http_req(
                "POST",
                "/__vibeslayer/lease",
                json_hdr,
                oversized_body.as_bytes(),
            ),
            // Cross-site Origin mismatch + forged resume token -> 401
            build_http_req(
                "POST",
                "/__vibeslayer/lease",
                b"Origin: https://evil.test\r\nSec-Fetch-Site: cross-site\r\nX-VibeSlayer-Resume: forged.token\r\nContent-Type: application/json\r\n",
                br#"{"client_pub_b64":"invalid"}"#,
            ),
            // Asset traversal & mismatched etag version -> 404 / 409
            build_http_req("GET", "/assets/../../etc/passwd", b"", b""),
            build_http_req("GET", "/assets/app.js?v=wrong_etag", b"", b""),
            build_http_req("GET", "/assets/%00%ff%fe", b"", b""),
        ];

        for (idx, req) in malformed_requests.iter().enumerate() {
            let resp = send_raw_http_bytes(addr, req).await;
            let status = parse_status_code(&resp).unwrap_or(0);
            assert!(
                (400..500).contains(&status) && status != 408,
                "web fuzz req[{idx}] expected non-timeout 4xx fail-closed, got status={status} resp={resp:?}"
            );
        }

        // Server stays healthy after malformed storm
        let shell = send_raw_http_bytes(addr, &build_http_req("GET", "/", b"", b"")).await;
        assert_eq!(parse_status_code(&shell), Some(200));

        srv.abort();
    }
}

#[cfg(feature = "3d")]
mod server_3d_fuzz {
    use super::Xorshift64Star;
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vs_3d::AssetCatalog;
    use vs_crypto::{mint_session_grant, now_unix_secs, SecretKey32, SessionGrantClaims};
    use vs_server::{build_3d_router, App3dState, Server3dConfig};

    async fn send_raw_http_bytes(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn parse_status_code(resp: &str) -> Option<u16> {
        resp.lines()
            .next()?
            .split_whitespace()
            .nth(1)?
            .parse::<u16>()
            .ok()
    }

    fn build_http_req(method: &str, path: &str, extra_headers: &[u8], body: &[u8]) -> Vec<u8> {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n").into_bytes();
        req.extend_from_slice(extra_headers);
        if !body.is_empty() || method == "POST" {
            req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        req.extend_from_slice(b"Connection: close\r\n\r\n");
        req.extend_from_slice(body);
        req
    }

    #[tokio::test]
    async fn fuzz_3d_router_rejects_malformed_session_frame_and_trace_inputs() {
        let mut rng = Xorshift64Star::new(0x5653_3344_5352_0003);
        let wm_key = SecretKey32::from_bytes([0xA1u8; 32]);
        let auth_key = SecretKey32::from_bytes([0xB2u8; 32]);
        let mut cfg = Server3dConfig::new(wm_key);
        cfg.auth_signing_key = Some(auth_key.clone());
        cfg.allowed_origins = vec!["https://trusted.example".into()];
        let state = App3dState::new(AssetCatalog::new(), cfg);
        let app = build_3d_router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let now = now_unix_secs();
        let trace_tok = mint_session_grant(
            &auth_key,
            &SessionGrantClaims {
                sub: "auditor-1".into(),
                aud: "https://trusted.example".into(),
                asset_id: String::new(),
                jti: "jti-trace-fuzz".into(),
                iat: now,
                exp: now + 300,
                scopes: vec!["forensics:trace".into()],
            },
        )
        .unwrap();

        let bad_png = {
            let mut v = vec![0u8; 1 + rng.next_usize(256)];
            rng.fill_bytes(&mut v);
            v
        };
        let mut png_sig_corrupt = vec![137u8, 80, 78, 71, 13, 10, 26, 10];
        png_sig_corrupt.extend_from_slice(&rng.random_vec(128));
        let trace_auth_hdr = format!("Authorization: Bearer {trace_tok}\r\n").into_bytes();

        let cases: Vec<Vec<u8>> = vec![
            // Disallowed Origin on session init -> 403
            build_http_req(
                "POST",
                "/v1/models/sku1/session",
                b"Origin: https://evil.test\r\nContent-Type: application/json\r\n",
                br#"{"client_pub_b64":"AA"}"#,
            ),
            // Malformed JSON on frame endpoint -> 400
            build_http_req(
                "POST",
                "/v1/models/sku1/frame",
                b"Content-Type: application/json\r\n",
                br#"{"yaw":NaN"#,
            ),
            // Unknown session_id on frame endpoint -> 401
            build_http_req(
                "POST",
                "/v1/models/sku1/frame",
                b"Content-Type: application/json\r\n",
                br#"{"session_id":"bogus","yaw":0.0,"pitch":0.0}"#,
            ),
            // Unauthenticated forensics trace fails closed -> 401
            build_http_req("POST", "/v1/forensics/trace", b"", b"DATA"),
            // Authenticated empty forensics trace fails closed -> 400
            build_http_req("POST", "/v1/forensics/trace", &trace_auth_hdr, b""),
            // Authenticated random garbage image fails closed -> 400
            build_http_req("POST", "/v1/forensics/trace", &trace_auth_hdr, &bad_png),
            // Authenticated truncated/corrupted PNG signature fails closed -> 400
            build_http_req(
                "POST",
                "/v1/forensics/trace",
                &trace_auth_hdr,
                &png_sig_corrupt,
            ),
        ];

        for (idx, req) in cases.iter().enumerate() {
            let resp = send_raw_http_bytes(addr, req).await;
            let status = parse_status_code(&resp).unwrap_or(0);
            assert!(
                (400..500).contains(&status) && status != 408,
                "3d fuzz req[{idx}] expected non-timeout 4xx fail-closed, got status={status} resp={resp:?}"
            );
        }

        // Health check confirms server survived untouched
        let health = send_raw_http_bytes(addr, &build_http_req("GET", "/healthz", b"", b"")).await;
        assert_eq!(parse_status_code(&health), Some(200));

        srv.abort();
    }
}
