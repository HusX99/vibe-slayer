#![forbid(unsafe_code)]
#![cfg(feature = "cli")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_vibe-slayer");
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vs_cli_e2e_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            stderr_thread: None,
        }
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn set_stderr_thread(&mut self, handle: thread::JoinHandle<()>) {
        self.stderr_thread = Some(handle);
    }

    fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_key_file_0600(path: &Path, key_hex: &str) {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).expect("create 0600 key file");
    writeln!(f, "{key_hex}").expect("write key file");
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("VIBESLAYER_KEY")
        .env_remove("VS_VEILBREAK_KEY")
        .output()
        .expect("execute vibe-slayer binary")
}

fn parse_stdout_json(out: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("expected valid JSON on stdout ({e})\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

fn parse_bound_addr(line: &str) -> Option<SocketAddr> {
    let idx = line.find("http://127.0.0.1:")?;
    let rest = &line[idx + "http://".len()..];
    let host_port = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';'))
        .next()?;
    host_port.parse::<SocketAddr>().ok()
}

fn http_raw_request(addr: SocketAddr, req: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .expect("connect to loopback vibe-slayer serve");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set socket read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set socket write timeout");
    stream
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response should contain header terminator");
    let head = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
    (head, raw[hdr_end + 4..].to_vec())
}

fn http_get_with_headers(addr: SocketAddr, path: &str, extra_headers: &str) -> String {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{extra_headers}Connection: close\r\n\r\n",
        addr.port()
    );
    let (head, body) = http_raw_request(addr, &req);
    let body_str = String::from_utf8(body).expect("HTTP response body should be valid UTF-8");
    format!("{head}\r\n\r\n{body_str}")
}

fn http_get(addr: SocketAddr, path: &str) -> String {
    http_get_with_headers(addr, path, "")
}

#[test]
fn vault_seal_inspect_unseal_roundtrip_and_tamper_rejection() {
    let tmp = TempDir::new("vault");
    let key_path = tmp.path().join("vault.key");
    let plain_path = tmp.path().join("payload.bin");
    let sealed_path = tmp.path().join("payload.vsp3");
    let restored_path = tmp.path().join("restored.bin");
    let tampered_path = tmp.path().join("tampered.vsp3");
    let tampered_out_path = tmp.path().join("tampered_out.bin");

    let key_hex = ["01234567", "89abcdef"].concat().repeat(4);
    write_key_file_0600(&key_path, &key_hex);

    // Multi-chunk (> 2 * 64 KiB) deterministic binary payload with non-aligned tail.
    let plain_len: usize = 140 * 1024 + 37;
    let plain: Vec<u8> = (0..plain_len)
        .map(|i| (i.wrapping_mul(31).wrapping_add(i >> 7) ^ 0x5A) as u8)
        .collect();
    fs::write(&plain_path, &plain).expect("write input payload");

    let key_s = key_path.to_str().unwrap();
    let plain_s = plain_path.to_str().unwrap();
    let sealed_s = sealed_path.to_str().unwrap();
    let restored_s = restored_path.to_str().unwrap();

    // 1. Seal
    let seal_out = run_cli(&[
        "--json",
        "--no-anim",
        "vault",
        "seal",
        plain_s,
        "--out",
        sealed_s,
        "--key-file",
        key_s,
        "--domain",
        "e2e",
        "--asset-id",
        "weights-01",
        "--context",
        "prod",
    ]);
    assert!(
        seal_out.status.success(),
        "vault seal failed: {}",
        String::from_utf8_lossy(&seal_out.stderr)
    );
    let seal_json = parse_stdout_json(&seal_out);
    assert_eq!(seal_json["ok"], true);
    assert_eq!(seal_json["format"], "vspk3-v2-stream");
    assert!(
        seal_json["outputBytes"].as_u64().unwrap() > plain.len() as u64,
        "sealed output should exceed plaintext size"
    );

    // 2. Inspect (--json)
    let inspect_out = run_cli(&[
        "--json",
        "--no-anim",
        "vault",
        "inspect",
        sealed_s,
        "--key-file",
        key_s,
        "--domain",
        "e2e",
        "--asset-id",
        "weights-01",
        "--context",
        "prod",
    ]);
    assert!(
        inspect_out.status.success(),
        "vault inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json = parse_stdout_json(&inspect_out);
    assert_eq!(inspect_json["ok"], true);
    assert_eq!(inspect_json["format"], "vspk3-v2-stream");
    assert_eq!(inspect_json["chunkCount"].as_u64(), Some(3));

    // 3. Unseal + byte-for-byte comparison
    let unseal_out = run_cli(&[
        "--json",
        "--no-anim",
        "vault",
        "unseal",
        sealed_s,
        "--out",
        restored_s,
        "--key-file",
        key_s,
        "--domain",
        "e2e",
        "--asset-id",
        "weights-01",
        "--context",
        "prod",
    ]);
    assert!(
        unseal_out.status.success(),
        "vault unseal failed: {}",
        String::from_utf8_lossy(&unseal_out.stderr)
    );
    let unseal_json = parse_stdout_json(&unseal_out);
    assert_eq!(unseal_json["ok"], true);
    assert_eq!(unseal_json["plainBytes"].as_u64(), Some(plain.len() as u64));

    let restored = fs::read(&restored_path).expect("read unsealed payload");
    assert_eq!(
        restored, plain,
        "unsealed bytes must match original byte-for-byte"
    );

    // 4. Tampered vault fails non-zero and never leaves partial output behind
    let mut tampered = fs::read(&sealed_path).expect("read sealed vault");
    let flip_idx = tampered.len() - 5;
    tampered[flip_idx] ^= 0x01;
    fs::write(&tampered_path, &tampered).expect("write tampered vault");

    let tampered_s = tampered_path.to_str().unwrap();
    let tampered_out_s = tampered_out_path.to_str().unwrap();

    let bad_unseal = run_cli(&[
        "--json",
        "--no-anim",
        "vault",
        "unseal",
        tampered_s,
        "--out",
        tampered_out_s,
        "--key-file",
        key_s,
        "--domain",
        "e2e",
        "--asset-id",
        "weights-01",
        "--context",
        "prod",
    ]);
    assert!(
        !bad_unseal.status.success(),
        "tampered vault unseal must fail with non-zero exit"
    );
    assert!(
        !tampered_out_path.exists(),
        "failed unseal must not leave output file on disk"
    );

    let bad_inspect = run_cli(&[
        "--json",
        "--no-anim",
        "vault",
        "inspect",
        tampered_s,
        "--key-file",
        key_s,
        "--domain",
        "e2e",
        "--asset-id",
        "weights-01",
        "--context",
        "prod",
    ]);
    assert!(
        !bad_inspect.status.success(),
        "tampered vault inspect must fail with non-zero exit"
    );
}

#[test]
fn website_seal_and_serve_loopback_http_shell() {
    let tmp = TempDir::new("web_serve");
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&site_dir).expect("create site fixture dir");

    let html_secret = "E2E_SEALED_HTML_SECRET_MARKER_42";
    let js_secret = "E2E_SEALED_JS_SECRET_MARKER_99";

    fs::write(
        site_dir.join("index.html"),
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\
             <title>Sealed Fixture</title></head><body><h1>{html_secret}</h1>\
             <script src=\"/app.js\"></script></body></html>"
        ),
    )
    .expect("write index.html");
    fs::write(
        site_dir.join("app.js"),
        format!("window.__marker = \"{js_secret}\";\n"),
    )
    .expect("write app.js");

    let bundle_path = tmp.path().join("site.vsweb");
    let key_path = tmp.path().join("site.key");

    // 1. Seal static directory into .vsweb v2 archive
    let pack_out = run_cli(&[
        "--json",
        "--no-anim",
        "website",
        site_dir.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--key-out",
        key_path.to_str().unwrap(),
        "--site-id",
        "e2e-web-site",
    ]);
    assert!(
        pack_out.status.success(),
        "website seal failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_json = parse_stdout_json(&pack_out);
    assert_eq!(pack_json["ok"], true);
    assert_eq!(pack_json["format"], "vsweb-v2");
    assert_eq!(pack_json["siteId"], "e2e-web-site");
    assert_eq!(pack_json["files"], 2);

    let bundle_bytes = fs::read(&bundle_path).expect("read .vsweb bundle");
    let bundle_lossy = String::from_utf8_lossy(&bundle_bytes);
    assert!(
        !bundle_lossy.contains(html_secret) && !bundle_lossy.contains(js_secret),
        "plaintext secrets must not appear in sealed .vsweb archive"
    );

    // 2. Spawn live `serve` on ephemeral loopback port 127.0.0.1:0 with RAII cleanup
    let child = Command::new(BIN)
        .args([
            "--json",
            "--no-anim",
            "serve",
            bundle_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--allow-anonymous-public-site",
        ])
        .env_remove("VIBESLAYER_KEY")
        .env_remove("VS_VEILBREAK_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vibe-slayer serve");
    let mut server = ChildGuard::new(child);
    let stderr = server.take_stderr().expect("piped stderr");

    let (tx, rx) = mpsc::channel::<Result<SocketAddr, String>>();
    server.set_stderr_thread(thread::spawn(move || {
        let mut captured = String::new();
        let mut sent = false;
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            captured.push_str(&line);
            captured.push('\n');
            if !sent {
                if let Some(addr) = parse_bound_addr(&line) {
                    let _ = tx.send(Ok(addr));
                    sent = true;
                }
            }
        }
        if !sent {
            let _ = tx.send(Err(captured));
        }
    }));

    let addr = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("timed out waiting for vibe-slayer serve to bind")
        .unwrap_or_else(|log| panic!("vibe-slayer serve exited before binding:\n{log}"));

    // 3. Verify GET / returns 200 sealed HTML bootstrap shell without plaintext leaks
    let resp = http_get(addr, "/");
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response:\n{resp}"));
    assert!(
        head.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected HTTP 200 OK, got:\n{head}"
    );
    let head_lower = head.to_ascii_lowercase();
    assert!(
        head_lower.contains("content-type: text/html"),
        "missing text/html header:\n{head}"
    );
    assert!(
        head_lower.contains("content-security-policy:"),
        "missing CSP header:\n{head}"
    );
    assert!(
        head_lower.contains("x-content-type-options: nosniff"),
        "missing nosniff header:\n{head}"
    );
    assert!(
        body.contains("<title>e2e-web-site</title>")
            && body.contains("<div id=\"app\"></div>")
            && body.contains("/__vibeslayer/loader.js"),
        "unexpected bootstrap shell body:\n{body}"
    );
    assert!(
        !body.contains(html_secret) && !body.contains(js_secret),
        "sealed HTML shell must never expose plaintext site content"
    );

    // 4. Verify GET /__vibeslayer/loader.js serves the WebCrypto loader script
    let loader_resp = http_get(addr, "/__vibeslayer/loader.js");
    let (loader_head, loader_body) = loader_resp
        .split_once("\r\n\r\n")
        .expect("malformed loader HTTP response");
    assert!(
        loader_head.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 for loader.js, got:\n{loader_head}"
    );
    assert!(
        loader_head
            .to_ascii_lowercase()
            .contains("content-type: application/javascript"),
        "expected JS content-type for loader.js:\n{loader_head}"
    );
    assert!(
        loader_body.contains("/__vibeslayer/lease"),
        "loader.js should reference /__vibeslayer/lease"
    );

    // Shut down server & join stderr reader before TempDir drops (important on Windows).
    server.shutdown();
}

#[test]
fn scan_and_audit_ux_strict_json_fixtures() {
    let tmp = TempDir::new("scan_audit");

    // 1. `scan` on clean directory -> exit 0, 0 findings
    let scan_clean = tmp.path().join("scan_clean");
    fs::create_dir_all(scan_clean.join("src")).expect("create scan_clean dir");
    fs::write(scan_clean.join("src/app.js"), "export const answer = 42;\n").expect("write app.js");

    let clean_scan_out = run_cli(&["--json", "--no-anim", "scan", scan_clean.to_str().unwrap()]);
    assert!(
        clean_scan_out.status.success(),
        "scan on clean dir failed: {}",
        String::from_utf8_lossy(&clean_scan_out.stderr)
    );
    let clean_scan_json = parse_stdout_json(&clean_scan_out);
    assert_eq!(clean_scan_json["scanned_files"].as_u64(), Some(1));
    assert_eq!(clean_scan_json["findings"].as_array().unwrap().len(), 0);

    // 2. `scan` on directory with synthetic leaked credential -> non-zero exit + finding reported
    let scan_dirty = tmp.path().join("scan_dirty");
    fs::create_dir_all(&scan_dirty).expect("create scan_dirty dir");
    // Assemble marker at runtime so static secret scanners do not flag this test file.
    let synthetic_pem_header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    fs::write(
        scan_dirty.join("leaked.txt"),
        format!("{synthetic_pem_header}\nsynthetic-test-fixture-not-a-real-key\n"),
    )
    .expect("write leaked.txt");

    let dirty_scan_out = run_cli(&["--json", "--no-anim", "scan", scan_dirty.to_str().unwrap()]);
    assert!(
        !dirty_scan_out.status.success(),
        "scan on dirty dir must exit non-zero"
    );
    let dirty_scan_json = parse_stdout_json(&dirty_scan_out);
    assert_eq!(dirty_scan_json["scanned_files"].as_u64(), Some(1));
    let scan_findings = dirty_scan_json["findings"].as_array().unwrap();
    assert_eq!(scan_findings.len(), 1);
    assert_eq!(scan_findings[0]["rule"], "PRIVATE_KEY_PEM");
    assert_eq!(scan_findings[0]["severity"], "HIGH");

    // 3. `audit-ux --strict --json` on clean HTML fixture -> exit 0
    let ux_clean = tmp.path().join("ux_clean");
    fs::create_dir_all(&ux_clean).expect("create ux_clean dir");
    fs::write(
        ux_clean.join("index.html"),
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  \
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n  \
         <title>Clean Site</title>\n</head>\n<body>\n  <a href=\"/docs\">Docs</a>\n</body>\n</html>\n",
    )
    .expect("write clean index.html");

    let ux_clean_out = run_cli(&[
        "--json",
        "--no-anim",
        "audit-ux",
        ux_clean.to_str().unwrap(),
        "--strict",
    ]);
    assert!(
        ux_clean_out.status.success(),
        "audit-ux --strict on clean HTML failed: {}",
        String::from_utf8_lossy(&ux_clean_out.stderr)
    );
    let ux_clean_json = parse_stdout_json(&ux_clean_out);
    assert_eq!(ux_clean_json["ok"], true);
    assert_eq!(ux_clean_json["strict"], true);
    assert_eq!(ux_clean_json["error_count"].as_u64(), Some(0));
    assert_eq!(ux_clean_json["warning_count"].as_u64(), Some(0));
    assert!(ux_clean_json["files_scanned"].as_u64().unwrap() >= 1);

    // 4. `audit-ux --strict --json` on failing HTML fixture -> non-zero exit + expected rules
    let ux_bad = tmp.path().join("ux_bad");
    fs::create_dir_all(&ux_bad).expect("create ux_bad dir");
    fs::write(
        ux_bad.join("index.html"),
        "<!doctype html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  \
         <title>Failing Site</title>\n</head>\n<body>\n  <a href=\"/about.html\">About</a>\n</body>\n</html>\n",
    )
    .expect("write failing index.html");

    let ux_bad_out = run_cli(&[
        "--json",
        "--no-anim",
        "audit-ux",
        ux_bad.to_str().unwrap(),
        "--strict",
    ]);
    assert!(
        !ux_bad_out.status.success(),
        "audit-ux --strict on failing HTML must exit non-zero"
    );
    let ux_bad_json = parse_stdout_json(&ux_bad_out);
    assert_eq!(ux_bad_json["ok"], false);
    assert_eq!(ux_bad_json["strict"], true);
    assert!(ux_bad_json["error_count"].as_u64().unwrap() >= 2);
    let rules: Vec<&str> = ux_bad_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    assert!(
        rules.contains(&"UX_MISSING_VIEWPORT"),
        "expected UX_MISSING_VIEWPORT in {rules:?}"
    );
    assert!(
        rules.contains(&"UX_CLEAN_ROUTES"),
        "expected UX_CLEAN_ROUTES in {rules:?}"
    );
}

#[test]
fn serve_veilbreak_key_startup_validation_hint_and_handoff_enforcement() {
    let tmp = TempDir::new("web_vb");
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&site_dir).expect("create site fixture dir");
    fs::write(
        site_dir.join("index.html"),
        "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width\"></head><body>ok</body></html>",
    )
    .expect("write index.html");

    let bundle_path = tmp.path().join("site.vsweb");
    let key_path = tmp.path().join("site.key");
    let pack_out = run_cli(&[
        "--json",
        "--no-anim",
        "website",
        site_dir.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--key-out",
        key_path.to_str().unwrap(),
        "--site-id",
        "vb-e2e",
    ]);
    assert!(pack_out.status.success());

    // 1. Short (< 32 byte) --require-veilbreak-key or VS_VEILBREAK_KEY fails closed at startup
    let short_flag = run_cli(&[
        "--no-anim",
        "serve",
        bundle_path.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
        "--key-file",
        key_path.to_str().unwrap(),
        "--allow-anonymous-public-site",
        "--require-veilbreak-key",
        "too-short-secret",
    ]);
    assert!(!short_flag.status.success());
    assert!(String::from_utf8_lossy(&short_flag.stderr).contains("at least 32 UTF-8 bytes"));

    let short_env = Command::new(BIN)
        .args([
            "--no-anim",
            "serve",
            bundle_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--allow-anonymous-public-site",
        ])
        .env_remove("VIBESLAYER_KEY")
        .env("VS_VEILBREAK_KEY", "short")
        .output()
        .expect("run short env serve");
    assert!(!short_env.status.success());

    // 2. Anonymous public site WITHOUT --require-veilbreak-key emits operator hint to stderr
    {
        let child = Command::new(BIN)
            .args([
                "--json",
                "--no-anim",
                "serve",
                bundle_path.to_str().unwrap(),
                "--bind",
                "127.0.0.1:0",
                "--key-file",
                key_path.to_str().unwrap(),
                "--allow-anonymous-public-site",
            ])
            .env_remove("VIBESLAYER_KEY")
            .env_remove("VS_VEILBREAK_KEY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn un-gated serve");
        let mut guard = ChildGuard::new(child);
        let stderr = guard.take_stderr().expect("piped stderr");
        let (tx, rx) = mpsc::channel::<String>();
        guard.set_stderr_thread(thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if line.contains("VEILBREAK_UPSTREAM_SIGN_KEY") {
                    let _ = tx.send(line);
                    break;
                }
            }
        }));
        let hint_line = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("expected operator hint on stderr for anonymous site without VS_VEILBREAK_KEY");
        assert!(hint_line.contains("VS_VEILBREAK_KEY"));
        assert!(!hint_line.contains("--upstream-sign-key"));
        assert!(!hint_line.contains("--require-veilbreak-key"));
        guard.shutdown();
    }

    // 3. With VS_VEILBREAK_KEY (>= 32 bytes):
    //    - GET /healthz, GET /, GET /__vibeslayer/loader.js -> 200 (empty shell reachable for VeilBreak gate injection)
    //    - POST /__vibeslayer/lease & GET /assets/* unsigned -> 403 fail-closed
    //    - POST /__vibeslayer/lease & GET /assets/* signed -> 200 OK
    let vb_secret = "cli-e2e-veilbreak-shared-secret!";
    let child = Command::new(BIN)
        .args([
            "--json",
            "--no-anim",
            "serve",
            bundle_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--allow-anonymous-public-site",
        ])
        .env_remove("VIBESLAYER_KEY")
        .env("VS_VEILBREAK_KEY", vb_secret)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn veilbreak-gated serve");
    let mut guard = ChildGuard::new(child);
    let stderr = guard.take_stderr().expect("piped stderr");
    let (tx, rx) = mpsc::channel::<Result<SocketAddr, String>>();
    guard.set_stderr_thread(thread::spawn(move || {
        let mut captured = String::new();
        let mut sent = false;
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            captured.push_str(&line);
            captured.push('\n');
            if !sent {
                if let Some(addr) = parse_bound_addr(&line) {
                    let _ = tx.send(Ok(addr));
                    sent = true;
                }
            }
        }
        if !sent {
            let _ = tx.send(Err(captured));
        }
    }));

    let addr = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("timed out waiting for gated serve to bind")
        .unwrap_or_else(|log| panic!("gated serve exited early:\n{log}"));

    let health = http_get(addr, "/healthz");
    assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "got: {health}");

    let shell = http_get(addr, "/");
    assert!(shell.starts_with("HTTP/1.1 200 OK\r\n"), "got: {shell}");
    assert!(
        shell.contains("/__vibeslayer/loader.js"),
        "expected bootstrap shell on /, got: {shell}"
    );

    let loader = http_get(addr, "/__vibeslayer/loader.js");
    assert!(loader.starts_with("HTTP/1.1 200 OK\r\n"), "got: {loader}");

    // Unsigned GET /assets/index.html -> 403
    let (asset_denied_head, _) = http_raw_request(
        addr,
        &format!(
            "GET /assets/index.html HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    );
    assert!(
        asset_denied_head.starts_with("HTTP/1.1 403"),
        "expected 403 on unsigned asset, got: {asset_denied_head}"
    );

    // Signed GET /assets/index.html -> 200 OK (encrypted ciphertext blob)
    let now = vs_crypto::now_unix_secs();
    let sign_vb = |method: &str, path: &str| -> String {
        let msg = format!("VB_VERIFIED_V1|{now}|{method}|{path}");
        let mac = vs_crypto::hmac_sha256(vb_secret.as_bytes(), msg.as_bytes());
        format!("v1.{now}.{}", hex::encode(mac))
    };
    let asset_hdr = sign_vb("GET", "/assets/index.html");
    let (asset_ok_head, asset_body) = http_raw_request(
        addr,
        &format!(
            "GET /assets/index.html HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-VeilBreak-Verified: {asset_hdr}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    );
    assert!(
        asset_ok_head.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 on signed asset, got: {asset_ok_head}"
    );
    assert!(
        asset_body.len() > 28,
        "expected encrypted asset blob (nonce + ct + tag)"
    );

    // Unsigned POST /__vibeslayer/lease -> 403
    let lease_body = r#"{"client_pub_b64":"BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU="}"#;
    let (lease_denied_head, _) = http_raw_request(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            addr.port(),
            lease_body.len()
        ),
    );
    assert!(
        lease_denied_head.starts_with("HTTP/1.1 403"),
        "expected 403 on unsigned lease, got: {lease_denied_head}"
    );

    // Signed POST /__vibeslayer/lease -> 200 OK
    let lease_hdr = sign_vb("POST", "/__vibeslayer/lease");
    let (lease_ok_head, lease_ok_body) = http_raw_request(
        addr,
        &format!(
            "POST /__vibeslayer/lease HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-VeilBreak-Verified: {lease_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lease_body}",
            addr.port(),
            lease_body.len()
        ),
    );
    assert!(
        lease_ok_head.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 on signed lease, got: {lease_ok_head}"
    );
    let lease_json: serde_json::Value =
        serde_json::from_slice(&lease_ok_body).expect("lease response JSON");
    assert!(lease_json["server_pub_b64"].is_string());

    guard.shutdown();
}

#[test]
fn serve_3d_upfront_glb_validation_and_forensic_audit_log_trace_roundtrip() {
    let dir = TempDir::new("serve3d_audit");
    let missing_glb = dir.path().join("does-not-exist.glb");
    let bad_glb = dir.path().join("corrupt.glb");
    fs::write(&bad_glb, b"NOT_A_GLTF_FILE_AT_ALL").expect("write bad glb");
    let bad_ver_glb = dir.path().join("bad_v1.glb");
    let mut v1_hdr = Vec::new();
    v1_hdr.extend_from_slice(b"glTF");
    v1_hdr.extend_from_slice(&1u32.to_le_bytes()); // unsupported version 1
    v1_hdr.extend_from_slice(&12u32.to_le_bytes());
    fs::write(&bad_ver_glb, &v1_hdr).expect("write v1 glb");
    let bad_len_glb = dir.path().join("truncated_len.glb");
    let mut trunc_hdr = Vec::new();
    trunc_hdr.extend_from_slice(b"glTF");
    trunc_hdr.extend_from_slice(&2u32.to_le_bytes());
    trunc_hdr.extend_from_slice(&9999u32.to_le_bytes()); // declared_len > file_len
    fs::write(&bad_len_glb, &trunc_hdr).expect("write truncated glb");
    let empty_dir = dir.path().join("empty_models");
    fs::create_dir_all(&empty_dir).expect("create empty models dir");
    let bad_dir = dir.path().join("bad_models");
    fs::create_dir_all(&bad_dir).expect("create bad models dir");
    fs::write(bad_dir.join("broken.glb"), b"NOT_A_GLTF_FILE").expect("write dir bad glb");
    let unused_key_out = dir.path().join("should_not_exist.key");

    // 1. Upfront GLB validation rejects missing file, bad magic/version/length, empty & corrupt dirs BEFORE bind or --key-out
    let r_missing = run_cli(&[
        "serve-3d",
        missing_glb.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(
        !r_missing.status.success(),
        "missing .glb must fail before bind"
    );

    let r_bad = run_cli(&[
        "serve-3d",
        bad_glb.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
        "--key-out",
        unused_key_out.to_str().unwrap(),
    ]);
    assert!(
        !r_bad.status.success(),
        "non-glTF magic file must fail before bind"
    );
    assert!(
        !unused_key_out.exists(),
        "--key-out must not be written when startup validation fails"
    );

    let r_ver = run_cli(&[
        "serve-3d",
        bad_ver_glb.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(
        !r_ver.status.success(),
        "glTF version != 2 must fail before bind"
    );

    let r_len = run_cli(&[
        "serve-3d",
        bad_len_glb.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(
        !r_len.status.success(),
        "truncated glTF declared_len must fail before bind"
    );

    let r_bad_dir = run_cli(&[
        "serve-3d",
        bad_dir.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(
        !r_bad_dir.status.success(),
        "directory containing corrupt .glb must fail before bind"
    );

    let r_empty = run_cli(&[
        "serve-3d",
        empty_dir.to_str().unwrap(),
        "--bind",
        "127.0.0.1:0",
    ]);
    assert!(
        !r_empty.status.success(),
        "empty models directory must fail before bind"
    );

    // 2. Spawn live serve-3d with --audit-log (and NO RUST_LOG) to verify default vs_server::audit logging + JSONL lookup
    let fixture_glb = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vibeslayer-native-core/tests/fixtures/sample_mesh.glb");
    let wm_key_hex = "42".repeat(32);
    let auth_key_hex = "99".repeat(32);
    let wm_key_file = dir.path().join("wm.key");
    let auth_key_file = dir.path().join("auth.key");
    let audit_log = dir.path().join("3d-audit.jsonl");
    write_key_file_0600(&wm_key_file, &wm_key_hex);
    write_key_file_0600(&auth_key_file, &auth_key_hex);

    // Mint scoped stream:3d bearer token via CLI
    let mint_out = run_cli(&[
        "--json",
        "token",
        "mint",
        "--key-file",
        auth_key_file.to_str().unwrap(),
        "--subject",
        "buyer-alice@example.test",
        "--origin",
        "vs-3d",
        "--asset-id",
        "sample_mesh",
        "--scope",
        "stream:3d",
    ]);
    assert!(
        mint_out.status.success(),
        "token mint failed: {}",
        String::from_utf8_lossy(&mint_out.stderr)
    );
    let token_json = parse_stdout_json(&mint_out);
    let token = token_json["token"]
        .as_str()
        .expect("minted token")
        .to_string();

    let child = Command::new(BIN)
        .args([
            "--no-anim",
            "serve-3d",
            fixture_glb.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--key-file",
            wm_key_file.to_str().unwrap(),
            "--auth-key-file",
            auth_key_file.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .env_remove("RUST_LOG")
        .env_remove("VIBESLAYER_KEY")
        .env_remove("VS_VEILBREAK_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve-3d");

    let mut guard = ChildGuard::new(child);
    let stderr = guard.take_stderr().expect("capture stderr");
    let (tx_addr, rx_addr) = mpsc::channel::<SocketAddr>();
    let (tx_audit, rx_audit) = mpsc::channel::<String>();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        let mut sent_addr = false;
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if !sent_addr {
                if let Some(a) = parse_bound_addr(&line) {
                    let _ = tx_addr.send(a);
                    sent_addr = true;
                }
            }
            if line.contains("3d_session_created") {
                let _ = tx_audit.send(line.clone());
            }
            line.clear();
        }
    });
    guard.set_stderr_thread(reader_handle);

    let addr = rx_addr
        .recv_timeout(Duration::from_secs(15))
        .expect("serve-3d did not report bound address");

    // Create authenticated session via P-256 ECDH
    let sess_body_req = r#"{"client_pub_b64":"BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU="}"#;
    let (sess_head, sess_body) = http_raw_request(
        addr,
        &format!(
            "POST /v1/models/sample_mesh/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sess_body_req}",
            addr.port(),
            sess_body_req.len()
        ),
    );
    assert!(
        sess_head.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 on session init: {sess_head}"
    );
    let sess_json: serde_json::Value = serde_json::from_slice(&sess_body).expect("session JSON");
    let session_id = sess_json["session_id"].as_str().expect("session_id");
    let buyer_id_hex = sess_json["buyer_id_hex"].as_str().expect("buyer_id_hex");

    // Verify default EnvFilter emitted vs_server::audit log on stderr WITHOUT RUST_LOG
    let audit_stderr = rx_audit.recv_timeout(Duration::from_secs(5)).expect(
        "expected default vs_server::audit 3d_session_created log on stderr without RUST_LOG",
    );
    assert!(
        audit_stderr.contains(buyer_id_hex) && audit_stderr.contains("buyer-alice@example.test"),
        "unexpected audit stderr line: {audit_stderr}"
    );

    // Verify embed JS serves updated mobile/WCAG/lifecycle viewer
    let (js_head, js_body) = http_raw_request(
        addr,
        &format!(
            "GET /v1/embed/vs-3d-viewer.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    );
    assert!(js_head.starts_with("HTTP/1.1 200 OK\r\n"));
    let js_text = String::from_utf8_lossy(&js_body);
    assert!(js_text.contains("touch-action:none") && js_text.contains("canvas:focus-visible"));

    guard.shutdown();

    // Render a real watermarked JPEG for the exact recovered buyer_id using the same wm_key & run trace-3d --audit-log
    let buyer_id = u64::from_str_radix(buyer_id_hex, 16).expect("parse buyer_id_hex");
    let wm_key = vs_crypto::SecretKey32::from_bytes([0x42u8; 32]);
    let scene = vs_3d::Scene3D::from_glb_bytes(
        "sample_mesh",
        &fs::read(&fixture_glb).expect("read fixture"),
    )
    .expect("parse fixture glb");
    let wm_engine = vs_watermark::WatermarkEngine::new(wm_key);
    let jpeg = vs_3d::render_watermarked_jpeg_with_engine(
        &scene,
        vs_3d::OrbitCamera {
            yaw: 0.45,
            pitch: 0.28,
            zoom: 2.8,
            pan_y: 0.0,
        },
        512,
        320,
        &wm_engine,
        buyer_id,
        &[0u8; 32],
        false,
        84,
    )
    .expect("render watermarked jpeg");
    let leaked_jpg = dir.path().join("leaked.jpg");
    fs::write(&leaked_jpg, &jpeg).expect("write leaked jpeg");

    let trace_out = run_cli(&[
        "--json",
        "trace-3d",
        leaked_jpg.to_str().unwrap(),
        "--key-file",
        wm_key_file.to_str().unwrap(),
        "--audit-log",
        audit_log.to_str().unwrap(),
    ]);
    assert!(
        trace_out.status.success(),
        "trace-3d --audit-log failed: {}",
        String::from_utf8_lossy(&trace_out.stderr)
    );
    let trace_json = parse_stdout_json(&trace_out);
    assert_eq!(trace_json["ok"], true);
    assert_eq!(trace_json["detected"], true);
    assert_eq!(trace_json["buyer_id_hex"], buyer_id_hex);
    assert_eq!(trace_json["attribution_total_matches"], 1);
    assert_eq!(
        trace_json["attribution"][0]["sub"],
        "buyer-alice@example.test"
    );
    assert_eq!(trace_json["attribution"][0]["asset_id"], "sample_mesh");
    assert_eq!(trace_json["attribution"][0]["session_id"], session_id);
}

#[test]
fn keygen_doctor_probe_and_sarif_210_e2e() {
    let tmp = TempDir::new("fr5_ops");
    let key_path = tmp.path().join("prod.key");

    // 1. `keygen -o <PATH>` writes 0600 64-hex key, never prints raw key, fails closed if file exists
    let kg_out = run_cli(&[
        "--json",
        "--no-anim",
        "keygen",
        "-o",
        key_path.to_str().unwrap(),
    ]);
    assert!(
        kg_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg_out.stderr)
    );
    let kg_json = parse_stdout_json(&kg_out);
    assert_eq!(kg_json["ok"], true);
    assert_eq!(kg_json["bytes"], 32);

    let key_contents = fs::read_to_string(&key_path).expect("read generated key");
    let key_hex = key_contents.trim();
    assert_eq!(key_hex.len(), 64);
    assert!(key_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        !String::from_utf8_lossy(&kg_out.stdout).contains(key_hex)
            && !String::from_utf8_lossy(&kg_out.stderr).contains(key_hex),
        "keygen must NEVER leak raw key material on stdout or stderr"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keygen must enforce 0600 permissions");
    }

    // Second keygen on existing path MUST fail closed without overwriting
    let kg_dup = run_cli(&[
        "--json",
        "--no-anim",
        "keygen",
        "-o",
        key_path.to_str().unwrap(),
    ]);
    assert!(
        !kg_dup.status.success(),
        "keygen must fail closed if destination already exists"
    );
    assert_eq!(fs::read_to_string(&key_path).unwrap().trim(), key_hex);

    // 2. Seal a small site using that generated key, test offline `doctor` checks + live `--probe`
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(
        site_dir.join("index.html"),
        "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width\"></head><body><h1>OK</h1></body></html>",
    )
    .unwrap();
    let bundle_path = tmp.path().join("site.vsweb");
    let pack = run_cli(&[
        "--json",
        "--no-anim",
        "website",
        site_dir.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--site-id",
        "doctor-e2e",
    ]);
    assert!(pack.status.success());

    // Bare doctor succeeds
    let doc_bare = run_cli(&["--json", "--no-anim", "doctor"]);
    assert!(doc_bare.status.success());
    assert_eq!(parse_stdout_json(&doc_bare)["ok"], true);

    // Offline key + bundle + veilbreak env check passes when VS_VEILBREAK_KEY >= 32 bytes
    let vb_secret = "doctor-e2e-veilbreak-shared-secret!";
    let doc_offline = Command::new(BIN)
        .args([
            "--json",
            "--no-anim",
            "doctor",
            "--key-file",
            key_path.to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--check-veilbreak-env",
        ])
        .env_remove("VIBESLAYER_KEY")
        .env("VS_VEILBREAK_KEY", vb_secret)
        .output()
        .expect("run doctor offline");
    assert!(
        doc_offline.status.success(),
        "doctor offline failed: {}",
        String::from_utf8_lossy(&doc_offline.stderr)
    );
    let doc_off_json = parse_stdout_json(&doc_offline);
    assert_eq!(doc_off_json["ok"], true);
    assert_eq!(doc_off_json["checks"].as_array().unwrap().len(), 3);

    // SSRF guard: non-loopback probe target MUST fail closed
    let doc_ssrf = run_cli(&[
        "--json",
        "--no-anim",
        "doctor",
        "--probe",
        "169.254.169.254:80",
    ]);
    assert!(!doc_ssrf.status.success());
    assert_eq!(parse_stdout_json(&doc_ssrf)["ok"], false);

    // Live distroless TCP loopback probe against `serve` (with VS_VEILBREAK_KEY enabled!)
    let child = Command::new(BIN)
        .args([
            "--json",
            "--no-anim",
            "serve",
            bundle_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--allow-anonymous-public-site",
        ])
        .env_remove("VIBESLAYER_KEY")
        .env("VS_VEILBREAK_KEY", vb_secret)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve for doctor probe");
    let mut guard = ChildGuard::new(child);
    let stderr = guard.take_stderr().unwrap();
    let (tx, rx) = mpsc::channel::<Result<SocketAddr, String>>();
    guard.set_stderr_thread(thread::spawn(move || {
        let mut log = String::new();
        let mut sent = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            log.push_str(&line);
            log.push('\n');
            if !sent {
                if let Some(addr) = parse_bound_addr(&line) {
                    let _ = tx.send(Ok(addr));
                    sent = true;
                }
            }
        }
        if !sent {
            let _ = tx.send(Err(log));
        }
    }));
    let addr = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("wait serve bind")
        .unwrap();

    let probe_out = run_cli(&[
        "--json",
        "--no-anim",
        "doctor",
        "--probe",
        &addr.to_string(),
    ]);
    assert!(
        probe_out.status.success(),
        "doctor --probe failed against live server: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_json = parse_stdout_json(&probe_out);
    assert_eq!(probe_json["ok"], true);
    assert!(probe_json["checks"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("service=vs-server"));

    guard.shutdown();

    // After server stops, doctor --probe against closed loopback port MUST exit non-zero
    let probe_dead = run_cli(&[
        "--json",
        "--no-anim",
        "doctor",
        "--probe",
        &addr.to_string(),
        "--timeout-ms",
        "500",
    ]);
    assert!(!probe_dead.status.success());

    // 3. SARIF 2.1.0 output on BOTH `scan --format sarif` and `audit-ux --format sarif`
    let sarif_dir = tmp.path().join("sarif_site");
    fs::create_dir_all(sarif_dir.join("src")).unwrap();
    let synthetic_pem = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    fs::write(
        sarif_dir.join("src/secret.txt"),
        format!("{synthetic_pem}\nsynthetic-not-a-real-key\n"),
    )
    .unwrap();
    fs::write(
        sarif_dir.join("index.html"),
        "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width\"></head>\
         <body><button onclick=\"go()\">Go</button><script src=\"https://cdn.example.test/x.js\"></script></body></html>",
    )
    .unwrap();

    let scan_sarif = run_cli(&["scan", sarif_dir.to_str().unwrap(), "--format", "sarif"]);
    assert_eq!(scan_sarif.status.code(), Some(2));
    let scan_doc = parse_stdout_json(&scan_sarif);
    assert_eq!(scan_doc["version"], "2.1.0");
    assert_eq!(
        scan_doc["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(scan_doc["runs"][0]["tool"]["driver"]["name"], "vibe-slayer");
    let scan_results = scan_doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(scan_results.len(), 1);
    assert_eq!(scan_results[0]["ruleId"], "PRIVATE_KEY_PEM");
    assert_eq!(scan_results[0]["level"], "error");
    assert_eq!(
        scan_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/secret.txt"
    );
    assert_eq!(
        scan_results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );

    let ux_sarif = run_cli(&[
        "audit-ux",
        sarif_dir.to_str().unwrap(),
        "--strict",
        "--format",
        "sarif",
    ]);
    assert_eq!(ux_sarif.status.code(), Some(2));
    let ux_doc = parse_stdout_json(&ux_sarif);
    assert_eq!(ux_doc["version"], "2.1.0");
    let ux_results = ux_doc["runs"][0]["results"].as_array().unwrap();
    assert!(ux_results.len() >= 2);
    let ux_rule_ids: Vec<&str> = ux_results
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    assert!(ux_rule_ids.contains(&"VSWEB_CSP_INLINE_EVENT_HANDLER"));
    assert!(ux_rule_ids.contains(&"VSWEB_CSP_EXTERNAL_SUBRESOURCE"));
    // Every result ruleId MUST appear in runs[0].tool.driver.rules
    let driver_rule_ids: Vec<&str> = ux_doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    for rid in &ux_rule_ids {
        assert!(
            driver_rule_ids.contains(rid),
            "missing SARIF driver rule {rid}"
        );
    }

    // 4. Clean `scan --format sarif` exits 0 with empty results/rules, non-strict `audit-ux --format sarif` exits 0 with warnings,
    //    and piped `scan --format text` emits plain text (not JSON).
    let clean_dir = tmp.path().join("clean_sarif_site");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(clean_dir.join("hello.txt"), "hello world\n").unwrap();

    let clean_scan = run_cli(&["scan", clean_dir.to_str().unwrap(), "--format", "sarif"]);
    assert!(clean_scan.status.success());
    let clean_doc = parse_stdout_json(&clean_scan);
    assert_eq!(clean_doc["version"], "2.1.0");
    assert!(clean_doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(clean_doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .is_empty());

    let non_strict_ux = run_cli(&["audit-ux", sarif_dir.to_str().unwrap(), "--format", "sarif"]);
    assert!(
        non_strict_ux.status.success(),
        "non-strict audit-ux with warnings only must exit 0"
    );
    let ns_doc = parse_stdout_json(&non_strict_ux);
    assert!(!ns_doc["runs"][0]["results"].as_array().unwrap().is_empty());

    let scan_text = run_cli(&["scan", sarif_dir.to_str().unwrap(), "--format", "text"]);
    assert_eq!(scan_text.status.code(), Some(2));
    let text_stdout = String::from_utf8_lossy(&scan_text.stdout);
    assert!(
        text_stdout.starts_with("vibe-slayer scan: FAIL")
            && text_stdout.contains("PRIVATE_KEY_PEM"),
        "expected plain text output for --format text, got: {text_stdout}"
    );

    // 5. doctor --key-file failure MUST NOT fall back to VIBESLAYER_KEY env to verify --bundle
    let bad_key_path = tmp.path().join("missing.key");
    let valid_key_hex = fs::read_to_string(&key_path).unwrap();
    let doc_no_fallback = Command::new(BIN)
        .args([
            "--json",
            "--no-anim",
            "doctor",
            "--key-file",
            bad_key_path.to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
        ])
        .env("VIBESLAYER_KEY", valid_key_hex.trim())
        .env_remove("VS_VEILBREAK_KEY")
        .output()
        .expect("run doctor no-fallback check");
    assert!(!doc_no_fallback.status.success());
    let dnf_json = parse_stdout_json(&doc_no_fallback);
    assert_eq!(dnf_json["ok"], false);
    let checks = dnf_json["checks"].as_array().unwrap();
    assert!(checks.iter().all(|c| c["ok"] == false));

    // 6. Grouped --help, structured --json errors on stderr, and oracle-safe identical vault auth hints
    let help_out = Command::new(BIN)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("Command Groups:"));
    assert!(help_text.contains("Vaults & AI Models"));
    assert!(help_text.contains("Security & Ops"));

    let plain_file = tmp.path().join("oracle.bin");
    let sealed_file = tmp.path().join("oracle.vsp3");
    let tampered_file = tmp.path().join("oracle-tampered.vsp3");
    let out_file = tmp.path().join("oracle.out");
    let wrong_key = tmp.path().join("wrong.key");
    fs::write(&plain_file, b"oracle-safety test payload").unwrap();
    let kgen2 = run_cli(&["keygen", "-o", wrong_key.to_str().unwrap()]);
    assert!(kgen2.status.success());

    let seal_res = run_cli(&[
        "vault",
        "seal",
        plain_file.to_str().unwrap(),
        "-o",
        sealed_file.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--asset-id",
        "oracle-asset",
    ]);
    assert!(seal_res.status.success());
    let mut tampered_bytes = fs::read(&sealed_file).unwrap();
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] ^= 0xFF;
    fs::write(&tampered_file, &tampered_bytes).unwrap();

    let oracle_cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "wrong key",
            vec![
                "--json",
                "vault",
                "unseal",
                sealed_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                wrong_key.to_str().unwrap(),
                "--asset-id",
                "oracle-asset",
            ],
        ),
        (
            "tampered ciphertext",
            vec![
                "--json",
                "vault",
                "unseal",
                tampered_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--asset-id",
                "oracle-asset",
            ],
        ),
        (
            "wrong domain",
            vec![
                "--json",
                "vault",
                "unseal",
                sealed_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--domain",
                "other-domain",
                "--asset-id",
                "oracle-asset",
            ],
        ),
        (
            "wrong asset-id",
            vec![
                "--json",
                "vault",
                "unseal",
                sealed_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--asset-id",
                "wrong-asset",
            ],
        ),
        (
            "wrong context",
            vec![
                "--json",
                "vault",
                "unseal",
                sealed_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--asset-id",
                "oracle-asset",
                "--context",
                "staging",
            ],
        ),
        (
            "wrong cipher",
            vec![
                "--json",
                "vault",
                "unseal",
                sealed_file.to_str().unwrap(),
                "-o",
                out_file.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--asset-id",
                "oracle-asset",
                "--cipher",
                "chacha20",
            ],
        ),
    ];
    let mut baseline_err: Option<serde_json::Value> = None;
    for (label, args) in oracle_cases {
        let out = run_cli(&args);
        assert!(!out.status.success(), "{label} must fail");
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stderr).expect("valid JSON error on stderr");
        assert_eq!(parsed["ok"], false);
        assert!(parsed["hint"]
            .as_str()
            .is_some_and(|h| h.contains("--key-file")));
        if let Some(ref want) = baseline_err {
            assert_eq!(
                &parsed, want,
                "{label} error must stay byte-indistinguishable from wrong-key error"
            );
        } else {
            baseline_err = Some(parsed);
        }
    }

    let err_text = run_cli(&[
        "vault",
        "unseal",
        tampered_file.to_str().unwrap(),
        "-o",
        out_file.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--asset-id",
        "oracle-asset",
    ]);
    assert!(!err_text.status.success());
    let err_stderr = String::from_utf8_lossy(&err_text.stderr);
    assert!(err_stderr.contains("error: vault authentication failed"));
    assert!(err_stderr.contains("hint: Verify that --key-file"));
}

#[test]
fn coderabbit_sarif_cwd_relative_uri_and_doctor_probe_auto() {
    let tmp = TempDir::new("cr_sarif_probe");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    let secret_file = src_dir.join("secrets.js");
    let pem = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    fs::write(&secret_file, format!("const k = \"{pem}\";\n")).expect("write secret");

    // 1. `scan src/secrets.js --format sarif` run from repo root keeps `src/secrets.js` URI
    let out = Command::new(BIN)
        .current_dir(tmp.path())
        .args(["scan", "src/secrets.js", "--format", "sarif", "--no-anim"])
        .output()
        .expect("run scan sarif");
    assert!(!out.status.success(), "scan with secret must exit non-zero");
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF stdout");
    let uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        ["artifactLocation"]["uri"]
        .as_str()
        .expect("SARIF artifactLocation.uri");
    assert_eq!(
        uri, "src/secrets.js",
        "SARIF URI must preserve checkout-root relative path"
    );

    // 1b. `audit-ux site/index.html --format sarif` and nested `site/site/page.html` keep exact repo-root URIs
    let site_nested = tmp.path().join("site").join("site");
    fs::create_dir_all(&site_nested).expect("create site/site");
    fs::write(
        tmp.path().join("site/index.html"),
        "<!doctype html><html><head></head><body><button onclick=\"x()\">go</button></body></html>",
    )
    .expect("write site/index.html");
    fs::write(
        site_nested.join("page.html"),
        "<!doctype html><html><head></head><body><button onclick=\"y()\">go</button></body></html>",
    )
    .expect("write site/site/page.html");
    let ux_file_out = Command::new(BIN)
        .current_dir(tmp.path())
        .args([
            "audit-ux",
            "site/index.html",
            "--strict",
            "--format",
            "sarif",
            "--no-anim",
        ])
        .output()
        .expect("run audit-ux file sarif");
    assert!(!ux_file_out.status.success());
    let ux_file_sarif: serde_json::Value =
        serde_json::from_slice(&ux_file_out.stdout).expect("valid audit-ux file SARIF");
    assert!(
        ux_file_sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    == "site/index.html"
            ),
        "expected site/index.html URI in SARIF: {ux_file_sarif}"
    );
    let ux_dir_out = Command::new(BIN)
        .current_dir(tmp.path())
        .args([
            "audit-ux",
            "site",
            "--strict",
            "--format",
            "sarif",
            "--no-anim",
        ])
        .output()
        .expect("run audit-ux dir sarif");
    assert!(!ux_dir_out.status.success());
    let ux_dir_sarif: serde_json::Value =
        serde_json::from_slice(&ux_dir_out.stdout).expect("valid audit-ux dir SARIF");
    assert!(
        ux_dir_sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    == "site/site/page.html"
            ),
        "expected site/site/page.html URI in SARIF: {ux_dir_sarif}"
    );

    // 2. `doctor --probe auto` resolves VS_BIND (0.0.0.0:<port> -> 127.0.0.1:<port>) against a live /healthz
    //    with bounded accept/read timeouts so failures never hang the test runner.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("set_nonblocking");
    let srv = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 512];
                    let _ = std::io::Read::read(&mut stream, &mut req_buf);
                    let body = r#"{"ok":true,"service":"vs-server","version":"2.8.0"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let probe_out = Command::new(BIN)
        .env("VS_BIND", format!("0.0.0.0:{port}"))
        .env_remove("VS_HEALTH_PROBE")
        .args(["--json", "--no-anim", "doctor", "--probe", "auto"])
        .output()
        .expect("run doctor --probe auto");
    let _ = srv.join();
    assert!(
        probe_out.status.success(),
        "doctor --probe auto failed: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_json: serde_json::Value =
        serde_json::from_slice(&probe_out.stdout).expect("valid doctor JSON");
    assert_eq!(probe_json["ok"], true);
}
