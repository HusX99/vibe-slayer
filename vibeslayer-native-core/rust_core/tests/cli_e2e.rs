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
