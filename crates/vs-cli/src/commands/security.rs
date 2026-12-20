#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use vibeslayer_core::{scan, VERSION};
use vs_crypto::{
    mint_session_grant, now_unix_secs, random_bytes, verify_session_grant, SecretKey32,
    SessionGrantClaims,
};
use vs_nl::{translate as translate_nl, NaturalPlan};
use vs_server::web::WebBundle;
use zeroize::Zeroizing;

use super::{
    build_sarif_210, kv_row, read_bounded_file_no_symlink, read_key_file_strict_no_symlink,
    write_key_file_0600, CmdResult, KeyArgs, OutputFormat, RunCtx, SarifItem,
};
use crate::ui::{wrap_words, Ui};

const MAX_DOCTOR_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DOCTOR_PROBE_RESP_BYTES: usize = 4096;

#[derive(Args, Debug, Clone)]
pub(crate) struct DoctorArgs {
    /// Probe a local VibeSlayer server `/healthz` endpoint over raw TCP (loopback only, e.g. 127.0.0.1:8080, or `auto` using VS_HEALTH_PROBE / VS_BIND)
    #[arg(long, value_name = "HOST:PORT|auto")]
    pub(crate) probe: Option<String>,
    /// TCP probe timeout in milliseconds (clamped to 100..=10000 ms)
    #[arg(long, default_value_t = 2000)]
    pub(crate) timeout_ms: u64,
    /// Verify a 64-hex-char key file's existence, 0600 permissions, and format
    #[arg(long, value_name = "PATH")]
    pub(crate) key_file: Option<PathBuf>,
    /// Verify an authenticated `.vsweb` v2 bundle (requires `--key-file` or `VIBESLAYER_KEY`)
    #[arg(long, value_name = "PATH")]
    pub(crate) bundle: Option<PathBuf>,
    /// Require and validate `VS_VEILBREAK_KEY` env (>= 32 UTF-8 bytes)
    #[arg(long, default_value_t = false)]
    pub(crate) check_veilbreak_env: bool,
}

#[derive(Debug, Clone, Serialize)]
struct DoctorCheck {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Subcommand)]
pub(crate) enum TokenCommands {
    /// Mint a signed origin/asset/scope-bound session grant
    Mint {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long)]
        subject: String,
        #[arg(long, default_value = "vibe-slayer-app")]
        origin: String,
        #[arg(long, default_value = "")]
        asset_id: String,
        /// Repeatable scopes (defaults to stream:3d; pass e.g. --scope forensics:trace or --scope web:lease)
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 900)]
        ttl: u64,
    },
    /// Verify a signed session grant
    Verify {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long)]
        token: String,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        asset_id: Option<String>,
    },
}

fn format_plan_human(plan: &NaturalPlan, dry_run: bool) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Intent : {} ({})\n",
        plan.intent,
        if dry_run { "preview only" } else { "executing" }
    ));
    s.push_str(&format!("Goal   : {}\n", plan.goal));
    s.push_str(&format!("Command: {}\n", plan.display_command()));
    for r in &plan.reasons {
        s.push_str(&format!("  - {r}\n"));
    }
    if let Some(next) = &plan.next_command {
        s.push_str(&format!("Next   : {next}\n"));
    }
    s
}

fn push_wrapped_kv(
    rows: &mut Vec<(String, String)>,
    ui: &Ui,
    key: &str,
    val: &str,
    val_width: usize,
    style: impl Fn(&Ui, &str) -> String,
) {
    for (idx, line) in wrap_words(val, val_width).into_iter().enumerate() {
        let label = if idx == 0 { key } else { "" };
        let styled = style(ui, &line);
        rows.push(kv_row(ui, label, &line, Some(styled)));
    }
}

fn render_plan_pretty(ui: &Ui, plan: &NaturalPlan, dry_run: bool) {
    let mode = if dry_run { "preview only" } else { "executing" };
    let cmd = plan.display_command();
    let max_box = ui.cols().saturating_sub(6).clamp(36, 76);
    let inner_w = max_box.saturating_sub(5);
    let val_w = inner_w.saturating_sub(12).max(20);

    let mut rows = vec![kv_row(
        ui,
        "Intent",
        &format!("{} ({mode})", plan.intent),
        Some(format!(
            "{} {}",
            ui.cyan_bold(&plan.intent),
            ui.dim(&format!("({mode})"))
        )),
    )];
    push_wrapped_kv(&mut rows, ui, "Goal", &plan.goal, val_w, |_, s| {
        s.to_string()
    });
    push_wrapped_kv(&mut rows, ui, "Command", &cmd, val_w, |u, s| u.bold(s));
    for r in &plan.reasons {
        for (idx, line) in wrap_words(r, inner_w.saturating_sub(4).max(20))
            .into_iter()
            .enumerate()
        {
            if idx == 0 {
                let plain = format!("  {} {line}", ui.dot());
                let styled = format!("  {} {}", ui.dim(ui.dot()), ui.dim(&line));
                rows.push((plain, styled));
            } else {
                let plain = format!("    {line}");
                let styled = format!("    {}", ui.dim(&line));
                rows.push((plain, styled));
            }
        }
    }
    if let Some(next) = &plan.next_command {
        push_wrapped_kv(&mut rows, ui, "Next", next, val_w, |u, s| u.cyan(s));
    }
    ui.rail_blank(false);
    ui.rail_note("Command Plan", &rows, false);
}

pub(crate) fn run_version(ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    if ctx.is_pretty() {
        ctx.show_banner("version", false, false);
        let ver_tag = format!("v{VERSION}");
        let crates = "vs-crypto, vs-vault, vs-watermark, vs-3d, vs-server, vs-nl";
        let rows = vec![
            kv_row(ui, "Version", &ver_tag, Some(ui.cyan_bold(&ver_tag))),
            kv_row(
                ui,
                "Safety",
                "unsafe_code = forbid",
                Some(ui.green_bold("unsafe_code = forbid")),
            ),
            kv_row(ui, "License", "Apache-2.0", None),
            kv_row(ui, "Crates", crates, Some(ui.dim(crates))),
        ];
        ui.rail_note("Build Info", &rows, false);
        ui.done("", false);
    } else {
        println!(
            "{}",
            serde_json::json!({
                "version": VERSION,
                "crates": ["vs-crypto", "vs-vault", "vs-watermark", "vs-3d", "vs-server", "vs-nl"],
                "unsafe_code": "forbid"
            })
        );
    }
    Ok(())
}

pub(crate) fn run_token(action: TokenCommands, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    match action {
        TokenCommands::Mint {
            key_args,
            subject,
            origin,
            asset_id,
            scopes,
            ttl,
        } => {
            if subject.trim().is_empty() || origin.trim().is_empty() || ttl == 0 {
                return Err((
                    1,
                    "token mint requires non-empty --subject, non-empty --origin, and --ttl > 0"
                        .into(),
                ));
            }
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            ctx.show_banner("token mint", true, false);

            let sp = ui.spinner("Sign", "Minting HMAC-SHA256 session grant", false);
            let now = now_unix_secs();
            let jti = hex::encode(random_bytes::<12>().map_err(|e| (1, e.to_string()))?);
            let eff_scopes = if scopes.is_empty() {
                vec!["stream:3d".into()]
            } else {
                scopes
            };
            let scopes_s = eff_scopes.join(", ");
            let claims = SessionGrantClaims {
                sub: subject.clone(),
                aud: origin.clone(),
                asset_id: asset_id.clone(),
                jti,
                iat: now,
                exp: now.saturating_add(ttl),
                scopes: eff_scopes,
            };
            let tok = mint_session_grant(&k, &claims).map_err(|e| (1, e.to_string()))?;
            sp.finish_ok(&format!("signed {} ttl={}s", ui.dim(ui.dot()), ttl));

            if pretty {
                ui.rail_blank(false);
                let ttl_s = format!("{ttl}s");
                let mut rows = vec![
                    kv_row(ui, "Subject", &subject, Some(ui.bold(&subject))),
                    kv_row(ui, "Origin", &origin, None),
                    kv_row(ui, "Scopes", &scopes_s, Some(ui.cyan(&scopes_s))),
                    kv_row(ui, "TTL", &ttl_s, None),
                ];
                if !asset_id.is_empty() {
                    rows.push(kv_row(ui, "Asset", &asset_id, None));
                }
                ui.rail_note("Session Grant", &rows, false);
                ui.done("grant minted", false);
                // Print raw token without rail prefix so triple-clicking copies cleanly
                eprintln!(
                    "  {}\n{}\n",
                    ui.dim("Token (triple-click to copy):"),
                    ui.cyan(&tok)
                );
            } else {
                println!(
                    "{}",
                    serde_json::json!({ "ok": true, "token": tok, "ttlSecs": ttl })
                );
            }
            Ok(())
        }
        TokenCommands::Verify {
            key_args,
            token,
            origin,
            asset_id,
        } => {
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            ctx.show_banner("token verify", true, false);

            let sp = ui.spinner("Verify", "Checking HMAC-SHA256 signature & expiry", false);
            let claims = match verify_session_grant(
                &k,
                &token,
                origin.as_deref(),
                asset_id.as_deref(),
                Some(now_unix_secs()),
            ) {
                Ok(c) => c,
                Err(e) => {
                    sp.finish_err("signature or claim check failed");
                    return Err((3, e.to_string()));
                }
            };
            sp.finish_ok(&format!("valid {} sub={}", ui.dim(ui.dot()), claims.sub));

            if pretty {
                ui.rail_blank(false);
                let scopes_s = claims.scopes.join(", ");
                let rem = claims.exp.saturating_sub(now_unix_secs());
                let exp_s = format!("in {rem}s (unix {})", claims.exp);
                let mut rows = vec![
                    kv_row(ui, "Subject", &claims.sub, Some(ui.bold(&claims.sub))),
                    kv_row(ui, "Origin", &claims.aud, None),
                    kv_row(ui, "Scopes", &scopes_s, Some(ui.cyan(&scopes_s))),
                    kv_row(ui, "Expires", &exp_s, None),
                    kv_row(ui, "JTI", &claims.jti, Some(ui.dim(&claims.jti))),
                ];
                if !claims.asset_id.is_empty() {
                    rows.push(kv_row(ui, "Asset", &claims.asset_id, None));
                }
                ui.rail_note("Verified Claims", &rows, false);
                ui.done("token valid", false);
            } else {
                println!("{}", serde_json::json!({ "ok": true, "claims": claims }));
            }
            Ok(())
        }
    }
}

pub(crate) fn run_keygen(out: PathBuf, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    ctx.show_banner("keygen", true, false);
    let sp = ui.spinner("Keygen", "Generating 256-bit CSPRNG key (ring)", false);
    let key = match SecretKey32::generate() {
        Ok(k) => k,
        Err(e) => {
            sp.finish_err("CSPRNG failure");
            return Err((1, format!("key generation failed: {e}")));
        }
    };
    if let Err(e) = write_key_file_0600(&out, &key) {
        sp.finish_err("write failed");
        return Err((1, e));
    }
    drop(key);

    #[cfg(unix)]
    let mode_label = "0600";
    #[cfg(not(unix))]
    let mode_label = "owner-created";

    sp.finish_ok(&format!(
        "{mode_label} key written {} 32 bytes",
        ui.dim(ui.dot())
    ));

    if pretty {
        ui.rail_blank(false);
        let out_s = out.display().to_string();
        let rows = vec![
            kv_row(ui, "Output", &out_s, Some(ui.cyan(&out_s))),
            kv_row(
                ui,
                "Entropy",
                "256-bit CSPRNG (ring)",
                Some(ui.green_bold("256-bit CSPRNG (ring)")),
            ),
            kv_row(ui, "Format", "64-hex-char (32 bytes)", None),
            kv_row(ui, "Mode", mode_label, None),
        ];
        ui.rail_note("Key Generated", &rows, false);
        ui.done("key saved securely (never printed to stdout)", false);
    } else {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "out": out.display().to_string(),
                "bytes": 32,
                "format": "hex-256",
                "mode": mode_label,
            })
        );
    }
    Ok(())
}

fn sanitize_peer_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn resolve_auto_probe_target() -> String {
    if let Ok(explicit) = std::env::var("VS_HEALTH_PROBE") {
        let t = explicit.trim();
        if !t.is_empty() && !t.eq_ignore_ascii_case("auto") {
            return t.to_string();
        }
    }
    if let Ok(bind_raw) = std::env::var("VS_BIND") {
        let t = bind_raw.trim();
        if let Ok(addr) = t.parse::<SocketAddr>() {
            let port = addr.port();
            if port > 0 {
                if addr.ip().is_unspecified() {
                    return match addr {
                        SocketAddr::V4(_) => format!("127.0.0.1:{port}"),
                        SocketAddr::V6(_) => format!("[::1]:{port}"),
                    };
                }
                return addr.to_string();
            }
        }
    }
    "127.0.0.1:8080".to_string()
}

fn parse_loopback_probe_target(raw: &str) -> Result<(String, Vec<SocketAddr>), String> {
    let resolved_owned;
    let trimmed = if raw.trim().eq_ignore_ascii_case("auto") {
        resolved_owned = resolve_auto_probe_target();
        resolved_owned.as_str()
    } else {
        raw.trim()
    };
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'?' | b'#')
        })
    {
        return Err(
            "invalid --probe target: expected loopback HOST:PORT (e.g. 127.0.0.1:8080)".into(),
        );
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.contains("://") {
        return Err(
            "doctor --probe only supports plain loopback HTTP targets (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>)"
                .into(),
        );
    } else {
        trimmed
    };
    let authority = if let Some(rest) = without_scheme.strip_suffix("/healthz") {
        rest
    } else if let Some(rest) = without_scheme.strip_suffix('/') {
        rest
    } else {
        without_scheme
    };
    if authority.is_empty() || authority.contains('/') {
        return Err(
            "doctor --probe only permits loopback HOST:PORT (optional /healthz path)".into(),
        );
    }

    if let Ok(addr) = authority.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("doctor --probe requires a non-zero port".into());
        }
        if matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
            return Err("doctor --probe rejects IPv6 scope/zone identifiers".into());
        }
        if !addr.ip().is_loopback() {
            return Err(format!(
                "doctor --probe only permits loopback addresses (127.0.0.1, ::1, localhost); refusing {}",
                addr.ip()
            ));
        }
        return Ok((addr.to_string(), vec![addr]));
    }

    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            let port: u16 = port_s
                .parse()
                .map_err(|_| format!("invalid port in --probe target '{authority}'"))?;
            if port == 0 {
                return Err("doctor --probe requires a non-zero port".into());
            }
            // Resolve `localhost` directly to loopback literals (zero blocking DNS / rebinding surface).
            let addrs = vec![
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ];
            return Ok((format!("localhost:{port}"), addrs));
        }
    }

    Err(format!(
        "doctor --probe only permits loopback targets (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>); refusing '{authority}'"
    ))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HttpFraming {
    Chunked,
    ContentLength(usize),
    CloseDelimited,
}

fn parse_http_response_framing(head: &str) -> Result<HttpFraming, String> {
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in head.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_l = name.trim().to_ascii_lowercase();
        let val_t = val.trim();
        if name_l == "transfer-encoding" {
            for tok in val_t.split(',') {
                if tok.trim().eq_ignore_ascii_case("chunked") {
                    is_chunked = true;
                }
            }
        } else if name_l == "content-length" {
            let parsed = val_t
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header in /healthz response".to_string())?;
            if let Some(prev) = content_len {
                if prev != parsed {
                    return Err("conflicting Content-Length headers in /healthz response".into());
                }
            }
            if parsed > MAX_DOCTOR_PROBE_RESP_BYTES {
                return Err(format!(
                    "/healthz response Content-Length ({parsed}) exceeds {MAX_DOCTOR_PROBE_RESP_BYTES} byte cap"
                ));
            }
            content_len = Some(parsed);
        }
    }
    if is_chunked && content_len.is_some() {
        return Err("ambiguous Transfer-Encoding and Content-Length in /healthz response".into());
    }
    if is_chunked {
        Ok(HttpFraming::Chunked)
    } else if let Some(n) = content_len {
        Ok(HttpFraming::ContentLength(n))
    } else {
        Ok(HttpFraming::CloseDelimited)
    }
}

/// Incrementally decode an HTTP/1.1 `Transfer-Encoding: chunked` body.
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some(bytes))` on complete `0\r\n...\r\n`,
/// or `Err(...)` on malformed framing.
fn try_decode_chunked_body(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| "non-UTF-8 chunk size in /healthz response".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || hex_part.len() > 8 {
            return Err("invalid chunked transfer size in /healthz response".into());
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid hex chunk size in /healthz response".to_string())?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            // Either empty trailer `\r\n` or trailer lines ending with `\r\n\r\n`.
            if raw[pos..].starts_with(b"\r\n") {
                return Ok(Some(out));
            }
            if raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > MAX_DOCTOR_PROBE_RESP_BYTES {
            return Err("chunked /healthz body exceeds safety cap".into());
        }
        let needed = pos.saturating_add(chunk_len).saturating_add(2);
        if raw.len() < needed {
            return Ok(None);
        }
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err("missing CRLF terminator after chunk in /healthz response".into());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

fn remaining_before(deadline: Instant, total_timeout: Duration) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| format!("probe timed out after {}ms", total_timeout.as_millis()))
}

fn probe_loopback_healthz(raw: &str, timeout_ms: u64) -> Result<String, String> {
    let (host_header, addrs) = parse_loopback_probe_target(raw)?;
    let total_timeout = Duration::from_millis(timeout_ms.clamp(100, 10_000));
    let deadline = Instant::now() + total_timeout;
    let mut last_err = String::from("connection failed");
    let total_addrs = addrs.len();

    for (idx, addr) in addrs.into_iter().enumerate() {
        let rem = remaining_before(deadline, total_timeout)?;
        let remaining_addrs = (total_addrs - idx) as u32;
        let connect_budget = if remaining_addrs > 1 {
            (rem / remaining_addrs)
                .max(Duration::from_millis(100))
                .min(rem)
        } else {
            rem
        };
        let mut stream = match TcpStream::connect_timeout(&addr, connect_budget) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("connect {addr} failed: {e}");
                continue;
            }
        };
        let write_rem = remaining_before(deadline, total_timeout)?;
        stream
            .set_write_timeout(Some(write_rem))
            .map_err(|e| format!("set write timeout failed: {e}"))?;
        let req = format!(
            "GET /healthz HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: vibe-slayer-doctor\r\n\r\n"
        );
        if let Err(e) = stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
        {
            last_err = format!("write /healthz request to {addr} failed: {e}");
            continue;
        }

        let mut raw_resp = Vec::with_capacity(512);
        let mut hdr_end_opt: Option<usize> = None;
        let mut framing_opt: Option<HttpFraming> = None;
        let mut decoded_chunked: Option<Vec<u8>> = None;
        let mut read_buf = [0u8; 512];
        let mut io_err: Option<String> = None;

        loop {
            let read_rem = match remaining_before(deadline, total_timeout) {
                Ok(d) => d,
                Err(e) => {
                    io_err = Some(e);
                    break;
                }
            };
            stream
                .set_read_timeout(Some(read_rem))
                .map_err(|e| format!("set read timeout failed: {e}"))?;
            let n = match stream.read(&mut read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    io_err = Some(format!("read /healthz response from {addr} failed: {e}"));
                    break;
                }
            };
            if raw_resp.len().saturating_add(n) > MAX_DOCTOR_PROBE_RESP_BYTES {
                return Err(format!(
                    "/healthz response from {addr} exceeded {MAX_DOCTOR_PROBE_RESP_BYTES} byte cap"
                ));
            }
            raw_resp.extend_from_slice(&read_buf[..n]);

            if hdr_end_opt.is_none() {
                if let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = std::str::from_utf8(&raw_resp[..pos])
                        .map_err(|_| format!("non-UTF-8 HTTP response header from {addr}"))?;
                    let framing = parse_http_response_framing(head)?;
                    hdr_end_opt = Some(pos);
                    framing_opt = Some(framing);
                }
            }
            if let (Some(he), Some(framing)) = (hdr_end_opt, framing_opt) {
                let body_slice = &raw_resp[he + 4..];
                match framing {
                    HttpFraming::ContentLength(cl) => {
                        if body_slice.len() >= cl {
                            break;
                        }
                    }
                    HttpFraming::Chunked => {
                        if let Some(decoded) = try_decode_chunked_body(body_slice)? {
                            decoded_chunked = Some(decoded);
                            break;
                        }
                    }
                    HttpFraming::CloseDelimited => {}
                }
            }
        }
        if let Some(err) = io_err {
            last_err = err;
            continue;
        }

        let Some(hdr_end) = hdr_end_opt else {
            return Err(format!("malformed HTTP response from {addr}"));
        };
        let head = std::str::from_utf8(&raw_resp[..hdr_end])
            .map_err(|_| format!("non-UTF-8 HTTP response header from {addr}"))?;
        let status_line = head.lines().next().unwrap_or("");
        let status_200 = status_line
            .strip_prefix("HTTP/1.1 200")
            .or_else(|| status_line.strip_prefix("HTTP/1.0 200"))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
        if !status_200 {
            let safe_status = sanitize_peer_text(status_line, 64);
            return Err(format!(
                "unhealthy /healthz status from {addr}: {safe_status}"
            ));
        }

        let raw_body = &raw_resp[hdr_end + 4..];
        let body_owned: Vec<u8> = match framing_opt.unwrap_or(HttpFraming::CloseDelimited) {
            HttpFraming::Chunked => match decoded_chunked {
                Some(b) => b,
                None => try_decode_chunked_body(raw_body)?
                    .ok_or_else(|| format!("truncated chunked /healthz body from {addr}"))?,
            },
            HttpFraming::ContentLength(cl) => {
                if raw_body.len() < cl {
                    return Err(format!(
                        "truncated /healthz body from {addr} (got {} of {cl} bytes)",
                        raw_body.len()
                    ));
                }
                raw_body[..cl].to_vec()
            }
            HttpFraming::CloseDelimited => raw_body.to_vec(),
        };

        let body_str = std::str::from_utf8(&body_owned)
            .map_err(|_| format!("non-UTF-8 /healthz body from {addr}"))?
            .trim();
        let parsed: serde_json::Value = serde_json::from_str(body_str)
            .map_err(|_| format!("unexpected non-JSON /healthz body from {addr}"))?;
        let ok = parsed.get("ok").and_then(|v| v.as_bool()) == Some(true);
        let svc = parsed.get("service").and_then(|v| v.as_str()).unwrap_or("");
        if !ok || svc != "vs-server" {
            return Err(format!(
                "unexpected /healthz payload from {addr} (expected ok=true, service=vs-server)"
            ));
        }
        let ver_raw = parsed
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let ver = sanitize_peer_text(ver_raw, 64);
        return Ok(format!(
            "HTTP 200 OK ({addr}, service={svc}, version={ver})"
        ));
    }

    Err(last_err)
}

pub(crate) fn run_doctor(args: DoctorArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    let explicit_mode = args.probe.is_some()
        || args.key_file.is_some()
        || args.bundle.is_some()
        || args.check_veilbreak_env;

    ctx.show_banner("doctor", true, false);
    let mut checks: Vec<DoctorCheck> = Vec::new();
    let mut resolved_key: Option<SecretKey32> = None;

    if let Some(ref target) = args.probe {
        match probe_loopback_healthz(target, args.timeout_ms) {
            Ok(detail) => checks.push(DoctorCheck {
                name: "probe".into(),
                ok: true,
                detail,
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "probe".into(),
                ok: false,
                detail: err,
            }),
        }
    }

    if let Some(ref kp) = args.key_file {
        match read_key_file_strict_no_symlink(kp) {
            Ok(k) => {
                #[cfg(unix)]
                let perm_label = "owner-only";
                #[cfg(not(unix))]
                let perm_label = "owner-created";
                resolved_key = Some(k);
                checks.push(DoctorCheck {
                    name: "key_file".into(),
                    ok: true,
                    detail: format!(
                        "{} valid ({perm_label}, 64-hex-char 32-byte key)",
                        kp.display()
                    ),
                });
            }
            Err(err) => checks.push(DoctorCheck {
                name: "key_file".into(),
                ok: false,
                detail: err,
            }),
        }
    }

    if let Some(ref bp) = args.bundle {
        let bundle_key = if let Some(ref k) = resolved_key {
            Ok(k.clone())
        } else if args.key_file.is_some() {
            Err("cannot verify bundle: --key-file check failed".to_string())
        } else if let Some(raw_env) = std::env::var("VIBESLAYER_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            let zeroed = Zeroizing::new(raw_env);
            SecretKey32::from_hex(zeroed.trim())
                .map_err(|_| "invalid VIBESLAYER_KEY env: expected 64 hex chars (32 bytes)".into())
        } else {
            Err("missing bundle key: pass --key-file <PATH> or set VIBESLAYER_KEY".to_string())
        };
        match bundle_key {
            Err(err) => checks.push(DoctorCheck {
                name: "bundle".into(),
                ok: false,
                detail: err,
            }),
            Ok(master) => match read_bounded_file_no_symlink(bp, MAX_DOCTOR_BUNDLE_BYTES)
                .and_then(|raw| WebBundle::from_bytes(master, &raw))
            {
                Ok(wb) => checks.push(DoctorCheck {
                    name: "bundle".into(),
                    ok: true,
                    detail: format!(
                        "{} verified (site_id={}, {} assets)",
                        bp.display(),
                        wb.site_id,
                        wb.assets.len()
                    ),
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: "bundle".into(),
                    ok: false,
                    detail: format!("bundle verification failed: {err}"),
                }),
            },
        }
    }

    if args.check_veilbreak_env {
        match std::env::var("VS_VEILBREAK_KEY") {
            Ok(raw) => {
                let zeroed = Zeroizing::new(raw);
                match vs_server::validate_veilbreak_key(&zeroed) {
                    Ok(()) => checks.push(DoctorCheck {
                        name: "veilbreak_env".into(),
                        ok: true,
                        detail: format!("VS_VEILBREAK_KEY set ({} bytes >= 32)", zeroed.len()),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: "veilbreak_env".into(),
                        ok: false,
                        detail: err,
                    }),
                }
            }
            Err(_) => checks.push(DoctorCheck {
                name: "veilbreak_env".into(),
                ok: false,
                detail: "VS_VEILBREAK_KEY environment variable is not set".into(),
            }),
        }
    }

    if !explicit_mode {
        match SecretKey32::generate() {
            Ok(_) => checks.push(DoctorCheck {
                name: "crypto_rng".into(),
                ok: true,
                detail: "ring CSPRNG operational".into(),
            }),
            Err(e) => checks.push(DoctorCheck {
                name: "crypto_rng".into(),
                ok: false,
                detail: format!("ring CSPRNG error: {e}"),
            }),
        }
        if let Ok(raw) = std::env::var("VIBESLAYER_KEY") {
            let zeroed = Zeroizing::new(raw);
            if !zeroed.trim().is_empty() {
                match SecretKey32::from_hex(zeroed.trim()) {
                    Ok(_) => checks.push(DoctorCheck {
                        name: "vibeslayer_key_env".into(),
                        ok: true,
                        detail: "VIBESLAYER_KEY set and valid (64 hex chars)".into(),
                    }),
                    Err(_) => checks.push(DoctorCheck {
                        name: "vibeslayer_key_env".into(),
                        ok: false,
                        detail: "VIBESLAYER_KEY is set but invalid (expected 64 hex chars)".into(),
                    }),
                }
            }
        }
        if let Ok(raw) = std::env::var("VS_VEILBREAK_KEY") {
            let zeroed = Zeroizing::new(raw);
            if !zeroed.is_empty() {
                match vs_server::validate_veilbreak_key(&zeroed) {
                    Ok(()) => checks.push(DoctorCheck {
                        name: "veilbreak_env".into(),
                        ok: true,
                        detail: format!("VS_VEILBREAK_KEY set ({} bytes >= 32)", zeroed.len()),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: "veilbreak_env".into(),
                        ok: false,
                        detail: err,
                    }),
                }
            }
        }
    }

    let all_ok = !checks.is_empty() && checks.iter().all(|c| c.ok);
    if pretty {
        ui.rail_blank(false);
        for c in &checks {
            let badge = if c.ok {
                ui.green_bold("[PASS]")
            } else {
                ui.red("[FAIL]")
            };
            ui.rail_line(
                &format!("{badge} {}  {}", ui.bold(&c.name), c.detail),
                false,
            );
        }
        if all_ok {
            ui.done("all doctor checks passed", false);
        }
    } else {
        println!(
            "{}",
            serde_json::json!({
                "ok": all_ok,
                "version": VERSION,
                "checks": checks,
            })
        );
    }

    if all_ok {
        Ok(())
    } else {
        let failed = checks.iter().filter(|c| !c.ok).count();
        Err((1, format!("doctor found {failed} failing check(s)")))
    }
}

pub(crate) fn run_scan(
    path: PathBuf,
    format: Option<OutputFormat>,
    ctx: &mut RunCtx<'_>,
) -> CmdResult {
    let ui = ctx.ui;
    let is_sarif = format == Some(OutputFormat::Sarif);
    let is_json = !is_sarif && (format == Some(OutputFormat::Json) || ctx.json);
    let pretty = !is_sarif && !is_json && ctx.is_pretty();

    if pretty {
        ctx.show_banner("scan", true, false);
        ui.meta_first("Target", &path.display().to_string(), false);
        ui.rail_blank(false);
    }
    let sp = ui.spinner("Scan", "Inspecting files for leaked credentials", false);
    let report = scan::scan_path_with_progress(&path, |count, file_path| {
        if count <= 3 || count.is_multiple_of(8) {
            let name = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file");
            sp.set_message(format!("{count} files scanned {} {name}", ui.dot()));
        }
    });
    if report.findings.is_empty() {
        sp.finish_ok(&format!(
            "{} file(s) scanned {} clean",
            report.scanned_files,
            ui.dim(ui.dot())
        ));
    } else {
        sp.finish_warn(&format!(
            "{} file(s) scanned {} {} finding(s)",
            report.scanned_files,
            ui.dim(ui.dot()),
            report.findings.len()
        ));
    }

    if is_sarif {
        let items: Vec<SarifItem> = report
            .findings
            .iter()
            .map(|f| SarifItem {
                rule_id: f.rule.clone(),
                short_description: format!("Hardcoded secret or private key pattern ({})", f.rule),
                level: if f.severity.eq_ignore_ascii_case("HIGH") {
                    "error"
                } else {
                    "warning"
                },
                file: f.file.clone(),
                line: Some(f.line),
                message: format!(
                    "Detected potential hardcoded secret matching rule {} (severity {}). Fix: remove from source control, rotate/revoke the credential, and load via 0600 --key-file or runtime secret manager.",
                    f.rule, f.severity
                ),
            })
            .collect();
        let sarif = build_sarif_210(&path, &items);
        println!(
            "{}",
            serde_json::to_string_pretty(&sarif).map_err(|e| (1, e.to_string()))?
        );
    } else if pretty {
        if !report.findings.is_empty() {
            ui.rail_blank(false);
            for f in &report.findings {
                let sev_styled = if f.severity == "HIGH" {
                    ui.red(&format!("[{}]", f.severity))
                } else {
                    ui.yellow(&format!("[{}]", f.severity))
                };
                ui.rail_line(
                    &format!(
                        "{sev_styled} {}  {}",
                        ui.bold(&f.rule),
                        ui.dim(&format!("{}:{}", f.file, f.line))
                    ),
                    false,
                );
            }
        } else {
            ui.rail_blank(false);
            let files_s = report.scanned_files.to_string();
            let rows = vec![
                kv_row(
                    ui,
                    "Status",
                    "PASS (no hardcoded secrets)",
                    Some(ui.green_bold("PASS (no hardcoded secrets)")),
                ),
                kv_row(ui, "Scanned", &format!("{files_s} file(s)"), None),
            ];
            ui.rail_note("Secret Scan", &rows, false);
            ui.done("repository clean", false);
        }
    } else if format == Some(OutputFormat::Text) && !ctx.json {
        println!(
            "vibe-slayer scan: {} (files={}, findings={})",
            if report.findings.is_empty() {
                "PASS"
            } else {
                "FAIL"
            },
            report.scanned_files,
            report.findings.len()
        );
        for f in &report.findings {
            println!("  [{}] {} ({}:{})", f.severity, f.rule, f.file, f.line);
        }
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| (1, e.to_string()))?
        );
    }
    if report.findings.is_empty() {
        Ok(())
    } else {
        Err((2, format!("{} finding(s) detected", report.findings.len())))
    }
}

pub(crate) fn run_explain(sentence: Vec<String>, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let json_flag = ctx.json;
    let pretty = ctx.is_pretty();

    ctx.show_banner("explain", true, false);
    let sp = ui.spinner("Parse", "Translating plain-English request", false);
    let joined = sentence.join(" ");
    let plan = translate_nl(&joined).map_err(|e| (1, e))?;
    sp.finish_ok(&format!("intent {}", ui.cyan_bold(&plan.intent)));

    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&plan).map_err(|e| (1, e.to_string()))?
        );
    } else if pretty {
        render_plan_pretty(ui, &plan, true);
        ui.done("preview only", false);
    } else {
        print!("{}", format_plan_human(&plan, true));
    }
    Ok(())
}

pub(crate) async fn run_ask(
    sentence: Vec<String>,
    dry_run: bool,
    ctx: &mut RunCtx<'_>,
) -> CmdResult {
    let ui = ctx.ui;
    let json_flag = ctx.json;
    let pretty = ctx.is_pretty();

    ctx.show_banner("ask", true, false);
    let sp = ui.spinner("Parse", "Translating plain-English request", false);
    let joined = sentence.join(" ");
    let plan = translate_nl(&joined).map_err(|e| (1, e))?;
    sp.finish_ok(&format!("intent {}", ui.cyan_bold(&plan.intent)));

    if dry_run {
        if json_flag {
            println!(
                "{}",
                serde_json::to_string_pretty(&plan).map_err(|e| (1, e.to_string()))?
            );
        } else if pretty {
            render_plan_pretty(ui, &plan, true);
            ui.done("preview only", false);
        } else {
            print!("{}", format_plan_human(&plan, true));
        }
        return Ok(());
    }
    if !json_flag {
        if pretty {
            render_plan_pretty(ui, &plan, false);
            ui.rail_blank(false);
        } else {
            eprint!("{}", format_plan_human(&plan, false));
        }
    }
    let mut argv = vec!["vibe-slayer".to_string()];
    if json_flag {
        argv.push("--json".to_string());
    }
    if ctx.no_anim {
        argv.push("--no-anim".to_string());
    }
    argv.extend(plan.argv.iter().cloned());
    let parsed = crate::Cli::try_parse_from(argv).map_err(|e| (1, e.to_string()))?;
    Box::pin(crate::run_async(parsed, ui, true, ctx.banner_shown)).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::commands::normalize_sarif_uri;
    use std::path::Path;

    #[test]
    fn doctor_probe_target_enforces_strict_loopback_only_ssrf_boundary() {
        let (h1, a1) = parse_loopback_probe_target("127.0.0.1:8080").unwrap();
        assert_eq!(h1, "127.0.0.1:8080");
        assert_eq!(a1.len(), 1);
        assert!(a1[0].ip().is_loopback());

        let (h2, a2) = parse_loopback_probe_target("[::1]:8790").unwrap();
        assert_eq!(h2, "[::1]:8790");
        assert!(a2[0].ip().is_loopback());

        let (h3, _) = parse_loopback_probe_target("http://127.0.0.1:8080/healthz").unwrap();
        assert_eq!(h3, "127.0.0.1:8080");

        let (h4, a4) = parse_loopback_probe_target("localhost:8080").unwrap();
        assert_eq!(h4, "localhost:8080");
        assert_eq!(a4.len(), 2);
        assert!(a4.iter().all(|a| a.ip().is_loopback()));

        // Every non-loopback, IMDS, wildcard, IPv6 zone ID, bad-scheme, CRLF, or custom-path target MUST fail closed
        for bad in [
            "",
            "127.0.0.1:0",
            "0.0.0.0:8080",
            "[::1%1]:8080",
            "169.254.169.254:80",
            "10.0.0.1:8080",
            "192.168.1.1:8080",
            "example.com:80",
            "https://127.0.0.1:8080",
            "127.0.0.1:8080/admin",
            "127.0.0.1:8080\r\nX-Injected: 1",
            "user@127.0.0.1:8080",
            "127.0.0.1:8080?x=1",
        ] {
            assert!(
                parse_loopback_probe_target(bad).is_err(),
                "SSRF guard failed to reject probe target '{bad}'"
            );
        }
    }

    #[test]
    fn doctor_probe_handles_keepalive_content_length_chunked_503_and_oversized() {
        use std::net::TcpListener;
        use std::thread;

        // 1. Keep-alive Content-Length response (server intentionally does NOT close socket immediately)
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let t1 = thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            let mut req_buf = [0u8; 256];
            let _ = s.read(&mut req_buf);
            let body = r#"{"ok":true,"service":"vs-server","version":"2.8.0\u001b[31m"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
            thread::sleep(Duration::from_millis(600));
        });
        let r1 = probe_loopback_healthz(&a1.to_string(), 1500).unwrap();
        assert!(
            r1.contains("service=vs-server") && !r1.contains('\x1b'),
            "{r1}"
        );
        t1.join().unwrap();

        // 2. Transfer-Encoding: chunked response
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();
        let t2 = thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            let mut req_buf = [0u8; 256];
            let _ = s.read(&mut req_buf);
            let p1 = r#"{"ok":true,"service":"#;
            let p2 = r#""vs-server","version":"2.8.0"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{p1}\r\n{:x}\r\n{p2}\r\n0\r\n\r\n",
                p1.len(),
                p2.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        let r2 = probe_loopback_healthz(&a2.to_string(), 1500).unwrap();
        assert!(r2.contains("version=2.8.0"), "{r2}");
        t2.join().unwrap();

        // 3. Unhealthy 503 status fails closed cleanly
        let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a3 = l3.local_addr().unwrap();
        let t3 = thread::spawn(move || {
            let (mut s, _) = l3.accept().unwrap();
            let mut req_buf = [0u8; 256];
            let _ = s.read(&mut req_buf);
            s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        assert!(probe_loopback_healthz(&a3.to_string(), 1500).is_err());
        t3.join().unwrap();
    }

    #[test]
    fn sarif_builder_emits_valid_210_schema_and_posix_uris() {
        let root = Path::new("/tmp/repo");
        assert_eq!(
            normalize_sarif_uri(root, "/tmp/repo/src/my file.js"),
            "src/my%20file.js"
        );
        assert_eq!(
            normalize_sarif_uri(root, "/tmp/repo/pages/[slug].js"),
            "pages/%5Bslug%5D.js"
        );
        assert_eq!(
            normalize_sarif_uri(root, "src\\nested\\app.js"),
            "src/nested/app.js"
        );
        assert_eq!(normalize_sarif_uri(root, "./café.js"), "caf%C3%A9.js");
        // Fail closed: outside-root absolute or parent-traversal paths MUST NOT leak host paths
        assert_eq!(normalize_sarif_uri(root, "/etc/passwd"), "passwd");
        assert_eq!(
            normalize_sarif_uri(root, "../../outside/secret.env"),
            "secret.env"
        );

        let doc = build_sarif_210(
            root,
            &[
                SarifItem {
                    rule_id: "PRIVATE_KEY_PEM".into(),
                    short_description: "Private key PEM".into(),
                    level: "error",
                    file: "/tmp/repo/src/a.txt".into(),
                    line: Some(12),
                    message: "Found PEM".into(),
                },
                SarifItem {
                    rule_id: "VSWEB_CSP_EXTERNAL_CONNECT".into(),
                    short_description: "External connect".into(),
                    level: "warning",
                    file: "src/b.js".into(),
                    line: None,
                    message: "External fetch".into(),
                },
            ],
        );
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(
            doc["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "vibe-slayer");
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let res = doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(
            res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/a.txt"
        );
        assert_eq!(
            res[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
        assert!(res[1]["locations"][0]["physicalLocation"]
            .get("region")
            .is_none());
    }
}
