//! Loopback-only raw-TCP `/healthz` prober shared by `vs-cli doctor` and `vs-mcp doctor`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::sanitize::sanitize_untrusted_text;

pub const MAX_DOCTOR_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_DOCTOR_PROBE_RESP_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    Healthy {
        addr: SocketAddr,
        service: String,
        version: String,
    },
    Unhealthy(String),
    Unreachable(String),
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

pub fn parse_loopback_probe_target(
    raw: &str,
    allow_auto: bool,
) -> Result<(String, Vec<SocketAddr>), String> {
    let resolved_owned;
    let trimmed = if raw.trim().eq_ignore_ascii_case("auto") {
        if !allow_auto {
            return Err(
                "auto probe target is disabled in MCP; pass an explicit pinned loopback address"
                    .into(),
            );
        }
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
                .map_err(|_| "invalid port in --probe target".to_string())?;
            if port == 0 {
                return Err("doctor --probe requires a non-zero port".into());
            }
            let addrs = vec![
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ];
            return Ok((format!("localhost:{port}"), addrs));
        }
    }

    Err(
        "doctor --probe only permits loopback targets (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>)"
            .into(),
    )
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

/// Probe a loopback VibeSlayer `/healthz` endpoint over raw TCP without DNS resolution.
pub fn probe_loopback_healthz_status(
    host_header: &str,
    addrs: &[SocketAddr],
    timeout_ms: u64,
) -> ProbeStatus {
    let total_timeout = Duration::from_millis(timeout_ms.clamp(100, 10_000));
    let deadline = Instant::now() + total_timeout;
    let mut last_err = String::from("connection failed");
    let total_addrs = addrs.len();

    for (idx, &addr) in addrs.iter().enumerate() {
        let rem = match remaining_before(deadline, total_timeout) {
            Ok(r) => r,
            Err(e) => return ProbeStatus::Unreachable(e),
        };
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
        let write_rem = match remaining_before(deadline, total_timeout) {
            Ok(r) => r,
            Err(e) => return ProbeStatus::Unreachable(e),
        };
        if let Err(e) = stream.set_write_timeout(Some(write_rem)) {
            return ProbeStatus::Unreachable(format!("set write timeout failed: {e}"));
        }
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
            if let Err(e) = stream.set_read_timeout(Some(read_rem)) {
                return ProbeStatus::Unreachable(format!("set read timeout failed: {e}"));
            }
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
                return ProbeStatus::Unhealthy(format!(
                    "/healthz response from {addr} exceeded {MAX_DOCTOR_PROBE_RESP_BYTES} byte cap"
                ));
            }
            raw_resp.extend_from_slice(&read_buf[..n]);

            if hdr_end_opt.is_none() {
                if let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = match std::str::from_utf8(&raw_resp[..pos]) {
                        Ok(h) => h,
                        Err(_) => {
                            return ProbeStatus::Unhealthy(format!(
                                "non-UTF-8 HTTP response header from {addr}"
                            ));
                        }
                    };
                    let framing = match parse_http_response_framing(head) {
                        Ok(f) => f,
                        Err(e) => return ProbeStatus::Unhealthy(e),
                    };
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
                    HttpFraming::Chunked => match try_decode_chunked_body(body_slice) {
                        Ok(Some(decoded)) => {
                            decoded_chunked = Some(decoded);
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => return ProbeStatus::Unhealthy(e),
                    },
                    HttpFraming::CloseDelimited => {}
                }
            }
        }
        if let Some(err) = io_err {
            last_err = err;
            continue;
        }

        let Some(hdr_end) = hdr_end_opt else {
            return ProbeStatus::Unhealthy(format!("malformed HTTP response from {addr}"));
        };
        let head = match std::str::from_utf8(&raw_resp[..hdr_end]) {
            Ok(h) => h,
            Err(_) => {
                return ProbeStatus::Unhealthy(format!(
                    "non-UTF-8 HTTP response header from {addr}"
                ));
            }
        };
        let status_line = head.lines().next().unwrap_or("");
        let status_200 = status_line
            .strip_prefix("HTTP/1.1 200")
            .or_else(|| status_line.strip_prefix("HTTP/1.0 200"))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
        if !status_200 {
            let safe_status = sanitize_untrusted_text(status_line, 64);
            return ProbeStatus::Unhealthy(format!(
                "unhealthy /healthz status from {addr}: {safe_status}"
            ));
        }

        let raw_body = &raw_resp[hdr_end + 4..];
        let body_owned: Vec<u8> = match framing_opt.unwrap_or(HttpFraming::CloseDelimited) {
            HttpFraming::Chunked => match decoded_chunked {
                Some(b) => b,
                None => match try_decode_chunked_body(raw_body) {
                    Ok(Some(b)) => b,
                    Ok(None) => {
                        return ProbeStatus::Unhealthy(format!(
                            "truncated chunked /healthz body from {addr}"
                        ));
                    }
                    Err(e) => return ProbeStatus::Unhealthy(e),
                },
            },
            HttpFraming::ContentLength(cl) => {
                if raw_body.len() < cl {
                    return ProbeStatus::Unhealthy(format!(
                        "truncated /healthz body from {addr} (got {} of {cl} bytes)",
                        raw_body.len()
                    ));
                }
                raw_body[..cl].to_vec()
            }
            HttpFraming::CloseDelimited => raw_body.to_vec(),
        };

        let body_str = match std::str::from_utf8(&body_owned) {
            Ok(s) => s.trim(),
            Err(_) => {
                return ProbeStatus::Unhealthy(format!("non-UTF-8 /healthz body from {addr}"));
            }
        };
        let parsed: serde_json::Value = match serde_json::from_str(body_str) {
            Ok(v) => v,
            Err(_) => {
                return ProbeStatus::Unhealthy(format!(
                    "unexpected non-JSON /healthz body from {addr}"
                ));
            }
        };
        let ok = parsed.get("ok").and_then(|v| v.as_bool()) == Some(true);
        let svc = parsed.get("service").and_then(|v| v.as_str()).unwrap_or("");
        if !ok || svc != "vs-server" {
            return ProbeStatus::Unhealthy(format!(
                "unexpected /healthz payload from {addr} (expected ok=true, service=vs-server)"
            ));
        }
        let ver_raw = parsed
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let ver = sanitize_untrusted_text(ver_raw, 64);
        return ProbeStatus::Healthy {
            addr,
            service: svc.to_string(),
            version: ver,
        };
    }

    ProbeStatus::Unreachable(last_err)
}

/// CLI convenience wrapper preserving exact `vibe-slayer doctor --probe` formatting.
pub fn probe_loopback_healthz(raw: &str, timeout_ms: u64) -> Result<String, String> {
    let (host_header, addrs) = parse_loopback_probe_target(raw, true)?;
    match probe_loopback_healthz_status(&host_header, &addrs, timeout_ms) {
        ProbeStatus::Healthy {
            addr,
            service,
            version,
        } => Ok(format!(
            "HTTP 200 OK ({addr}, service={service}, version={version})"
        )),
        ProbeStatus::Unhealthy(err) | ProbeStatus::Unreachable(err) => Err(err),
    }
}
