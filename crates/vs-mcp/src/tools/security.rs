//! Read-only security, advisory, UX-audit, and diagnostic MCP tool handlers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vs_crypto::SecretKey32;
use vs_server::ux_audit::{audit_site_ux_with_cancel_and_progress, Severity as UxSeverity};
use vs_server::web::WebBundle;
use zeroize::Zeroizing;

use crate::ops::advisor::{
    build_recommendation, detect_targets_from_dir_cancellable, RecommendInput,
};
use crate::ops::doctor::{
    parse_loopback_probe_target, probe_loopback_healthz_status, ProbeStatus,
    MAX_DOCTOR_BUNDLE_BYTES,
};
use crate::ops::fs::read_key_file_strict_no_symlink;
use crate::ops::sarif::{build_sarif_210, ux_rule_short_description, SarifItem};
use crate::ops::scan::{scan_path_bounded, ScanLimits};
use crate::protocol::{CallToolResult, MAX_TOOL_OUTPUT_BYTES};
use crate::sanitize::{looks_like_raw_secret, sanitize_untrusted_text};
use crate::tools::ToolContext;
use crate::VERSION;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecommendArgs {
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default = "default_exposure")]
    exposure: String,
    #[serde(default = "default_ux_priority")]
    ux_priority: String,
}

fn default_exposure() -> String {
    "public".into()
}
fn default_ux_priority() -> String {
    "silent".into()
}

pub fn call_recommend_stack(
    ctx: &ToolContext,
    raw: Value,
    cancel: &Arc<AtomicBool>,
) -> CallToolResult {
    let args: RecommendArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_recommend_stack parameters.",
                Some("Expected optional dir, targets[] (max 6), exposure (public|authenticated|internal), ux_priority (silent|maximum-friction)."),
            );
        }
    };
    if args.targets.len() > 6 {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "Too many target entries (max 6).",
            None,
        );
    }

    let mut combined_targets = args.targets;
    let mut evidence = Vec::new();
    let mut scan_incomplete = false;
    let mut truncation_reasons = Vec::new();
    let mut dir_label: Option<String> = None;
    let mut has_dist = false;

    if let Some(ref d) = args.dir {
        let (canon, rel) = match ctx.jail.resolve_existing_dir(d) {
            Ok(v) => v,
            Err(e) => {
                return CallToolResult::tool_error(
                    e.code(),
                    e.message(),
                    Some("Pass a workspace-relative directory inside --root."),
                );
            }
        };
        let det = match detect_targets_from_dir_cancellable(&canon, Some(cancel.as_ref())) {
            Ok(det) => det,
            Err(e) => {
                if cancel.load(Ordering::Acquire) {
                    return CallToolResult::tool_error(
                        "CANCELLED",
                        "vs_recommend_stack was cancelled",
                        None,
                    );
                }
                return CallToolResult::tool_error("INVALID_PARAMS", e, None);
            }
        };
        combined_targets.extend(det.targets);
        evidence = det
            .evidence
            .into_iter()
            .map(|e| sanitize_untrusted_text(&e, 200))
            .collect();
        scan_incomplete = det.truncated;
        truncation_reasons = det.truncation_reasons;
        has_dist = fs::symlink_metadata(canon.join("dist"))
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        let safe_rel = sanitize_untrusted_text(&rel, 256);
        dir_label = Some(if safe_rel.is_empty() {
            ".".to_string()
        } else {
            safe_rel
        });
    }

    let rec = match build_recommendation(RecommendInput {
        targets: &combined_targets,
        exposure: &args.exposure,
        ux_priority: &args.ux_priority,
        evidence,
        target_dir_label: dir_label.as_deref(),
        target_dir_has_dist: has_dist,
        scan_incomplete,
        truncation_reasons,
    }) {
        Ok(r) => r,
        Err(e) => return CallToolResult::tool_error("INVALID_PARAMS", e, None),
    };

    match serde_json::to_value(&rec) {
        Ok(v) => match CallToolResult::success(v) {
            Ok(ok) => ok,
            Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
        },
        Err(_) => CallToolResult::tool_error("INTERNAL", "failed to encode recommendation", None),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default = "default_json_fmt")]
    format: String,
    #[serde(default = "default_max_findings")]
    max_findings: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

fn default_dot() -> String {
    ".".into()
}
fn default_json_fmt() -> String {
    "json".into()
}
fn default_max_findings() -> usize {
    50
}

#[derive(Debug, Clone, Serialize)]
struct SafeScanFinding {
    file: String,
    line: usize,
    rule: String,
    severity: String,
}

pub fn call_scan_secrets(
    ctx: &ToolContext,
    raw: Value,
    cancel: &Arc<AtomicBool>,
) -> CallToolResult {
    let args: ScanArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_scan_secrets parameters (expected optional path, format, max_findings, offset, severity, rule).",
                None,
            );
        }
    };
    if !matches!(args.format.as_str(), "json" | "sarif") {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "format must be 'json' or 'sarif'",
            None,
        );
    }
    if let Some(ref s) = args.severity {
        if !matches!(s.to_ascii_lowercase().as_str(), "high" | "medium") {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "severity filter must be 'high' or 'medium'",
                None,
            );
        }
    }

    let (canon, _rel) = match ctx.jail.resolve_existing(&args.path) {
        Ok(v) => v,
        Err(e) => {
            return CallToolResult::tool_error(
                e.code(),
                e.message(),
                Some("Pass a workspace-relative path inside --root."),
            );
        }
    };

    let page_cap = args.max_findings.clamp(1, 200);
    let limits = ScanLimits::default();
    let res = scan_path_bounded(&canon, limits, Some(cancel.as_ref()));
    if res.cancelled {
        return CallToolResult::tool_error("CANCELLED", "vs_scan_secrets was cancelled", None);
    }

    let mut counts_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut counts_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut all_safe: Vec<SafeScanFinding> = Vec::with_capacity(res.report.findings.len());

    for f in &res.report.findings {
        let sev_key = f.severity.to_ascii_lowercase();
        *counts_by_severity.entry(sev_key.clone()).or_insert(0) += 1;
        *counts_by_rule.entry(f.rule.clone()).or_insert(0) += 1;

        if let Some(ref want_sev) = args.severity {
            if !sev_key.eq_ignore_ascii_case(want_sev) {
                continue;
            }
        }
        if let Some(ref want_rule) = args.rule {
            if !f.rule.eq_ignore_ascii_case(want_rule) {
                continue;
            }
        }
        let rel_file =
            sanitize_untrusted_text(&ctx.jail.relative_posix(std::path::Path::new(&f.file)), 256);
        all_safe.push(SafeScanFinding {
            file: rel_file,
            line: f.line,
            rule: f.rule.clone(),
            severity: f.severity.clone(),
        });
    }

    let has_filter = args.severity.is_some() || args.rule.is_some();
    let filtered_total = all_safe.len();
    let start = args.offset.min(filtered_total);
    let mut slice: Vec<SafeScanFinding> = all_safe.into_iter().skip(start).take(page_cap).collect();
    let mut shrunk = false;

    if args.format == "sarif" {
        loop {
            let returned = slice.len();
            let omitted = if has_filter {
                filtered_total.saturating_sub(returned)
            } else {
                res.total_findings.saturating_sub(returned)
            };
            let truncated = res.truncated || shrunk || (start + returned < filtered_total);
            let items: Vec<SarifItem> = slice
                .iter()
                .map(|f| SarifItem {
                    rule_id: f.rule.clone(),
                    short_description: format!(
                        "Hardcoded secret or private key pattern ({})",
                        f.rule
                    ),
                    level: if f.severity.eq_ignore_ascii_case("HIGH") {
                        "error"
                    } else {
                        "warning"
                    },
                    file: f.file.clone(),
                    line: Some(f.line),
                    message: format!(
                        "Detected potential hardcoded secret matching rule {} (severity {}). Remove from source control and load via 0600 key_file.",
                        f.rule, f.severity
                    ),
                })
                .collect();
            let sarif = build_sarif_210(ctx.jail.root(), &items);
            let payload = json!({
                "ok": res.total_findings == 0 && !res.truncated,
                "scanned_files": res.report.scanned_files,
                "total_findings": res.total_findings,
                "matched_findings": filtered_total,
                "returned_findings": returned,
                "omitted_findings": omitted,
                "truncated": truncated,
                "truncation_reasons": res.truncation_reasons,
                "counts_by_severity": counts_by_severity,
                "counts_by_rule": counts_by_rule,
                "sarif": sarif,
            });
            if let Ok(text) = serde_json::to_string(&payload) {
                if text.len() <= MAX_TOOL_OUTPUT_BYTES {
                    return match CallToolResult::success(payload) {
                        Ok(ok) => ok,
                        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                    };
                }
            }
            if slice.is_empty() {
                return CallToolResult::tool_error(
                    "LIMIT_EXCEEDED",
                    "vs_scan_secrets SARIF output exceeded safety cap",
                    Some("Lower max_findings or narrow path."),
                );
            }
            let next_len = slice.len() / 2;
            slice.truncate(next_len);
            shrunk = true;
        }
    }

    // Shrink deterministically if serialized JSON exceeds MAX_TOOL_OUTPUT_BYTES.
    loop {
        let returned = slice.len();
        let omitted = if has_filter {
            filtered_total.saturating_sub(returned)
        } else {
            res.total_findings.saturating_sub(returned)
        };
        let truncated = res.truncated || shrunk || (start + returned < filtered_total);
        let payload = json!({
            "ok": res.total_findings == 0 && !res.truncated,
            "scanned_files": res.report.scanned_files,
            "total_findings": res.total_findings,
            "matched_findings": filtered_total,
            "returned_findings": returned,
            "omitted_findings": omitted,
            "truncated": truncated,
            "truncation_reasons": res.truncation_reasons,
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": counts_by_rule,
            "findings": slice,
        });
        if let Ok(text) = serde_json::to_string(&payload) {
            if text.len() <= MAX_TOOL_OUTPUT_BYTES {
                return match CallToolResult::success(payload) {
                    Ok(ok) => ok,
                    Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                };
            }
        }
        if slice.is_empty() {
            return CallToolResult::tool_error(
                "LIMIT_EXCEEDED",
                "vs_scan_secrets output exceeded safety cap",
                Some("Narrow the scan path."),
            );
        }
        let next_len = slice.len() / 2;
        slice.truncate(next_len);
        shrunk = true;
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditUxArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default)]
    strict: bool,
    #[serde(default = "default_json_fmt")]
    format: String,
    #[serde(default = "default_max_findings")]
    max_findings: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct SafeUxFinding {
    severity: &'static str,
    rule: String,
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    message: String,
    fix: String,
}

/// Rules where `vs_server::ux_audit` may interpolate raw HTML/JS attributes or filenames.
/// In MCP mode, replace dynamic message text with the static canonical rule description to
/// eliminate indirect prompt injection (IPI) from untrusted repository files.
fn rule_reflects_untrusted_source(rule: &str) -> bool {
    matches!(
        rule,
        "UX_CLEAN_ROUTES"
            | "UX_BROKEN_LOCAL_ASSET"
            | "SEC_SYMLINK_ESCAPE"
            | "SEC_EXPOSED_SECRETS_IN_WEBROOT"
            | "AUDIT_UNINSPECTED_FILE"
            | "VSWEB_CSP_INLINE_EVENT_HANDLER"
            | "VSWEB_CSP_EXTERNAL_SUBRESOURCE"
            | "VSWEB_CSP_EXTERNAL_CONNECT"
            | "VSWEB_CSP_DYNAMIC_EVAL"
    )
}

fn static_fix_for_rule(rule: &str) -> &'static str {
    match rule {
        "UX_CLEAN_ROUTES" => "Use clean canonical root-relative routes (e.g. '/docs' instead of '/docs.html').",
        "UX_BROKEN_LOCAL_ASSET" => "Verify the referenced local asset exists inside the site directory and update the path.",
        "SEC_SYMLINK_ESCAPE" => "Remove symlinks pointing outside the site root before bundling or deploying.",
        "SEC_EXPOSED_SECRETS_IN_WEBROOT" => "Move key files, .vsweb bundles, and credentials outside the public webroot.",
        "AUDIT_UNINSPECTED_FILE" => "Ensure auditable HTML/JS/CSS files are regular readable UTF-8 files within audit size/depth/count limits.",
        "VSWEB_CSP_INLINE_EVENT_HANDLER" => "Replace inline HTML event handlers and javascript: URIs with external addEventListener calls.",
        "VSWEB_CSP_EXTERNAL_SUBRESOURCE" => "Self-host scripts, styles, fonts, and media inside the .vsweb bundle instead of external CDNs.",
        "VSWEB_CSP_EXTERNAL_CONNECT" => "Proxy API/WebSocket calls through a same-origin endpoint compatible with connect-src 'self'.",
        "VSWEB_CSP_DYNAMIC_EVAL" => "Avoid eval(), new Function(), and runtime WebAssembly compilation under strict .vsweb SHELL_CSP.",
        _ => "Review the finding location and remediate according to VibeSlayer silent-UX & CSP guardrails.",
    }
}

pub fn call_audit_ux(ctx: &ToolContext, raw: Value, cancel: &Arc<AtomicBool>) -> CallToolResult {
    let args: AuditUxArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_audit_ux parameters (expected optional path, strict, format, max_findings, offset, severity, rule).",
                None,
            );
        }
    };
    if !matches!(args.format.as_str(), "json" | "sarif") {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "format must be 'json' or 'sarif'",
            None,
        );
    }
    if let Some(ref s) = args.severity {
        if !matches!(s.to_ascii_lowercase().as_str(), "error" | "warning") {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "severity filter must be 'error' or 'warning'",
                None,
            );
        }
    }

    let (canon, _rel) = match ctx.jail.resolve_existing(&args.path) {
        Ok(v) => v,
        Err(e) => {
            return CallToolResult::tool_error(
                e.code(),
                e.message(),
                Some("Pass a workspace-relative site directory or HTML file inside --root."),
            );
        }
    };

    let report = match audit_site_ux_with_cancel_and_progress(
        &canon,
        args.strict,
        Some(cancel.as_ref()),
        |_, _, _| {},
    ) {
        Ok(r) => r,
        Err(_) => {
            if cancel.load(Ordering::Acquire) {
                return CallToolResult::tool_error("CANCELLED", "vs_audit_ux was cancelled", None);
            }
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Unable to audit target path (must be a readable non-symlink site directory or HTML file).",
                None,
            );
        }
    };

    let audit_base = if canon.is_dir() {
        canon.as_path()
    } else {
        canon.parent().unwrap_or(ctx.jail.root())
    };

    let mut counts_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut counts_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut all_safe: Vec<SafeUxFinding> = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        let sev_str = match f.severity {
            UxSeverity::Error => "error",
            UxSeverity::Warning => "warning",
        };
        *counts_by_severity.entry(sev_str.into()).or_insert(0) += 1;
        *counts_by_rule.entry(f.rule.clone()).or_insert(0) += 1;

        if let Some(ref want_sev) = args.severity {
            if !sev_str.eq_ignore_ascii_case(want_sev) {
                continue;
            }
        }
        if let Some(ref want_rule) = args.rule {
            if !f.rule.eq_ignore_ascii_case(want_rule) {
                continue;
            }
        }

        let joined = audit_base.join(&f.file);
        let rel_file = sanitize_untrusted_text(&ctx.jail.relative_posix(&joined), 256);
        let (msg, fix) = if rule_reflects_untrusted_source(&f.rule) {
            (
                ux_rule_short_description(&f.rule).to_string(),
                static_fix_for_rule(&f.rule).to_string(),
            )
        } else {
            (
                sanitize_untrusted_text(&f.message, 220),
                sanitize_untrusted_text(&f.fix, 220),
            )
        };
        all_safe.push(SafeUxFinding {
            severity: sev_str,
            rule: f.rule.clone(),
            file: rel_file,
            line: f.line,
            message: msg,
            fix,
        });
    }

    // Deterministic severity-first sort: errors before warnings, then file/line/rule.
    all_safe.sort_by(|a, b| {
        let rank = |s: &str| if s == "error" { 0u8 } else { 1u8 };
        rank(a.severity)
            .cmp(&rank(b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let total_all = report.error_count.saturating_add(report.warning_count);
    let audit_capped = report.findings.len() < total_all;
    let has_filter = args.severity.is_some() || args.rule.is_some();
    let filtered_total = all_safe.len();
    let page_cap = args.max_findings.clamp(1, 200);
    let start = args.offset.min(filtered_total);
    let mut slice: Vec<SafeUxFinding> = all_safe.into_iter().skip(start).take(page_cap).collect();
    let mut shrunk = false;

    if args.format == "sarif" {
        loop {
            let returned = slice.len();
            let omitted = if has_filter {
                filtered_total.saturating_sub(returned)
            } else {
                total_all.saturating_sub(returned)
            };
            let truncated = audit_capped || shrunk || (start + returned < filtered_total);
            let items: Vec<SarifItem> = slice
                .iter()
                .map(|f| SarifItem {
                    rule_id: f.rule.clone(),
                    short_description: ux_rule_short_description(&f.rule).to_string(),
                    level: f.severity,
                    file: f.file.clone(),
                    line: f.line,
                    message: format!("{} Fix: {}", f.message, f.fix),
                })
                .collect();
            let sarif = build_sarif_210(ctx.jail.root(), &items);
            let payload = json!({
                "ok": report.ok,
                "strict": report.strict,
                "files_scanned": report.files_scanned,
                "error_count": report.error_count,
                "warning_count": report.warning_count,
                "total_findings": total_all,
                "matched_findings": filtered_total,
                "returned_findings": returned,
                "omitted_findings": omitted,
                "truncated": truncated,
                "counts_by_severity": counts_by_severity,
                "counts_by_rule": counts_by_rule,
                "sarif": sarif,
            });
            if let Ok(text) = serde_json::to_string(&payload) {
                if text.len() <= MAX_TOOL_OUTPUT_BYTES {
                    return match CallToolResult::success(payload) {
                        Ok(ok) => ok,
                        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                    };
                }
            }
            if slice.is_empty() {
                return CallToolResult::tool_error(
                    "LIMIT_EXCEEDED",
                    "vs_audit_ux SARIF output exceeded safety cap",
                    Some("Lower max_findings or narrow path."),
                );
            }
            let next_len = slice.len() / 2;
            slice.truncate(next_len);
            shrunk = true;
        }
    }

    loop {
        let returned = slice.len();
        let omitted = if has_filter {
            filtered_total.saturating_sub(returned)
        } else {
            total_all.saturating_sub(returned)
        };
        let truncated = audit_capped || shrunk || (start + returned < filtered_total);
        let payload = json!({
            "ok": report.ok,
            "strict": report.strict,
            "files_scanned": report.files_scanned,
            "error_count": report.error_count,
            "warning_count": report.warning_count,
            "total_findings": total_all,
            "matched_findings": filtered_total,
            "returned_findings": returned,
            "omitted_findings": omitted,
            "truncated": truncated,
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": counts_by_rule,
            "findings": slice,
        });
        if let Ok(text) = serde_json::to_string(&payload) {
            if text.len() <= MAX_TOOL_OUTPUT_BYTES {
                return match CallToolResult::success(payload) {
                    Ok(ok) => ok,
                    Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                };
            }
        }
        if slice.is_empty() {
            return CallToolResult::tool_error(
                "LIMIT_EXCEEDED",
                "vs_audit_ux output exceeded safety cap",
                Some("Narrow the site path."),
            );
        }
        let next_len = slice.len() / 2;
        slice.truncate(next_len);
        shrunk = true;
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorArgs {
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    bundle: Option<String>,
    #[serde(default)]
    probe: Option<String>,
    #[serde(default = "default_doctor_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    check_veilbreak_env: bool,
}

fn default_doctor_timeout() -> u64 {
    1500
}

#[derive(Debug, Serialize)]
struct DoctorCheckItem {
    name: &'static str,
    ok: bool,
    detail: String,
}

pub fn call_doctor(ctx: &ToolContext, raw: Value, cancel: &Arc<AtomicBool>) -> CallToolResult {
    let args: DoctorArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_doctor parameters (expected optional key_file, bundle, probe, timeout_ms, check_veilbreak_env).",
                None,
            );
        }
    };

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_doctor was cancelled", None);
    }

    let explicit_mode = args.probe.is_some()
        || args.key_file.is_some()
        || args.bundle.is_some()
        || args.check_veilbreak_env;
    let mut checks: Vec<DoctorCheckItem> = Vec::new();
    let mut resolved_key: Option<SecretKey32> = None;

    if let Some(ref target) = args.probe {
        if cancel.load(Ordering::Acquire) {
            return CallToolResult::tool_error("CANCELLED", "vs_doctor was cancelled", None);
        }
        if ctx.allow_probe.is_empty() {
            return CallToolResult::tool_error(
                "PROBE_DISABLED",
                "Loopback /healthz probing is disabled by default in MCP to prevent local port scanning.",
                Some("Restart with `vibe-slayer mcp --allow-probe 127.0.0.1:8080` to pin an allowed loopback target."),
            );
        }
        let (host_header, addrs) = match parse_loopback_probe_target(target, false) {
            Ok(v) => v,
            Err(e) => return CallToolResult::tool_error("INVALID_PARAMS", e, None),
        };
        let pinned_addrs: Vec<_> = addrs
            .into_iter()
            .filter(|a| ctx.allow_probe.contains(a))
            .collect();
        if pinned_addrs.is_empty() {
            return CallToolResult::tool_error(
                "PROBE_NOT_PINNED",
                "Requested probe address does not match any startup --allow-probe pin.",
                Some("Pass an address pinned via `--allow-probe HOST:PORT` when launching `vibe-slayer mcp`."),
            );
        }
        let timeout_ms = args.timeout_ms.clamp(100, 2000);
        // Never reflect raw peer banners/headers into LLM context — return enum status only.
        match probe_loopback_healthz_status(&host_header, &pinned_addrs, timeout_ms) {
            ProbeStatus::Healthy { .. } => checks.push(DoctorCheckItem {
                name: "probe",
                ok: true,
                detail: "healthy".into(),
            }),
            ProbeStatus::Unhealthy(_) => checks.push(DoctorCheckItem {
                name: "probe",
                ok: false,
                detail: "unhealthy".into(),
            }),
            ProbeStatus::Unreachable(_) => checks.push(DoctorCheckItem {
                name: "probe",
                ok: false,
                detail: "unreachable".into(),
            }),
        }
    }

    if let Some(ref kf) = args.key_file {
        if looks_like_raw_secret(kf) {
            return CallToolResult::tool_error(
                "SECRET_IN_ARG",
                "Refusing raw cryptographic key or secret material in MCP arguments.",
                Some("Pass a workspace-relative 0600 key_file path inside --root."),
            );
        }
        match ctx
            .jail
            .resolve_existing_file(kf)
            .map_err(|e| e.message().to_string())
            .and_then(|(canon, rel)| {
                let k = read_key_file_strict_no_symlink(&canon)?;
                ctx.jail
                    .verify_post_open_confined(&canon)
                    .map_err(|e| e.message().to_string())?;
                Ok((k, rel))
            }) {
            Ok((k, rel)) => {
                resolved_key = Some(k);
                let safe_rel = sanitize_untrusted_text(&rel, 256);
                #[cfg(unix)]
                let detail = format!("{safe_rel} valid (owner-only 0600, 32-byte key)");
                #[cfg(not(unix))]
                let detail = format!("{safe_rel} valid (regular file, 32-byte key)");
                checks.push(DoctorCheckItem {
                    name: "key_file",
                    ok: true,
                    detail,
                });
            }
            Err(_) => checks.push(DoctorCheckItem {
                name: "key_file",
                ok: false,
                detail: "key_file invalid, missing, symlink, or insecure permissions (expected 0600 64-hex key inside --root)".into(),
            }),
        }
    }

    if let Some(ref bp) = args.bundle {
        if cancel.load(Ordering::Acquire) {
            return CallToolResult::tool_error("CANCELLED", "vs_doctor was cancelled", None);
        }
        let bundle_key = if let Some(ref k) = resolved_key {
            Ok(k.clone())
        } else if args.key_file.is_some() {
            Err("cannot verify bundle: key_file check failed".to_string())
        } else if ctx.allow_env_key {
            std::env::var("VIBESLAYER_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    "missing bundle key: pass key_file or set VIBESLAYER_KEY".to_string()
                })
                .and_then(|raw_env| {
                    let zeroed = Zeroizing::new(raw_env);
                    SecretKey32::from_hex(zeroed.trim())
                        .map_err(|_| "invalid VIBESLAYER_KEY env".to_string())
                })
        } else {
            Err("missing bundle key: pass a 0600 key_file inside --root (or launch with --allow-env-key)".to_string())
        };

        match bundle_key {
            Err(err) => checks.push(DoctorCheckItem {
                name: "bundle",
                ok: false,
                detail: err,
            }),
            Ok(master) => match ctx
                .jail
                .resolve_existing_file(bp)
                .map_err(|e| e.message().to_string())
                .and_then(|(canon, rel)| {
                    ctx.jail
                        .read_bounded_file_confined(&canon, MAX_DOCTOR_BUNDLE_BYTES)
                        .and_then(|raw| WebBundle::from_bytes(master, &raw))
                        .map(|wb| (wb, rel))
                }) {
                Ok((wb, rel)) => checks.push(DoctorCheckItem {
                    name: "bundle",
                    ok: true,
                    detail: format!(
                        "{} verified (site_id={}, {} assets)",
                        sanitize_untrusted_text(&rel, 256),
                        sanitize_untrusted_text(&wb.site_id, 64),
                        wb.assets.len()
                    ),
                }),
                Err(_) => checks.push(DoctorCheckItem {
                    name: "bundle",
                    ok: false,
                    detail:
                        "bundle verification failed (invalid format, wrong key, or tampered MAC)"
                            .into(),
                }),
            },
        }
    }

    if args.check_veilbreak_env {
        if !ctx.allow_env_key {
            return CallToolResult::tool_error(
                "ENV_KEY_DISABLED",
                "Inspecting ambient environment keys (VS_VEILBREAK_KEY) is disabled by default in MCP.",
                Some("Restart the server with `vibe-slayer mcp --allow-env-key` to permit environment key diagnostics."),
            );
        }
        // Report strictly valid/invalid without leaking exact secret byte length.
        let valid = std::env::var("VS_VEILBREAK_KEY").ok().is_some_and(|raw| {
            let zeroed = Zeroizing::new(raw);
            vs_server::validate_veilbreak_key(&zeroed).is_ok()
        });
        checks.push(DoctorCheckItem {
            name: "veilbreak_env",
            ok: valid,
            detail: if valid {
                "VS_VEILBREAK_KEY configured and valid".into()
            } else {
                "VS_VEILBREAK_KEY is unset or fails minimum length requirement".into()
            },
        });
    }

    if !explicit_mode {
        match SecretKey32::generate() {
            Ok(_) => checks.push(DoctorCheckItem {
                name: "crypto_rng",
                ok: true,
                detail: "ring CSPRNG operational".into(),
            }),
            Err(_) => checks.push(DoctorCheckItem {
                name: "crypto_rng",
                ok: false,
                detail: "ring CSPRNG error".into(),
            }),
        }
        checks.push(DoctorCheckItem {
            name: "workspace_jail",
            ok: true,
            detail: format!("confined to workspace '{}'", ctx.jail.display_name()),
        });
        checks.push(DoctorCheckItem {
            name: "mcp_policy",
            ok: true,
            detail: format!(
                "write={}, env_key={}, pinned_probes={}",
                if ctx.allow_write {
                    "enabled"
                } else {
                    "read-only"
                },
                if ctx.allow_env_key {
                    "enabled"
                } else {
                    "disabled"
                },
                ctx.allow_probe.len()
            ),
        });
        if ctx.allow_env_key {
            if let Ok(raw_env) = std::env::var("VIBESLAYER_KEY") {
                let zeroed = Zeroizing::new(raw_env);
                if !zeroed.trim().is_empty() {
                    let valid = SecretKey32::from_hex(zeroed.trim()).is_ok();
                    checks.push(DoctorCheckItem {
                        name: "vibeslayer_env",
                        ok: valid,
                        detail: if valid {
                            "VIBESLAYER_KEY configured and valid (32-byte hex key)".into()
                        } else {
                            "VIBESLAYER_KEY is set but invalid (expected 64 hex chars)".into()
                        },
                    });
                }
            }
        }
    }

    let all_ok = !checks.is_empty() && checks.iter().all(|c| c.ok);
    let payload = json!({
        "ok": all_ok,
        "version": VERSION,
        "checks": checks,
    });
    match CallToolResult::success(payload) {
        Ok(ok) => ok,
        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
    }
}
