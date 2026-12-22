//! Deterministic Silent-UX, Shield Hygiene, Clean-Route, Viewport & WCAG Contrast auditor.
//!
//! Catches user-experience and security regressions before deploy:
//! - Blocking cursor/tap interstitials ("Move cursor or tap anywhere to continue", `_vs_gate`, etc.)
//! - Missing cross-page verified session continuity in route-scoped shields
//! - Dev/Playwright bypass flags accidentally left inside production shield scripts
//! - Internal `.html` link leakage (breaking canonical clean URLs like `/` or `/docs`)
//! - Missing responsive `<meta name="viewport">` tags
//! - Low WCAG 2.1 contrast or missing tablet/mobile legibility scrims over animated hero shaders
//! - Broken local HTML asset references, symlink escapes, and raw `.key`/`.vsweb` files exposed in public webroot

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

const MAX_AUDIT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_AUDIT_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_AUDIT_DEPTH: usize = 32;
const MAX_AUDIT_FILES: usize = 4096;
const MAX_AUDIT_DIRS: usize = 4096;
const MAX_AUDIT_ENTRIES: usize = 65_536;
const MAX_AUDIT_ERRORS_STORED: usize = 2000;
const MAX_AUDIT_WARNINGS_STORED: usize = 2000;
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub rule: String,
    pub severity: Severity,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
    pub fix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxAuditReport {
    pub ok: bool,
    pub strict: bool,
    pub root: String,
    pub files_scanned: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub findings: Vec<AuditFinding>,
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn alpha_composite(fg: (u8, u8, u8), alpha: f64, bg: (u8, u8, u8)) -> (u8, u8, u8) {
    let a = alpha.clamp(0.0, 1.0);
    let blend = |f: u8, b: u8| -> u8 {
        (f64::from(f) * a + f64::from(b) * (1.0 - a))
            .round()
            .clamp(0.0, 255.0) as u8
    };
    (blend(fg.0, bg.0), blend(fg.1, bg.1), blend(fg.2, bg.2))
}

/// Parse `#rgb` or `#rrggbb` into `(r, g, b)` sRGB bytes.
pub fn parse_hex_color(raw: &str) -> Option<(u8, u8, u8)> {
    let s = raw.trim().strip_prefix('#')?;
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match s.len() {
        3 => {
            let r = u8::from_str_radix(&s[0..1], 16).ok()?;
            let g = u8::from_str_radix(&s[1..2], 16).ok()?;
            let b = u8::from_str_radix(&s[2..3], 16).ok()?;
            Some((r * 17, g * 17, b * 17))
        }
        6 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok()?;
            let g = u8::from_str_radix(&s[2..4], 16).ok()?;
            let b = u8::from_str_radix(&s[4..6], 16).ok()?;
            Some((r, g, b))
        }
        _ => None,
    }
}

fn parse_channel(tok: &str) -> Option<u8> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct.trim().parse().ok()?;
        if !v.is_finite() {
            return None;
        }
        return Some((v.clamp(0.0, 100.0) * 2.55).round() as u8);
    }
    let v: f64 = t.parse().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v.round().clamp(0.0, 255.0) as u8)
}

fn parse_alpha(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct.trim().parse().ok()?;
        return v.is_finite().then_some((v / 100.0).clamp(0.0, 1.0));
    }
    let v: f64 = t.parse().ok()?;
    v.is_finite().then_some(v.clamp(0.0, 1.0))
}

/// Parse `#rgb`, `#rrggbb`, `#rgba`, `#rrggbbaa`, `rgb(...)`, or `rgba(...)` CSS color values,
/// compositing alpha over `bg`.
pub fn parse_css_color(raw: &str, bg: (u8, u8, u8)) -> Option<(u8, u8, u8)> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return match hex.len() {
            3 | 6 => parse_hex_color(trimmed),
            4 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                let a = f64::from(u8::from_str_radix(&hex[3..4], 16).ok()? * 17) / 255.0;
                Some(alpha_composite((r, g, b), a, bg))
            }
            8 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                let a = f64::from(u8::from_str_radix(&hex[6..8], 16).ok()?) / 255.0;
                Some(alpha_composite((r, g, b), a, bg))
            }
            _ => None,
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let inner = lower
        .strip_prefix("rgba(")
        .or_else(|| lower.strip_prefix("rgb("))
        .and_then(|s| s.strip_suffix(')'))?;

    if inner.contains(',') {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 3 || parts.len() == 4 {
            let r = parse_channel(parts[0])?;
            let g = parse_channel(parts[1])?;
            let b = parse_channel(parts[2])?;
            if parts.len() == 4 {
                let a = parse_alpha(parts[3])?;
                return Some(alpha_composite((r, g, b), a, bg));
            }
            return Some((r, g, b));
        }
        return None;
    }

    // Modern CSS Color 4 space syntax: `rgb(15 23 42 / 0.5)` or `rgb(15 23 42)`
    let (rgb_part, alpha_part) = match inner.split_once('/') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (inner, None),
    };
    let nums: Vec<&str> = rgb_part.split_whitespace().collect();
    if nums.len() != 3 {
        return None;
    }
    let r = parse_channel(nums[0])?;
    let g = parse_channel(nums[1])?;
    let b = parse_channel(nums[2])?;
    if let Some(a_str) = alpha_part {
        let a = parse_alpha(a_str)?;
        Some(alpha_composite((r, g, b), a, bg))
    } else {
        Some((r, g, b))
    }
}

fn srgb_channel_to_linear(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.03928 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG 2.1 relative luminance (`0.0` black .. `1.0` white).
pub fn relative_luminance(rgb: (u8, u8, u8)) -> f64 {
    0.2126 * srgb_channel_to_linear(rgb.0)
        + 0.7152 * srgb_channel_to_linear(rgb.1)
        + 0.0722 * srgb_channel_to_linear(rgb.2)
}

/// WCAG 2.1 contrast ratio (`1.0` .. `21.0`).
pub fn wcag_contrast_ratio(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn strip_html_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            let mut j = i + 4;
            while j < bytes.len() {
                if bytes[j..].starts_with(b"-->") {
                    j += 3;
                    break;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                j += 1;
            }
            out.push(' ');
            i = j;
        } else {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn strip_css_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(q) = quote {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                let next_ch = src[i + 1..].chars().next().unwrap_or('\0');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let mut j = i + 2;
            while j < bytes.len() {
                if bytes[j..].starts_with(b"*/") {
                    j += 2;
                    break;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                j += 1;
            }
            out.push(' ');
            i = j;
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_regex_prev_state(last_sig: Option<u8>, last_word: &str) -> bool {
    let Some(last) = last_sig else {
        return true;
    };
    if matches!(
        last,
        b'(' | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'='
            | b'!'
            | b'?'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'<'
            | b'>'
    ) {
        return true;
    }
    if last.is_ascii_alphabetic() || last == b'_' || last == b'$' {
        return matches!(
            last_word,
            "return"
                | "case"
                | "throw"
                | "typeof"
                | "void"
                | "delete"
                | "in"
                | "instanceof"
                | "new"
                | "else"
                | "do"
                | "of"
                | "yield"
                | "await"
        );
    }
    false
}

fn update_token_state(b: u8, last_sig: &mut Option<u8>, cur_word: &mut String) {
    if b.is_ascii_whitespace() {
        return;
    }
    if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
        if last_sig
            .map(|p| !(p.is_ascii_alphanumeric() || p == b'_' || p == b'$'))
            .unwrap_or(true)
        {
            cur_word.clear();
        }
        if cur_word.len() < 24 {
            cur_word.push(b as char);
        }
    } else {
        cur_word.clear();
    }
    *last_sig = Some(b);
}

fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut last_sig: Option<u8> = None;
    let mut cur_word = String::new();
    // Track whether each open `(` belongs to a control-flow header (`if`/`for`/`while`/`with`)
    // so `if (cond) /regex/` recognizes the regex literal cleanly.
    let mut paren_ctrl_stack: Vec<bool> = Vec::new();
    while i < bytes.len() {
        if let Some(q) = quote {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                let next_ch = src[i + 1..].chars().next().unwrap_or('\0');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if bytes[i] == q || (q != b'`' && bytes[i] == b'\n') {
                quote = None;
                cur_word.clear();
                last_sig = Some(q);
            }
            i += ch.len_utf8();
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'' | b'`') {
            quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            out.push(' ');
            i = j;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let mut j = i + 2;
            while j < bytes.len() {
                if bytes[j..].starts_with(b"*/") {
                    j += 2;
                    break;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                j += 1;
            }
            out.push(' ');
            i = j;
            continue;
        }
        if bytes[i] == b'/' && is_regex_prev_state(last_sig, &cur_word) {
            // Preserve JS regex literal verbatim so `/^https?:\/\//` or `/'/` never triggers comments or strings.
            out.push('/');
            i += 1;
            let mut in_class = false;
            while i < bytes.len() {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                if ch == '\\' && i + 1 < bytes.len() {
                    let next_ch = src[i + 1..].chars().next().unwrap_or('\0');
                    out.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if ch == '[' {
                    in_class = true;
                } else if ch == ']' {
                    in_class = false;
                } else if (ch == '/' && !in_class) || ch == '\n' {
                    i += ch.len_utf8();
                    break;
                }
                i += ch.len_utf8();
            }
            cur_word.clear();
            last_sig = Some(b')');
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        if bytes[i] == b'(' {
            let is_ctrl = matches!(cur_word.as_str(), "if" | "for" | "while" | "with");
            paren_ctrl_stack.push(is_ctrl);
            cur_word.clear();
            last_sig = Some(b'(');
        } else if bytes[i] == b')' {
            let closed_ctrl = paren_ctrl_stack.pop().unwrap_or(false);
            cur_word.clear();
            last_sig = Some(if closed_ctrl { b';' } else { b')' });
        } else if ch.is_ascii() {
            update_token_state(bytes[i], &mut last_sig, &mut cur_word);
        } else {
            cur_word.clear();
            last_sig = Some(b'a');
        }
        i += ch.len_utf8();
    }
    out
}

fn is_test_or_audit_file(rel: &str) -> bool {
    let rel_lower = rel.to_ascii_lowercase();
    let segments: Vec<&str> = rel_lower.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if matches!(
            *seg,
            "test" | "tests" | "__tests__" | "spec" | "specs" | "fixtures" | "__fixtures__"
        ) {
            return true;
        }
    }
    let fname = segments.last().copied().unwrap_or("");
    let stem = fname.split('.').next().unwrap_or("");
    if matches!(
        stem,
        "site-check" | "verify-setup" | "self-test" | "ux_audit" | "audit-ux"
    ) {
        return true;
    }
    fname.contains(".test.")
        || fname.contains(".spec.")
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || stem.ends_with("-test")
        || stem.ends_with("-spec")
}

fn is_secret_ext(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    fname.ends_with(".key") || fname.ends_with(".vsweb")
}

fn is_sealed_root_dir(base_root: &Path) -> bool {
    let is_named_sealed = base_root
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("sealed-deploy"))
        .unwrap_or(false);
    is_named_sealed
        && !base_root.join("index.html").is_file()
        && !base_root.join("index.htm").is_file()
}

fn is_in_sealed_deploy(rel: &str, root_is_sealed: bool) -> bool {
    root_is_sealed || rel.starts_with("sealed-deploy/")
}

struct AuditCtx<'a> {
    root: &'a Path,
    canonical_root: Option<&'a Path>,
    root_is_sealed: bool,
}

fn collect_files(
    dir: &Path,
    ctx: &AuditCtx<'_>,
    out: &mut Vec<PathBuf>,
    findings: &mut Vec<AuditFinding>,
    cancel: Option<&AtomicBool>,
) -> Result<(), String> {
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut hit_depth_cap = false;
    let mut hit_file_cap = false;
    let mut hit_dir_cap = false;
    let mut hit_entry_cap = false;

    while let Some((cur_dir, depth)) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("audit cancelled".into());
        }
        if dirs_visited >= MAX_AUDIT_DIRS {
            hit_dir_cap = true;
            break;
        }
        let dmeta = fs::symlink_metadata(&cur_dir)
            .map_err(|e| format!("metadata {} failed: {e}", cur_dir.display()))?;
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        dirs_visited += 1;
        let entries = fs::read_dir(&cur_dir)
            .map_err(|e| format!("read_dir {} failed: {e}", cur_dir.display()))?;
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in entries {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("audit cancelled".into());
            }
            if entries_visited >= MAX_AUDIT_ENTRIES {
                hit_entry_cap = true;
                break;
            }
            entries_visited += 1;
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {} failed: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                let rel = rel_display(ctx.root, &path);
                if let Some(canon_root) = ctx.canonical_root {
                    match fs::canonicalize(&path) {
                        Ok(target) => {
                            if !target.starts_with(canon_root) {
                                findings.push(AuditFinding {
                                    rule: "SEC_SYMLINK_ESCAPE".to_string(),
                                    severity: Severity::Error,
                                    file: rel.clone(),
                                    line: None,
                                    message: format!(
                                        "Symlink `{rel}` resolves outside the site root (`{}`)",
                                        target.display()
                                    ),
                                    fix: "Remove symlinks pointing outside the site root before sealing or deploying."
                                        .to_string(),
                                });
                                continue;
                            }
                            let target_rel = target
                                .strip_prefix(canon_root)
                                .ok()
                                .map(|p| p.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_default();
                            let exposes_sealed_dir = target_rel == "sealed-deploy"
                                || target_rel.starts_with("sealed-deploy/");
                            if !is_in_sealed_deploy(&rel, ctx.root_is_sealed)
                                && (is_secret_ext(&path)
                                    || is_secret_ext(&target)
                                    || exposes_sealed_dir)
                            {
                                findings.push(AuditFinding {
                                    rule: "SEC_EXPOSED_SECRETS_IN_WEBROOT".to_string(),
                                    severity: Severity::Error,
                                    file: rel.clone(),
                                    line: None,
                                    message: format!(
                                        "Symlink `{rel}` exposes sensitive files or `sealed-deploy/` inside the webroot"
                                    ),
                                    fix: "Remove symlinks targeting `.key`/`.vsweb` files or `sealed-deploy/` from the static webroot.".to_string(),
                                });
                            }
                        }
                        Err(_) => {
                            findings.push(AuditFinding {
                                rule: "SEC_SYMLINK_ESCAPE".to_string(),
                                severity: Severity::Error,
                                file: rel.clone(),
                                line: None,
                                message: format!(
                                    "Dangling or unresolvable symlink `{rel}` inside the site root"
                                ),
                                fix: "Remove dangling or cyclic symlinks from the static site before sealing or deploying."
                                    .to_string(),
                            });
                        }
                    }
                }
                continue;
            }
            if meta.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if SKIP_DIRS.contains(&name) {
                        continue;
                    }
                }
                if depth >= MAX_AUDIT_DEPTH {
                    hit_depth_cap = true;
                } else if dirs_visited + stack.len() + children.len() >= MAX_AUDIT_DIRS {
                    hit_dir_cap = true;
                } else {
                    children.push(path);
                }
            } else if meta.is_file() {
                if out.len() >= MAX_AUDIT_FILES {
                    hit_file_cap = true;
                    break;
                }
                out.push(path);
            }
        }
        if hit_file_cap || hit_entry_cap {
            break;
        }
        children.sort();
        for sub in children.into_iter().rev() {
            stack.push((sub, depth + 1));
        }
    }

    if hit_depth_cap {
        findings.push(AuditFinding {
            rule: "AUDIT_UNINSPECTED_FILE".to_string(),
            severity: Severity::Error,
            file: ".".to_string(),
            line: None,
            message: format!(
                "Directory nesting exceeded {MAX_AUDIT_DEPTH}-level audit depth safety limit"
            ),
            fix: "Target a narrower site directory (e.g. ./dist) so every file is audited."
                .to_string(),
        });
    }
    if hit_file_cap {
        findings.push(AuditFinding {
            rule: "AUDIT_UNINSPECTED_FILE".to_string(),
            severity: Severity::Error,
            file: ".".to_string(),
            line: None,
            message: format!("Site file count exceeded {MAX_AUDIT_FILES}-file audit safety limit"),
            fix: "Target the static build directory (e.g. ./dist) so every asset is audited."
                .to_string(),
        });
    }
    if hit_dir_cap {
        findings.push(AuditFinding {
            rule: "AUDIT_UNINSPECTED_FILE".to_string(),
            severity: Severity::Error,
            file: ".".to_string(),
            line: None,
            message: format!(
                "Site directory count exceeded {MAX_AUDIT_DIRS}-directory audit safety limit"
            ),
            fix: "Target the static build directory (e.g. ./dist) so every directory is audited."
                .to_string(),
        });
    }
    if hit_entry_cap {
        findings.push(AuditFinding {
            rule: "AUDIT_UNINSPECTED_FILE".to_string(),
            severity: Severity::Error,
            file: ".".to_string(),
            line: None,
            message: format!(
                "Site entry count exceeded {MAX_AUDIT_ENTRIES}-entry audit safety limit"
            ),
            fix: "Target the static build directory (e.g. ./dist) so every entry is audited."
                .to_string(),
        });
    }
    Ok(())
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_text_bounded(path: &Path) -> Result<String, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| format!("cannot stat file: {e}"))?;
    if pre.file_type().is_symlink() {
        return Err("refusing symlink".into());
    }
    if !pre.is_file() {
        return Err("not a regular file".into());
    }
    if pre.len() > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "file size exceeds {} byte audit limit",
            MAX_AUDIT_FILE_BYTES
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot fstat file: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    #[cfg(unix)]
    if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
        return Err("file changed concurrently during open".into());
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "file size exceeds {} byte audit limit",
            MAX_AUDIT_FILE_BYTES
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(256 * 1024));
    file.take(MAX_AUDIT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read file: {e}"))?;
    if (buf.len() as u64) > MAX_AUDIT_FILE_BYTES {
        return Err(format!(
            "file size exceeds {} byte audit limit",
            MAX_AUDIT_FILE_BYTES
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("cannot read UTF-8 text: {e}"))
}

fn find_line_of_substr(haystack: &str, needle_lower: &str) -> Option<usize> {
    let lower = haystack.to_ascii_lowercase();
    lower
        .find(needle_lower)
        .map(|pos| line_number_at(&lower, pos))
}

/// Extract values of HTML attribute `attr` (`href`, `src`, `name`, `content`) exclusively inside
/// HTML start tags (`<tag ...>`), requiring preceding ASCII whitespace (so `data-src=` / `data-href=`
/// never match) and supporting double-quoted, single-quoted, and valid HTML unquoted values in O(n).
fn extract_attr_values<'a>(html: &'a str, attr: &str) -> Vec<(usize, &'a str)> {
    let mut out = Vec::new();
    let bytes = html.as_bytes();
    let attr_bytes = attr.as_bytes();
    let alen = attr_bytes.len();
    let mut i = 0usize;
    let mut line_no = 1usize;
    let mut in_tag = false;
    let mut tag_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line_no += 1;
        }
        if !in_tag {
            if b == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
                in_tag = true;
            }
            i += 1;
            continue;
        }
        if let Some(q) = tag_quote {
            if b == q {
                tag_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'>' {
            in_tag = false;
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            tag_quote = Some(b);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace()
            && i + 1 + alen < bytes.len()
            && bytes[i + 1..i + 1 + alen].eq_ignore_ascii_case(attr_bytes)
        {
            let attr_line = line_no;
            let mut j = i + 1 + alen;
            let mut extra_nl = 0usize;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                if bytes[j] == b'\n' {
                    extra_nl += 1;
                }
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    if bytes[j] == b'\n' {
                        extra_nl += 1;
                    }
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    let val_start = j + 1;
                    if let Some(end_rel) = bytes[val_start..].iter().position(|&c| c == q) {
                        let val_end = val_start + end_rel;
                        extra_nl += bytes[val_start..val_end]
                            .iter()
                            .filter(|&&c| c == b'\n')
                            .count();
                        if let Some(val) = html.get(val_start..val_end) {
                            out.push((attr_line, val));
                        }
                        line_no += extra_nl;
                        i = val_end + 1;
                        continue;
                    }
                } else if j < bytes.len() {
                    let val_start = j;
                    let mut k = val_start;
                    while k < bytes.len()
                        && !bytes[k].is_ascii_whitespace()
                        && !matches!(bytes[k], b'>' | b'"' | b'\'' | b'=' | b'<' | b'`')
                    {
                        k += 1;
                    }
                    if k > val_start {
                        let val_end = if bytes[k - 1] == b'/' && k < bytes.len() && bytes[k] == b'>'
                        {
                            k - 1
                        } else {
                            k
                        };
                        if val_end > val_start {
                            if let Some(val) = html.get(val_start..val_end) {
                                out.push((attr_line, val));
                            }
                        }
                        line_no += extra_nl;
                        i = k;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn extract_embedded_style_blocks(stripped_html: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let lower = stripped_html.to_ascii_lowercase();
    let bytes = stripped_html.as_bytes();
    let mut cur = 0usize;
    let mut last_byte = 0usize;
    let mut last_line = 1usize;
    while let Some(pos) = lower[cur..].find("<style") {
        let abs = cur + pos;
        let after = abs + 6;
        if after < lower.len()
            && !lower.as_bytes()[after].is_ascii_whitespace()
            && lower.as_bytes()[after] != b'>'
        {
            cur = after;
            continue;
        }
        let Some(open_end_rel) = lower[abs..].find('>') else {
            break;
        };
        let css_start = abs + open_end_rel + 1;
        let Some(close_rel) = lower[css_start..].find("</style") else {
            break;
        };
        let css_end = css_start + close_rel;
        let clamped = css_start.min(bytes.len());
        if clamped > last_byte {
            last_line += bytes[last_byte..clamped]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            last_byte = clamped;
        }
        let line_offset = last_line.saturating_sub(1);
        blocks.push((line_offset, stripped_html[css_start..css_end].to_string()));
        cur = css_end + 7;
    }
    blocks
}

fn find_default_kinematics_true(stripped_js: &str) -> Option<usize> {
    let needle = "requireHumanKinematics";
    let bytes = stripped_js.as_bytes();
    let mut start = 0usize;
    while let Some(rel_pos) = stripped_js[start..].find(needle) {
        let pos = start + rel_pos;
        let prev_ok = pos == 0 || {
            let p = bytes[pos - 1];
            p != b'.' && !p.is_ascii_alphanumeric() && p != b'_' && p != b'$'
        };
        if prev_ok {
            let mut j = pos + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b':' || bytes[j] == b'=') {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes[j..].starts_with(b"true") {
                    let after = j + 4;
                    let after_ok = after >= bytes.len()
                        || !(bytes[after].is_ascii_alphanumeric()
                            || bytes[after] == b'_'
                            || bytes[after] == b'$');
                    if after_ok {
                        return Some(line_number_at(stripped_js, pos));
                    }
                }
            }
        }
        start = pos + needle.len();
    }
    None
}

fn has_cross_route_session_cookie(stripped_js: &str) -> bool {
    if stripped_js.contains("__Host-vs_s") || stripped_js.contains("vs_s=") {
        return true;
    }
    // Match `routeKey: "*"` / `routeKey:'*'` with optional whitespace (supports minified shields).
    let bytes = stripped_js.as_bytes();
    let needle = "routeKey";
    let mut start = 0usize;
    while let Some(rel_pos) = stripped_js[start..].find(needle) {
        let pos = start + rel_pos;
        let mut j = pos + needle.len();
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b':' {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes[j..].starts_with(b"\"*\"") || bytes[j..].starts_with(b"'*'") {
                return true;
            }
        }
        start = pos + needle.len();
    }
    false
}

fn audit_blocking_interstitials(
    rel: &str,
    content: &str,
    is_html: bool,
    findings: &mut Vec<AuditFinding>,
) {
    if is_test_or_audit_file(rel) {
        return;
    }

    let stripped = if is_html {
        strip_html_comments(content)
    } else {
        strip_js_comments(content)
    };
    let lower = stripped.to_ascii_lowercase();
    let rel_lower = rel.to_ascii_lowercase();
    let is_shield_file = rel_lower.contains("shield")
        || rel_lower.contains("stage1")
        || stripped.contains("buildStage1PolymorphicScript");

    const GLOBAL_FORBIDDEN_PROMPTS: &[(&str, &str)] = &[
        (
            "move cursor or tap",
            "Blocking cursor/tap continuation prompt degrades UX",
        ),
        (
            "move your cursor",
            "Blocking cursor-movement prompt degrades UX",
        ),
        (
            "move cursor to continue",
            "Blocking cursor-movement prompt degrades UX",
        ),
        (
            "tap anywhere to continue",
            "Blocking tap-to-continue interstitial degrades UX",
        ),
        (
            "click anywhere to continue",
            "Blocking click-to-continue interstitial degrades UX",
        ),
        (
            "move mouse to continue",
            "Blocking mouse-movement prompt degrades UX",
        ),
        (
            "id=\"_vs_gate\"",
            "Blocking _vs_gate interstitial overlay found",
        ),
        (
            "id='_vs_gate'",
            "Blocking _vs_gate interstitial overlay found",
        ),
    ];

    for (pattern, desc) in GLOBAL_FORBIDDEN_PROMPTS {
        if lower.contains(pattern) {
            findings.push(AuditFinding {
                rule: "UX_BLOCKING_INTERSTITIAL".to_string(),
                severity: Severity::Error,
                file: rel.to_string(),
                line: find_line_of_substr(&stripped, pattern),
                message: format!("{desc} (matched `{pattern}`)"),
                fix: "Switch to silent cryptographic/hardware verification and remove interactive cursor/tap overlay prompts.".to_string(),
            });
        }
    }

    // In shield/stage1 JS files, also flag bare "move cursor" overlays (avoids false positives on docs HTML prose).
    if is_shield_file
        && !is_html
        && lower.contains("move cursor")
        && !lower.contains("move cursor or tap")
        && !lower.contains("move cursor to continue")
    {
        findings.push(AuditFinding {
            rule: "UX_BLOCKING_INTERSTITIAL".to_string(),
            severity: Severity::Error,
            file: rel.to_string(),
            line: find_line_of_substr(&stripped, "move cursor"),
            message: "Blocking cursor-movement prompt degrades UX (matched `move cursor`)".to_string(),
            fix: "Switch to silent cryptographic/hardware verification and remove interactive cursor/tap overlay prompts.".to_string(),
        });
    }

    if is_shield_file {
        if (lower.contains("id=\"_vs_boot\"") || lower.contains("id='_vs_boot'"))
            && lower.contains("loading...")
        {
            findings.push(AuditFinding {
                rule: "UX_BOOT_CARD_FLASH".to_string(),
                severity: Severity::Warning,
                file: rel.to_string(),
                line: find_line_of_substr(&stripped, "_vs_boot"),
                message: "Visible boot loading card (`_vs_boot`) flashes on every route navigation"
                    .to_string(),
                fix: "Render an empty `#app` container on background color `#f8fafc` so route transitions stay silent.".to_string(),
            });
        }

        if let Some(line_no) = find_default_kinematics_true(&stripped) {
            findings.push(AuditFinding {
                rule: "UX_DEFAULT_KINEMATICS_GATE".to_string(),
                severity: Severity::Error,
                file: rel.to_string(),
                line: Some(line_no),
                message: "Interactive human-kinematics gate defaults to `true`, blocking silent page boot".to_string(),
                fix: "Default `requireHumanKinematics` to `false` and rely on silent Worker/WASM/hardware attestation.".to_string(),
            });
        }

        const DEV_BYPASS_TOKENS: &[&str] =
            &["allow_playwright", "playwright_bypass", "dev_bypass_token"];
        for tok in DEV_BYPASS_TOKENS {
            if lower.contains(tok) {
                findings.push(AuditFinding {
                    rule: "SEC_DEV_BYPASS_IN_SHIELD".to_string(),
                    severity: Severity::Error,
                    file: rel.to_string(),
                    line: find_line_of_substr(&stripped, tok),
                    message: format!("Production shield contains dev bypass token `{tok}`"),
                    fix: "Remove dev/Playwright bypass flags from production shield; run Playwright only against a local loopback dev server.".to_string(),
                });
            }
        }

        let mints_route_cap = stripped.contains("signCapabilityCookie")
            && stripped.contains("buildStage1PolymorphicScript");
        if mints_route_cap && !has_cross_route_session_cookie(&stripped) {
            findings.push(AuditFinding {
                rule: "UX_MISSING_SESSION_CONTINUITY".to_string(),
                severity: Severity::Warning,
                file: rel.to_string(),
                line: find_line_of_substr(&stripped, "signcapabilitycookie"),
                message: "Route-scoped shield lacks a cross-route verified session cookie (`__Host-vs_s` / `routeKey: \"*\"`), causing full re-challenge on every page switch".to_string(),
                fix: "Issue a sliding cross-route verified session cookie on Stage-1 pass and skip PoW on verified intra-site route transitions.".to_string(),
            });
        }
    }
}

fn has_viewport_meta(stripped_html: &str) -> bool {
    let lower = stripped_html.to_ascii_lowercase();
    let mut cur = 0usize;
    while let Some(pos) = lower[cur..].find("<meta") {
        let abs = cur + pos;
        let after = abs + 5;
        if after < lower.len() && !lower.as_bytes()[after].is_ascii_whitespace() {
            cur = after;
            continue;
        }
        let Some(end_rel) = lower[abs..].find('>') else {
            break;
        };
        let tag = &lower[abs..abs + end_rel + 1];
        let has_name_viewport = extract_attr_values(tag, "name")
            .iter()
            .any(|(_, v)| v.trim().eq_ignore_ascii_case("viewport"));
        let has_device_width = extract_attr_values(tag, "content")
            .iter()
            .any(|(_, v)| v.to_ascii_lowercase().contains("width=device-width"));
        if has_name_viewport && has_device_width {
            return true;
        }
        cur = abs + end_rel + 1;
    }
    false
}

fn has_path_extension(bare: &str) -> bool {
    let last_seg = bare.rsplit('/').next().unwrap_or("");
    if let Some(dot) = last_seg.rfind('.') {
        dot > 0 && dot + 1 < last_seg.len()
    } else {
        false
    }
}

fn audit_html_file(
    ctx: &AuditCtx<'_>,
    html_path: &Path,
    rel: &str,
    content: &str,
    referenced_assets: &mut Vec<PathBuf>,
    findings: &mut Vec<AuditFinding>,
) {
    let stripped = strip_html_comments(content);
    let lower = stripped.to_ascii_lowercase();
    let is_full_doc = lower.contains("<html") || lower.contains("<!doctype");
    if is_full_doc && !has_viewport_meta(&stripped) {
        findings.push(AuditFinding {
            rule: "UX_MISSING_VIEWPORT".to_string(),
            severity: Severity::Error,
            file: rel.to_string(),
            line: Some(1),
            message: "HTML document is missing `<meta name=\"viewport\" content=\"width=device-width...\">`".to_string(),
            fix: "Add `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">` in `<head>` for mobile/tablet scaling.".to_string(),
        });
    }

    if is_in_sealed_deploy(rel, ctx.root_is_sealed) {
        return;
    }

    let html_dir = html_path.parent().unwrap_or(ctx.root);

    for attr in ["href", "src"] {
        for (line_no, val) in extract_attr_values(&stripped, attr) {
            let trimmed = val.trim();
            let trimmed_lower = trimmed.to_ascii_lowercase();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed_lower.starts_with("http://")
                || trimmed_lower.starts_with("https://")
                || trimmed_lower.starts_with("mailto:")
                || trimmed_lower.starts_with("tel:")
                || trimmed_lower.starts_with("sms:")
                || trimmed_lower.starts_with("data:")
                || trimmed_lower.starts_with("blob:")
                || trimmed_lower.starts_with("javascript:")
            {
                continue;
            }
            let bare = trimmed
                .split('#')
                .next()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("");
            if bare.is_empty() {
                continue;
            }
            let bare_lower = bare.to_ascii_lowercase();
            if attr == "href" && (bare_lower.ends_with(".html") || bare_lower.ends_with(".htm")) {
                findings.push(AuditFinding {
                    rule: "UX_CLEAN_ROUTES".to_string(),
                    severity: Severity::Error,
                    file: rel.to_string(),
                    line: Some(line_no),
                    message: format!("Internal `.html` link `{trimmed}` exposes raw file suffix"),
                    fix: "Use canonical clean routes (e.g. `/` or `/docs`) instead of `.html` filenames.".to_string(),
                });
                continue;
            }

            let has_parent_dir = Path::new(bare)
                .components()
                .any(|c| matches!(c, Component::ParentDir));
            if bare.starts_with('/') && has_parent_dir {
                findings.push(AuditFinding {
                    rule: "UX_BROKEN_LOCAL_ASSET".to_string(),
                    severity: Severity::Error,
                    file: rel.to_string(),
                    line: Some(line_no),
                    message: format!("Unsafe parent-traversal path `{trimmed}`"),
                    fix: "Reference routes and assets relative to the site root without `..` segments."
                        .to_string(),
                });
                continue;
            }

            // Extensionless `href` paths (e.g. `/`, `/docs`, `/pricing`, `/blog/post`) are clean routes.
            if attr == "href" && (bare == "/" || !has_path_extension(bare)) {
                if has_parent_dir {
                    findings.push(AuditFinding {
                        rule: "UX_BROKEN_LOCAL_ASSET".to_string(),
                        severity: Severity::Error,
                        file: rel.to_string(),
                        line: Some(line_no),
                        message: format!("Unsafe parent-traversal route `{trimmed}`"),
                        fix: "Use canonical root-relative routes without `..` segments."
                            .to_string(),
                    });
                }
                continue;
            }

            // Lexically resolve the candidate strictly inside `ctx.root` BEFORE touching the host
            // filesystem so relative `../../...` paths cannot probe arbitrary host files as an oracle.
            let candidate = if let Some(rooted) = bare.strip_prefix('/') {
                ctx.root.join(rooted)
            } else {
                let mut rel_segs: Vec<&std::ffi::OsStr> = html_dir
                    .strip_prefix(ctx.root)
                    .ok()
                    .map(|p| {
                        p.components()
                            .filter_map(|c| match c {
                                Component::Normal(s) => Some(s),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut escapes_root_lexically = false;
                for comp in Path::new(bare).components() {
                    match comp {
                        Component::CurDir => {}
                        Component::Normal(s) => rel_segs.push(s),
                        Component::ParentDir => {
                            if rel_segs.pop().is_none() {
                                escapes_root_lexically = true;
                                break;
                            }
                        }
                        Component::RootDir | Component::Prefix(_) => {
                            escapes_root_lexically = true;
                            break;
                        }
                    }
                }
                if escapes_root_lexically {
                    findings.push(AuditFinding {
                        rule: "UX_BROKEN_LOCAL_ASSET".to_string(),
                        severity: Severity::Error,
                        file: rel.to_string(),
                        line: Some(line_no),
                        message: format!("Unsafe parent-traversal asset path `{trimmed}`"),
                        fix: "Reference assets inside the site root without `..` traversal."
                            .to_string(),
                    });
                    continue;
                }
                let mut normalized = ctx.root.to_path_buf();
                for s in rel_segs {
                    normalized.push(s);
                }
                normalized
            };

            if let Some(canon_root) = ctx.canonical_root {
                if let Ok(lmeta) = fs::symlink_metadata(&candidate) {
                    if lmeta.file_type().is_symlink() {
                        let escapes = fs::canonicalize(&candidate)
                            .map(|c| !c.starts_with(canon_root))
                            .unwrap_or(true);
                        if escapes {
                            findings.push(AuditFinding {
                                rule: "SEC_SYMLINK_ESCAPE".to_string(),
                                severity: Severity::Error,
                                file: rel.to_string(),
                                line: Some(line_no),
                                message: format!(
                                    "Local asset `{trimmed}` resolves outside the site root"
                                ),
                                fix:
                                    "Keep all HTML asset references strictly inside the site root."
                                        .to_string(),
                            });
                        } else {
                            findings.push(AuditFinding {
                                rule: "AUDIT_UNINSPECTED_FILE".to_string(),
                                severity: Severity::Error,
                                file: rel.to_string(),
                                line: Some(line_no),
                                message: format!("Local asset `{trimmed}` is a symlink"),
                                fix: "Replace symlinked HTML assets with regular files inside the site root."
                                    .to_string(),
                            });
                        }
                        continue;
                    }
                    if let Ok(canon_cand) = fs::canonicalize(&candidate) {
                        if !canon_cand.starts_with(canon_root) {
                            findings.push(AuditFinding {
                                rule: "SEC_SYMLINK_ESCAPE".to_string(),
                                severity: Severity::Error,
                                file: rel.to_string(),
                                line: Some(line_no),
                                message: format!(
                                    "Local asset `{trimmed}` resolves outside the site root"
                                ),
                                fix:
                                    "Keep all HTML asset references strictly inside the site root."
                                        .to_string(),
                            });
                            continue;
                        }
                        if lmeta.is_file() {
                            // Queue referenced local scripts/stylesheets even if located under `dist/` or `vendor/`.
                            if let Some(ext) = canon_cand.extension().and_then(|e| e.to_str()) {
                                if matches!(
                                    ext.to_ascii_lowercase().as_str(),
                                    "js" | "mjs" | "cjs" | "ts" | "css"
                                ) {
                                    referenced_assets.push(candidate);
                                }
                            }
                            continue;
                        }
                    }
                }
            } else if fs::symlink_metadata(&candidate)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false)
            {
                referenced_assets.push(candidate);
                continue;
            }

            if has_parent_dir {
                findings.push(AuditFinding {
                    rule: "UX_BROKEN_LOCAL_ASSET".to_string(),
                    severity: Severity::Error,
                    file: rel.to_string(),
                    line: Some(line_no),
                    message: format!("Unsafe or missing parent-traversal asset path `{trimmed}`"),
                    fix: "Reference assets inside the site root without `..` traversal."
                        .to_string(),
                });
            } else {
                findings.push(AuditFinding {
                    rule: "UX_BROKEN_LOCAL_ASSET".to_string(),
                    severity: Severity::Error,
                    file: rel.to_string(),
                    line: Some(line_no),
                    message: format!("Broken local asset reference `{trimmed}`"),
                    fix: format!("Ensure `{bare}` exists relative to the page or site root."),
                });
            }
        }
    }

    // `.vsweb` SHELL_CSP readiness checks (warnings so standard UX audits stay non-breaking,
    // while `--strict` and SARIF surface CSP conflicts before `vibe-slayer website` bundling).
    audit_vsweb_csp_html(rel, &stripped, findings);
}

const INLINE_EVENT_HANDLER_ATTRS: &[&str] = &[
    "onabort",
    "onanimationend",
    "onbeforeunload",
    "onblur",
    "onchange",
    "onclick",
    "oncontextmenu",
    "ondblclick",
    "ondrag",
    "ondragover",
    "ondragstart",
    "ondrop",
    "onended",
    "onerror",
    "onfocus",
    "onhashchange",
    "oninput",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onpause",
    "onplay",
    "onpointerdown",
    "onpointermove",
    "onpointerup",
    "onpopstate",
    "onreset",
    "onresize",
    "onscroll",
    "onselect",
    "onsubmit",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitionend",
    "onunload",
    "onwheel",
];

fn is_external_http_url(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//")
}

fn is_link_subresource_rel(rel_attr: &str) -> bool {
    rel_attr.split_ascii_whitespace().any(|tok| {
        matches!(
            tok.to_ascii_lowercase().as_str(),
            "stylesheet"
                | "preload"
                | "modulepreload"
                | "icon"
                | "shortcut"
                | "apple-touch-icon"
                | "manifest"
                | "prefetch"
                | "mask-icon"
        )
    })
}

fn find_raw_text_span(bytes: &[u8], start: usize, tag_name: &str) -> (usize, usize) {
    let close_pat = format!("</{tag_name}");
    let pat = close_pat.as_bytes();
    let mut j = start;
    while j + pat.len() <= bytes.len() {
        if bytes[j..j + pat.len()].eq_ignore_ascii_case(pat) {
            let after = j + pat.len();
            if after < bytes.len()
                && (bytes[after].is_ascii_whitespace()
                    || bytes[after] == b'>'
                    || bytes[after] == b'/')
            {
                let mut k = after;
                while k < bytes.len() && bytes[k] != b'>' {
                    k += 1;
                }
                return (j, (k + 1).min(bytes.len()));
            }
        }
        j += 1;
    }
    (bytes.len(), bytes.len())
}

fn is_executable_inline_script_type(script_type: &str) -> bool {
    let t = script_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    t.is_empty()
        || matches!(
            t.as_str(),
            "text/javascript"
                | "application/javascript"
                | "module"
                | "text/ecmascript"
                | "application/ecmascript"
                | "application/x-javascript"
                | "text/javascript1.0"
                | "text/javascript1.1"
                | "text/javascript1.2"
                | "text/javascript1.3"
                | "text/javascript1.4"
                | "text/javascript1.5"
        )
}

pub(crate) fn parse_tag_attrs(tag_src: &str, tag_start_line: usize) -> Vec<(usize, String, &str)> {
    let mut attrs = Vec::new();
    let bytes = tag_src.as_bytes();
    let mut i = 1usize; // skip '<'
    let mut line_no = tag_start_line;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            if bytes[i] == b'\n' {
                line_no += 1;
            }
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        let attr_line = line_no;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/')
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = tag_src[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            if bytes[i] == b'\n' {
                line_no += 1;
            }
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' {
                    line_no += 1;
                }
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                let val_start = i + 1;
                let mut k = val_start;
                while k < bytes.len() && bytes[k] != q {
                    if bytes[k] == b'\n' {
                        line_no += 1;
                    }
                    k += 1;
                }
                let val = tag_src.get(val_start..k).unwrap_or("");
                attrs.push((attr_line, name, val));
                i = (k + 1).min(bytes.len());
            } else {
                let val_start = i;
                let mut k = val_start;
                while k < bytes.len() && !bytes[k].is_ascii_whitespace() && bytes[k] != b'>' {
                    k += 1;
                }
                let val_end =
                    if k > val_start && bytes[k - 1] == b'/' && k < bytes.len() && bytes[k] == b'>'
                    {
                        k - 1
                    } else {
                        k
                    };
                let val = tag_src.get(val_start..val_end).unwrap_or("");
                attrs.push((attr_line, name, val));
                i = k;
            }
        } else {
            attrs.push((attr_line, name, ""));
        }
    }
    attrs
}

/// Exact HTML5 §13.2.5 attribute-state check for whether `<tag ...>` ends with an
/// actual self-closing `/>` delimiter (as opposed to an unquoted attribute value like `data-x=x/>`).
pub(crate) fn is_html_tag_self_closing(tag_src: &str) -> bool {
    let bytes = tag_src.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'<' || *bytes.last().unwrap_or(&0) != b'>' {
        return false;
    }
    let end = bytes.len() - 1;
    let mut i = 1usize;
    while i < end && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
        i += 1;
    }
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum State {
        BeforeAttrName,
        AttrName,
        AfterAttrName,
        BeforeAttrVal,
        QuotedVal(u8),
        UnquotedVal,
    }
    let mut state = State::BeforeAttrName;
    while i < end {
        let b = bytes[i];
        match state {
            State::BeforeAttrName => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'/' {
                    if i + 1 == end {
                        return true;
                    }
                    i += 1;
                } else {
                    state = State::AttrName;
                    i += 1;
                }
            }
            State::AttrName => {
                if b.is_ascii_whitespace() {
                    state = State::AfterAttrName;
                } else if b == b'=' {
                    state = State::BeforeAttrVal;
                } else if b == b'/' {
                    if i + 1 == end {
                        return true;
                    }
                    state = State::BeforeAttrName;
                }
                i += 1;
            }
            State::AfterAttrName => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'=' {
                    state = State::BeforeAttrVal;
                    i += 1;
                } else if b == b'/' {
                    if i + 1 == end {
                        return true;
                    }
                    state = State::BeforeAttrName;
                    i += 1;
                } else {
                    state = State::AttrName;
                    i += 1;
                }
            }
            State::BeforeAttrVal => {
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'"' || b == b'\'' {
                    state = State::QuotedVal(b);
                    i += 1;
                } else {
                    state = State::UnquotedVal;
                    i += 1;
                }
            }
            State::QuotedVal(q) => {
                if b == q {
                    state = State::BeforeAttrName;
                }
                i += 1;
            }
            State::UnquotedVal => {
                if b.is_ascii_whitespace() {
                    state = State::BeforeAttrName;
                }
                i += 1;
            }
        }
    }
    false
}

pub(crate) fn is_html_annotation_xml_encoding(raw_attr_val: &str) -> bool {
    let decoded = decode_html_entities_for_url(raw_attr_val);
    decoded.eq_ignore_ascii_case("text/html")
        || decoded.eq_ignore_ascii_case("application/xhtml+xml")
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ForeignRoot {
    Svg,
    Math,
}

const IDX_SVG: usize = 0;
const IDX_MATH: usize = 1;
const IDX_FOREIGN_TPL: usize = 2;
const IDX_FOREIGNOBJECT: usize = 3;
const IDX_DESC: usize = 4;
const IDX_TITLE: usize = 5;
const IDX_MI: usize = 6;
const IDX_MO: usize = 7;
const IDX_MN: usize = 8;
const IDX_MS: usize = 9;
const IDX_MTEXT: usize = 10;
const IDX_ANNOTATION_XML: usize = 11;
const FOREIGN_SLOT_COUNT: usize = 12;

fn foreign_slot_for_name(name: &str) -> Option<usize> {
    match name {
        "svg" => Some(IDX_SVG),
        "math" => Some(IDX_MATH),
        "foreignobject" => Some(IDX_FOREIGNOBJECT),
        "desc" => Some(IDX_DESC),
        "title" => Some(IDX_TITLE),
        "mi" => Some(IDX_MI),
        "mo" => Some(IDX_MO),
        "mn" => Some(IDX_MN),
        "ms" => Some(IDX_MS),
        "mtext" => Some(IDX_MTEXT),
        "annotation-xml" => Some(IDX_ANNOTATION_XML),
        _ => None,
    }
}

fn is_non_pushing_html_tag(name: &str) -> bool {
    // HTML5 void elements + raw-text/RCDATA elements whose closing tag is skipped inline.
    matches!(
        name,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "command"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
            | "script"
            | "style"
            | "textarea"
            | "title"
            | "xmp"
            | "iframe"
            | "noembed"
            | "noframes"
            | "noscript"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeFrame {
    ForeignSvg,
    ForeignMath,
    ForeignTemplate(ForeignRoot),
    Integration(usize),
    Html {
        name: String,
        saved_counts: [usize; FOREIGN_SLOT_COUNT],
    },
}

impl ScopeFrame {
    fn foreign_slot(&self) -> Option<usize> {
        match *self {
            ScopeFrame::ForeignSvg => Some(IDX_SVG),
            ScopeFrame::ForeignMath => Some(IDX_MATH),
            ScopeFrame::ForeignTemplate(_) => Some(IDX_FOREIGN_TPL),
            ScopeFrame::Integration(slot) => Some(slot),
            ScopeFrame::Html { .. } => None,
        }
    }
}

fn is_html_element_scope_barrier(name: &str) -> bool {
    matches!(
        name,
        "applet" | "caption" | "html" | "table" | "td" | "th" | "marquee" | "object"
    )
}

fn is_html_button_scope_barrier(name: &str) -> bool {
    name == "button" || is_html_element_scope_barrier(name)
}

fn is_html_special_non_div_barrier(name: &str) -> bool {
    // WHATWG HTML5 §13.2.4.2 special elements excluding `address`, `div`, and `p`
    matches!(
        name,
        "applet"
            | "area"
            | "article"
            | "aside"
            | "base"
            | "basefont"
            | "bgsound"
            | "blockquote"
            | "body"
            | "br"
            | "button"
            | "caption"
            | "center"
            | "col"
            | "colgroup"
            | "dd"
            | "details"
            | "dir"
            | "dl"
            | "dt"
            | "embed"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "frame"
            | "frameset"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "header"
            | "hgroup"
            | "hr"
            | "html"
            | "iframe"
            | "img"
            | "input"
            | "keygen"
            | "li"
            | "link"
            | "listing"
            | "main"
            | "marquee"
            | "menu"
            | "meta"
            | "nav"
            | "noembed"
            | "noframes"
            | "noscript"
            | "object"
            | "ol"
            | "param"
            | "plaintext"
            | "pre"
            | "script"
            | "search"
            | "section"
            | "select"
            | "source"
            | "style"
            | "summary"
            | "table"
            | "tbody"
            | "td"
            | "template"
            | "textarea"
            | "tfoot"
            | "th"
            | "thead"
            | "title"
            | "tr"
            | "track"
            | "ul"
            | "wbr"
            | "xmp"
    )
}

#[derive(Default)]
struct HtmlSubScope {
    /// Exact frame indices per open HTML tag name (LIFO-ordered, O(1) lookup).
    tag_positions: HashMap<String, Vec<usize>>,
    /// Exact frame indices of WHATWG element-scope barriers (`applet|caption|html|table|td|th|marquee|object`).
    element_barriers: Vec<usize>,
    /// Exact frame indices of WHATWG button-scope barriers (element barriers + `button`).
    button_barriers: Vec<usize>,
    /// Exact frame indices of WHATWG special elements other than `address`, `div`, `p`.
    special_non_div_barriers: Vec<usize>,
    /// Exact frame indices of `table` barriers.
    table_barriers: Vec<usize>,
    /// Exact frame indices of `thead|tbody|tfoot|table` barriers.
    tsec_barriers: Vec<usize>,
    /// Exact frame indices of `tr|table` barriers.
    tr_barriers: Vec<usize>,
}

impl HtmlSubScope {
    fn on_push(&mut self, name: &str, idx: usize) {
        self.tag_positions
            .entry(name.to_string())
            .or_default()
            .push(idx);
        if is_html_element_scope_barrier(name) {
            self.element_barriers.push(idx);
        }
        if is_html_button_scope_barrier(name) {
            self.button_barriers.push(idx);
        }
        if is_html_special_non_div_barrier(name) {
            self.special_non_div_barriers.push(idx);
        }
        if name == "table" {
            self.table_barriers.push(idx);
        }
        if matches!(name, "thead" | "tbody" | "tfoot" | "table") {
            self.tsec_barriers.push(idx);
        }
        if matches!(name, "tr" | "table") {
            self.tr_barriers.push(idx);
        }
    }

    fn on_pop(&mut self, name: &str, idx: usize) {
        if let Some(positions) = self.tag_positions.get_mut(name) {
            if positions.last() == Some(&idx) {
                positions.pop();
            }
            if positions.is_empty() {
                self.tag_positions.remove(name);
            }
        }
        if self.element_barriers.last() == Some(&idx) {
            self.element_barriers.pop();
        }
        if self.button_barriers.last() == Some(&idx) {
            self.button_barriers.pop();
        }
        if self.special_non_div_barriers.last() == Some(&idx) {
            self.special_non_div_barriers.pop();
        }
        if self.table_barriers.last() == Some(&idx) {
            self.table_barriers.pop();
        }
        if self.tsec_barriers.last() == Some(&idx) {
            self.tsec_barriers.pop();
        }
        if self.tr_barriers.last() == Some(&idx) {
            self.tr_barriers.pop();
        }
    }

    fn last_pos(&self, name: &str) -> Option<usize> {
        self.tag_positions.get(name).and_then(|v| v.last()).copied()
    }

    fn latest_target_pos(&self, targets: &[&str]) -> Option<usize> {
        targets.iter().filter_map(|t| self.last_pos(t)).max()
    }
}

#[derive(Default)]
struct TemplateLayer {
    frames: Vec<ScopeFrame>,
    /// Active foreign & integration frame counts above the nearest `ScopeFrame::Html` (O(1) queries).
    counts: [usize; FOREIGN_SLOT_COUNT],
    /// Per-integration-point HTML child position indexes (guarantees O(1) scope checks & O(N) total runtime).
    html_scopes: Vec<HtmlSubScope>,
}

impl TemplateLayer {
    fn in_foreign(&self) -> bool {
        matches!(
            self.frames.last(),
            Some(ScopeFrame::ForeignSvg | ScopeFrame::ForeignMath | ScopeFrame::ForeignTemplate(_))
        )
    }

    fn current_foreign_root(&self) -> Option<ForeignRoot> {
        match self.frames.last()? {
            ScopeFrame::ForeignSvg | ScopeFrame::ForeignTemplate(ForeignRoot::Svg) => {
                Some(ForeignRoot::Svg)
            }
            ScopeFrame::ForeignMath | ScopeFrame::ForeignTemplate(ForeignRoot::Math) => {
                Some(ForeignRoot::Math)
            }
            ScopeFrame::Integration(_) | ScopeFrame::Html { .. } => None,
        }
    }

    fn push_frame(&mut self, frame: ScopeFrame) {
        let idx = self.frames.len();
        match &frame {
            ScopeFrame::ForeignSvg => self.counts[IDX_SVG] += 1,
            ScopeFrame::ForeignMath => self.counts[IDX_MATH] += 1,
            ScopeFrame::ForeignTemplate(_) => self.counts[IDX_FOREIGN_TPL] += 1,
            ScopeFrame::Integration(slot) => {
                self.counts[*slot] += 1;
                self.html_scopes.push(HtmlSubScope::default());
            }
            ScopeFrame::Html { name, .. } => {
                if let Some(sub) = self.html_scopes.last_mut() {
                    sub.on_push(name, idx);
                }
                self.counts = [0; FOREIGN_SLOT_COUNT];
            }
        }
        self.frames.push(frame);
    }

    fn push_html_child(&mut self, name: &str) {
        let saved_counts = self.counts;
        self.push_frame(ScopeFrame::Html {
            name: name.to_string(),
            saved_counts,
        });
    }

    fn pop_frame(&mut self) -> Option<ScopeFrame> {
        let frame = self.frames.pop()?;
        let idx = self.frames.len();
        match &frame {
            ScopeFrame::ForeignSvg => self.counts[IDX_SVG] = self.counts[IDX_SVG].saturating_sub(1),
            ScopeFrame::ForeignMath => {
                self.counts[IDX_MATH] = self.counts[IDX_MATH].saturating_sub(1);
            }
            ScopeFrame::ForeignTemplate(_) => {
                self.counts[IDX_FOREIGN_TPL] = self.counts[IDX_FOREIGN_TPL].saturating_sub(1);
            }
            ScopeFrame::Integration(slot) => {
                self.counts[*slot] = self.counts[*slot].saturating_sub(1);
                self.html_scopes.pop();
            }
            ScopeFrame::Html { name, saved_counts } => {
                if let Some(sub) = self.html_scopes.last_mut() {
                    sub.on_pop(name, idx);
                }
                self.counts = *saved_counts;
            }
        }
        Some(frame)
    }

    fn unwind_trailing_foreign(&mut self) {
        while self.in_foreign() {
            self.pop_frame();
        }
    }

    fn pop_html_to_index(&mut self, target_idx: usize) {
        while self.frames.len() > target_idx {
            if !matches!(self.frames.last(), Some(ScopeFrame::Html { .. })) {
                break;
            }
            self.pop_frame();
        }
    }

    /// WHATWG HTML5 §13.2.6.4.7 O(1)-checked implicit end-tag rules before opening a new HTML child.
    fn close_implicit_html_before(&mut self, tag_name: &str) {
        if self.html_scopes.is_empty() {
            return;
        }
        // 1. Block tags closing an open `<p>` in button scope (exact O(1) index comparison).
        if matches!(
            tag_name,
            "address"
                | "article"
                | "aside"
                | "blockquote"
                | "details"
                | "dialog"
                | "dir"
                | "div"
                | "dl"
                | "fieldset"
                | "figcaption"
                | "figure"
                | "footer"
                | "form"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "header"
                | "hgroup"
                | "hr"
                | "main"
                | "menu"
                | "nav"
                | "ol"
                | "p"
                | "pre"
                | "search"
                | "section"
                | "table"
                | "ul"
        ) {
            let p_target = self.html_scopes.last().and_then(|sub| {
                let p_pos = sub.last_pos("p")?;
                let barrier = sub.button_barriers.last().copied();
                barrier.map_or(Some(p_pos), |b| (p_pos > b).then_some(p_pos))
            });
            if let Some(idx) = p_target {
                self.pop_html_to_index(idx);
            }
        }
        // 2. Context-specific HTML5 implicit end-tag transitions (all O(1)-checked).
        match tag_name {
            "li" => {
                // WHATWG §13.2.6.4.7: close `li` unless a special element (other than address/div/p) intervenes.
                // `li` itself is in `special_non_div_barriers`, so `li_pos >= barrier` iff no special element sits above it.
                let target = self.html_scopes.last().and_then(|sub| {
                    let pos = sub.last_pos("li")?;
                    let barrier = sub.special_non_div_barriers.last().copied();
                    barrier.map_or(Some(pos), |b| (pos >= b).then_some(pos))
                });
                if let Some(idx) = target {
                    self.pop_html_to_index(idx);
                }
            }
            "dd" | "dt" => {
                // WHATWG §13.2.6.4.7: close `dd`/`dt` unless a special element (other than address/div/p) intervenes.
                let target = self.html_scopes.last().and_then(|sub| {
                    let pos = sub.latest_target_pos(&["dd", "dt"])?;
                    let barrier = sub.special_non_div_barriers.last().copied();
                    barrier.map_or(Some(pos), |b| (pos >= b).then_some(pos))
                });
                if let Some(idx) = target {
                    self.pop_html_to_index(idx);
                }
            }
            "option" => {
                // WHATWG §13.2.6.4.7 / §13.2.6.4.16: pop current node ONLY if it is `<option>`.
                if matches!(
                    self.frames.last(),
                    Some(ScopeFrame::Html { name, .. }) if name == "option"
                ) {
                    self.pop_frame();
                }
            }
            "optgroup" => {
                // WHATWG §13.2.6.4.7 ("in body"): pop current `<option>` only.
                // WHATWG §13.2.6.4.16 ("in select"): also pop current `<optgroup>` when inside `<select>`.
                if matches!(
                    self.frames.last(),
                    Some(ScopeFrame::Html { name, .. }) if name == "option"
                ) {
                    self.pop_frame();
                }
                let in_select = self.html_scopes.last().is_some_and(|sub| {
                    sub.last_pos("select").is_some_and(|s_pos| {
                        sub.element_barriers
                            .last()
                            .copied()
                            .is_none_or(|b| s_pos > b)
                    })
                });
                if in_select
                    && matches!(
                        self.frames.last(),
                        Some(ScopeFrame::Html { name, .. }) if name == "optgroup"
                    )
                {
                    self.pop_frame();
                }
            }
            "rp" | "rt" => {
                // WHATWG §13.2.6.4.7: generate implied end tags (except `rtc`) ONLY when `ruby` is in element scope.
                let ruby_in_scope = self.html_scopes.last().is_some_and(|sub| {
                    sub.last_pos("ruby").is_some_and(|r_pos| {
                        sub.element_barriers
                            .last()
                            .copied()
                            .is_none_or(|b| r_pos > b)
                    })
                });
                if ruby_in_scope {
                    while matches!(
                        self.frames.last(),
                        Some(ScopeFrame::Html { name, .. })
                            if matches!(
                                name.as_str(),
                                "dd" | "dt"
                                    | "li"
                                    | "optgroup"
                                    | "option"
                                    | "p"
                                    | "rb"
                                    | "rp"
                                    | "rt"
                            )
                    ) {
                        self.pop_frame();
                    }
                }
            }
            "thead" | "tbody" | "tfoot" => {
                let target = self.html_scopes.last().and_then(|sub| {
                    let tbl = sub.table_barriers.last().copied()?;
                    let pos =
                        sub.latest_target_pos(&["thead", "tbody", "tfoot", "tr", "td", "th"])?;
                    (pos > tbl).then_some(pos)
                });
                if let Some(idx) = target {
                    self.pop_html_to_index(idx);
                }
            }
            "tr" => {
                let target = self.html_scopes.last().and_then(|sub| {
                    let b = sub.tsec_barriers.last().copied()?;
                    let pos = sub.latest_target_pos(&["tr", "td", "th"])?;
                    (pos > b).then_some(pos)
                });
                if let Some(idx) = target {
                    self.pop_html_to_index(idx);
                }
            }
            "td" | "th" => {
                let target = self.html_scopes.last().and_then(|sub| {
                    let b = sub.tr_barriers.last().copied()?;
                    let pos = sub.latest_target_pos(&["td", "th"])?;
                    (pos > b).then_some(pos)
                });
                if let Some(idx) = target {
                    self.pop_html_to_index(idx);
                }
            }
            _ => {}
        }
    }

    fn pop_foreign_to_slot(&mut self, target_slot: usize) {
        if self.counts[target_slot] == 0 {
            return;
        }
        while let Some(top) = self.frames.last() {
            let Some(slot) = top.foreign_slot() else {
                break;
            };
            self.pop_frame();
            if slot == target_slot {
                break;
            }
        }
    }
}

/// Shared O(N)-guaranteed HTML5 namespace, integration-point, and `<template>` scope tracker (WHATWG §13.2.6.5).
pub(crate) struct HtmlScopeStack {
    /// Bottom layer (`layers[0]`) is document scope; each open HTML `<template>` pushes a layer.
    layers: Vec<TemplateLayer>,
}

impl Default for HtmlScopeStack {
    fn default() -> Self {
        Self {
            layers: vec![TemplateLayer::default()],
        }
    }
}

impl HtmlScopeStack {
    pub(crate) fn in_foreign(&self) -> bool {
        self.layers.last().is_some_and(TemplateLayer::in_foreign)
    }

    pub(crate) fn in_template(&self) -> bool {
        self.layers.len() > 1
    }

    pub(crate) fn push_template(&mut self) {
        self.layers.push(TemplateLayer::default());
    }

    pub(crate) fn on_open_tag(
        &mut self,
        tag_name: &str,
        is_self_closing: bool,
        is_font_breakout: bool,
        annotation_xml_is_html: bool,
    ) {
        let Some(layer) = self.layers.last_mut() else {
            return;
        };
        if layer.in_foreign() {
            // HTML5 §13.2.6.5 foreign-content breakout tags unwind back to HTML namespace,
            // then reprocess the start tag in HTML mode.
            let is_breakout = (tag_name == "font" && is_font_breakout)
                || matches!(
                    tag_name,
                    "b" | "big"
                        | "blockquote"
                        | "body"
                        | "br"
                        | "center"
                        | "code"
                        | "dd"
                        | "div"
                        | "dl"
                        | "dt"
                        | "em"
                        | "embed"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "head"
                        | "hr"
                        | "i"
                        | "img"
                        | "li"
                        | "listing"
                        | "menu"
                        | "meta"
                        | "nobr"
                        | "ol"
                        | "p"
                        | "pre"
                        | "ruby"
                        | "s"
                        | "small"
                        | "span"
                        | "strong"
                        | "strike"
                        | "sub"
                        | "sup"
                        | "table"
                        | "tt"
                        | "u"
                        | "ul"
                        | "var"
                );
            if is_breakout {
                layer.unwind_trailing_foreign();
                // Fall through to HTML open-tag handling below.
            } else {
                if is_self_closing {
                    return;
                }
                let root = layer.current_foreign_root();
                match tag_name {
                    "svg" => layer.push_frame(ScopeFrame::ForeignSvg),
                    "math" => layer.push_frame(ScopeFrame::ForeignMath),
                    "template" => {
                        if let Some(r) = root {
                            layer.push_frame(ScopeFrame::ForeignTemplate(r));
                        }
                    }
                    "foreignobject" if root == Some(ForeignRoot::Svg) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_FOREIGNOBJECT));
                    }
                    "desc" if root == Some(ForeignRoot::Svg) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_DESC));
                    }
                    "title" if root == Some(ForeignRoot::Svg) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_TITLE));
                    }
                    "mi" if root == Some(ForeignRoot::Math) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_MI));
                    }
                    "mo" if root == Some(ForeignRoot::Math) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_MO));
                    }
                    "mn" if root == Some(ForeignRoot::Math) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_MN));
                    }
                    "ms" if root == Some(ForeignRoot::Math) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_MS));
                    }
                    "mtext" if root == Some(ForeignRoot::Math) => {
                        layer.push_frame(ScopeFrame::Integration(IDX_MTEXT));
                    }
                    "annotation-xml"
                        if root == Some(ForeignRoot::Math) && annotation_xml_is_html =>
                    {
                        layer.push_frame(ScopeFrame::Integration(IDX_ANNOTATION_XML));
                    }
                    _ => {}
                }
                return;
            }
        }
        // HTML namespace (including inside HTML / MathML text integration points)
        match tag_name {
            "template" => self.layers.push(TemplateLayer::default()),
            "svg" => {
                if !is_self_closing {
                    if let Some(layer) = self.layers.last_mut() {
                        layer.push_frame(ScopeFrame::ForeignSvg);
                    }
                }
            }
            "math" => {
                if !is_self_closing {
                    if let Some(layer) = self.layers.last_mut() {
                        layer.push_frame(ScopeFrame::ForeignMath);
                    }
                }
            }
            _ => {
                if let Some(layer) = self.layers.last_mut() {
                    if !layer.html_scopes.is_empty() {
                        // Inside a MathML text integration point, `mglyph`/`malignmark` remain MathML foreign tags.
                        let in_mathml_text_ip = matches!(
                            layer.frames.last(),
                            Some(ScopeFrame::Integration(
                                IDX_MI | IDX_MO | IDX_MN | IDX_MS | IDX_MTEXT
                            ))
                        );
                        if !(in_mathml_text_ip && matches!(tag_name, "mglyph" | "malignmark")) {
                            layer.close_implicit_html_before(tag_name);
                            if !is_non_pushing_html_tag(tag_name) {
                                layer.push_html_child(tag_name);
                            }
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn on_close_tag(&mut self, close_name: &str) {
        let Some(layer) = self.layers.last_mut() else {
            return;
        };
        if layer.in_foreign() {
            // HTML5 §13.2.6.5 foreign-content end-tag breakouts (`</p>` and `</br>`).
            if matches!(close_name, "p" | "br") {
                layer.unwind_trailing_foreign();
                return;
            }
            if close_name == "template" {
                if layer.counts[IDX_FOREIGN_TPL] > 0 {
                    layer.pop_foreign_to_slot(IDX_FOREIGN_TPL);
                } else if self.layers.len() > 1 {
                    self.layers.pop();
                }
                return;
            }
            if let Some(slot) = foreign_slot_for_name(close_name) {
                layer.pop_foreign_to_slot(slot);
            }
            return;
        }
        if close_name == "template" {
            if self.layers.len() > 1 {
                self.layers.pop();
            }
            return;
        }
        match layer.frames.last() {
            Some(ScopeFrame::Integration(_)) => {
                // Current node IS an SVG/MathML integration element (no intervening HTML child):
                // WHATWG §13.2.6 dispatches end tags in foreign-content mode.
                if let Some(slot) = foreign_slot_for_name(close_name) {
                    layer.pop_foreign_to_slot(slot);
                }
            }
            Some(ScopeFrame::Html { .. }) => {
                // Inside an HTML child element within an integration point:
                // only matching open HTML children inside this integration scope may pop (O(1) check).
                let target_idx = layer
                    .html_scopes
                    .last()
                    .and_then(|sub| sub.last_pos(close_name));
                if let Some(idx) = target_idx {
                    layer.pop_html_to_index(idx);
                }
            }
            _ => {}
        }
    }
}

fn audit_vsweb_csp_html(rel: &str, stripped_html: &str, findings: &mut Vec<AuditFinding>) {
    let bytes = stripped_html.as_bytes();
    let mut i = 0usize;
    let mut line_no = 1usize;
    let mut scope = HtmlScopeStack::default();

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'<' {
            // Foreign-content CDATA section (`<![CDATA[...]]>`) is literal text, never tags.
            if scope.in_foreign() && stripped_html[i..].starts_with("<![CDATA[") {
                let end = stripped_html[i + 9..]
                    .find("]]>")
                    .map(|p| i + 9 + p + 3)
                    .unwrap_or(bytes.len());
                line_no += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
                i = end;
                continue;
            }
            let next_b = bytes.get(i + 1).copied();
            let is_open_tag = next_b.is_some_and(|b| b.is_ascii_alphabetic());
            let is_close_tag =
                next_b == Some(b'/') && bytes.get(i + 2).is_some_and(|b| b.is_ascii_alphabetic());
            if !is_open_tag && !is_close_tag {
                // Skip markup declarations / bogus comments (`<!...`, `<?...`, `</<non-alpha>...`)
                // through the next `>` so embedded tag text cannot desync template scope.
                if matches!(next_b, Some(b'!') | Some(b'?') | Some(b'/')) {
                    let end = bytes[i + 2..]
                        .iter()
                        .position(|&b| b == b'>')
                        .map(|p| i + 2 + p + 1)
                        .unwrap_or(bytes.len());
                    line_no += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
                    i = end;
                } else {
                    i += 1;
                }
                continue;
            }
        }
        if bytes[i] == b'<'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'/'
            && bytes[i + 2].is_ascii_alphabetic()
        {
            let mut j = i + 2;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            let close_name = stripped_html[i + 2..j].to_ascii_lowercase();
            scope.on_close_tag(&close_name);
            while j < bytes.len() {
                if bytes[j] == b'\n' {
                    line_no += 1;
                }
                if bytes[j] == b'>' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let tag_start = i;
            let tag_line = line_no;
            let mut j = i + 1;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            let tag_name = stripped_html[i + 1..j].to_ascii_lowercase();
            let mut q: Option<u8> = None;
            while j < bytes.len() {
                if bytes[j] == b'\n' {
                    line_no += 1;
                }
                if let Some(quote) = q {
                    if bytes[j] == quote {
                        q = None;
                    }
                } else if bytes[j] == b'"' || bytes[j] == b'\'' {
                    q = Some(bytes[j]);
                } else if bytes[j] == b'>' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            let tag_src = &stripped_html[tag_start..j];
            let is_self_closing = is_html_tag_self_closing(tag_src);
            let attrs = parse_tag_attrs(tag_src, tag_line);
            let link_rel = if tag_name == "link" {
                attrs
                    .iter()
                    .find(|(_, n, _)| n == "rel")
                    .map(|(_, _, v)| *v)
                    .unwrap_or("")
            } else {
                ""
            };

            if matches!(tag_name.as_str(), "object" | "embed") {
                findings.push(AuditFinding {
                    rule: "VSWEB_CSP_EXTERNAL_SUBRESOURCE".to_string(),
                    severity: Severity::Warning,
                    file: rel.to_string(),
                    line: Some(tag_line),
                    message: format!(
                        "<{tag_name}> element is blocked by `.vsweb` SHELL_CSP (`object-src 'none'`)"
                    ),
                    fix: "Replace <object>/<embed> with native HTML5 media/canvas or self-hosted JS components."
                        .to_string(),
                });
            }

            for (attr_line, name, val) in &attrs {
                let decoded_val = decode_html_entities_for_url(val);
                if INLINE_EVENT_HANDLER_ATTRS.contains(&name.as_str()) {
                    findings.push(AuditFinding {
                        rule: "VSWEB_CSP_INLINE_EVENT_HANDLER".to_string(),
                        severity: Severity::Warning,
                        file: rel.to_string(),
                        line: Some(*attr_line),
                        message: format!(
                            "Inline event handler `{name}=` is blocked by `.vsweb` SHELL_CSP (`script-src 'self' blob:`)"
                        ),
                        fix: "Attach listeners via `addEventListener(...)` in bundled JS instead of inline `on*=` HTML attributes."
                            .to_string(),
                    });
                } else if matches!(name.as_str(), "href" | "src" | "action")
                    && decoded_val
                        .trim()
                        .to_ascii_lowercase()
                        .starts_with("javascript:")
                {
                    findings.push(AuditFinding {
                        rule: "VSWEB_CSP_INLINE_EVENT_HANDLER".to_string(),
                        severity: Severity::Warning,
                        file: rel.to_string(),
                        line: Some(*attr_line),
                        message: format!(
                            "`{name}=\"javascript:...\"` URL is blocked by `.vsweb` SHELL_CSP (`script-src 'self' blob:`)"
                        ),
                        fix: "Replace `javascript:` URLs with a `<button>` and `addEventListener('click', ...)`."
                            .to_string(),
                    });
                }

                let is_subresource_attr = match tag_name.as_str() {
                    "script" | "img" | "iframe" | "video" | "audio" | "source" | "embed" => {
                        name == "src"
                    }
                    "object" => name == "data",
                    "link" => name == "href" && is_link_subresource_rel(link_rel),
                    _ => false,
                };
                if is_subresource_attr && is_external_http_url(&decoded_val) {
                    findings.push(AuditFinding {
                        rule: "VSWEB_CSP_EXTERNAL_SUBRESOURCE".to_string(),
                        severity: Severity::Warning,
                        file: rel.to_string(),
                        line: Some(*attr_line),
                        message: format!(
                            "External subresource `<{tag_name} {name}=\"{}\">` is blocked by `.vsweb` SHELL_CSP (`default-src 'self'`)",
                            sanitize_url_for_finding(&decoded_val)
                        ),
                        fix: "Vendor/self-host the asset inside your site directory before bundling with `vibe-slayer website`."
                            .to_string(),
                    });
                }
            }

            let was_in_foreign = scope.in_foreign();
            let is_font_breakout = tag_name == "font"
                && attrs
                    .iter()
                    .any(|(_, n, _)| matches!(n.as_str(), "color" | "face" | "size"));
            let annotation_xml_is_html = tag_name == "annotation-xml"
                && attrs
                    .iter()
                    .find(|(_, n, _)| n == "encoding")
                    .is_some_and(|(_, _, v)| is_html_annotation_xml_encoding(v));
            scope.on_open_tag(
                &tag_name,
                is_self_closing,
                is_font_breakout,
                annotation_xml_is_html,
            );

            if matches!(tag_name.as_str(), "script" | "style")
                && !(was_in_foreign && is_self_closing)
            {
                let (body_end, end) = find_raw_text_span(bytes, j, &tag_name);
                if tag_name == "script" && !scope.in_template() {
                    let has_src = attrs.iter().any(|(_, n, _)| n == "src");
                    let script_type = attrs
                        .iter()
                        .find(|(_, n, _)| n == "type")
                        .map(|(_, _, v)| *v)
                        .unwrap_or("");
                    if !has_src && is_executable_inline_script_type(script_type) {
                        let body_src = &stripped_html[j..body_end];
                        if !body_src.trim().is_empty() {
                            audit_vsweb_csp_js_at(rel, body_src, line_no, findings);
                        }
                    }
                }
                line_no += bytes[j..end].iter().filter(|&&b| b == b'\n').count();
                i = end;
            } else if !was_in_foreign
                && matches!(
                    tag_name.as_str(),
                    "textarea" | "title" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript"
                )
            {
                // HTML5 RCDATA / raw-text elements treat inner `<template>` literally.
                let (_body_end, end) = find_raw_text_span(bytes, j, &tag_name);
                line_no += bytes[j..end].iter().filter(|&&b| b == b'\n').count();
                i = end;
            } else {
                i = j;
            }
            continue;
        }
        i += 1;
    }
}

fn decode_html_entities_for_url(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let win_end = (i + 1 + 13).min(bytes.len());
            if let Some(semi_rel) = bytes[i + 1..win_end].iter().position(|&b| b == b';') {
                if semi_rel > 0 && semi_rel <= 12 {
                    let ent = &raw[i + 1..i + 1 + semi_rel];
                    let decoded = if let Some(hex_s) =
                        ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex_s, 16).ok().and_then(char::from_u32)
                    } else if let Some(dec_s) = ent.strip_prefix('#') {
                        dec_s.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        // HTML5 named character references are case-sensitive (`&AMP;` is the only uppercase alias here).
                        match ent {
                            "amp" | "AMP" => Some('&'),
                            "commat" => Some('@'),
                            "colon" => Some(':'),
                            "sol" => Some('/'),
                            "plus" => Some('+'),
                            "num" => Some('#'),
                            "quest" => Some('?'),
                            _ => None,
                        }
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i += 1 + semi_rel + 1;
                        continue;
                    }
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_authority(prefix: &str, rest: &str) -> String {
    let auth_end = rest.find('/').unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    let path_tail = &rest[auth_end..];
    if let Some(at_pos) = auth.rfind('@') {
        return format!("{prefix}***@{}", &rest[at_pos + 1..]);
    }
    // Fail closed if authority still contains percent-encoded `@` (%40), residual `&`, `\`, or `:` with non-port text
    let auth_lower = auth.to_ascii_lowercase();
    if auth_lower.contains("%40") || auth.contains('&') || auth.contains('\\') {
        return format!("{prefix}<redacted-authority>{path_tail}");
    }
    if let Some((left, right)) = auth.rsplit_once(':') {
        let is_port = !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit());
        if !is_port && !left.starts_with('[') {
            return format!("{prefix}<redacted-authority>{path_tail}");
        }
    }
    format!("{prefix}{rest}")
}

/// Strip userinfo (`user:pass@`), `?query`, `#fragment`, and control characters from a URL
/// before embedding it in audit findings / SARIF reports (prevents credential/token leakage).
fn sanitize_url_for_finding(raw: &str) -> String {
    let trimmed = raw.trim();
    let base_end = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let without_qf = &trimmed[..base_end];
    let redacted = if let Some(scheme_pos) = without_qf.find("://") {
        let prefix = format!("{}://", &without_qf[..scheme_pos]);
        redact_authority(&prefix, &without_qf[scheme_pos + 3..])
    } else if let Some(after_slashes) = without_qf.strip_prefix("//") {
        redact_authority("//", after_slashes)
    } else {
        without_qf.to_string()
    };
    let clean: String = redacted.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > 120 {
        let mut t: String = clean.chars().take(117).collect();
        t.push_str("...");
        t
    } else {
        clean
    }
}

fn is_js_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn read_js_string_literal(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if start >= bytes.len() || !matches!(bytes[start], b'"' | b'\'' | b'`') {
        return None;
    }
    let q = bytes[start];
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap_or('\0');
        if ch == '\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            if esc == b'x' && i + 3 < bytes.len() {
                if let Some(hex_s) = src.get(i + 2..i + 4) {
                    if let Ok(v) = u8::from_str_radix(hex_s, 16) {
                        out.push(v as char);
                        i += 4;
                        continue;
                    }
                }
            } else if esc == b'u' && i + 2 < bytes.len() {
                if bytes[i + 2] == b'{' {
                    if let Some(close_rel) = src[i + 3..].find('}') {
                        let hex_s = &src[i + 3..i + 3 + close_rel];
                        if let Some(c) =
                            u32::from_str_radix(hex_s, 16).ok().and_then(char::from_u32)
                        {
                            out.push(c);
                            i += 3 + close_rel + 1;
                            continue;
                        }
                    }
                } else if i + 5 < bytes.len() {
                    if let Some(hex_s) = src.get(i + 2..i + 6) {
                        if let Some(c) =
                            u32::from_str_radix(hex_s, 16).ok().and_then(char::from_u32)
                        {
                            out.push(c);
                            i += 6;
                            continue;
                        }
                    }
                }
            }
            let next_ch = src[i + 1..].chars().next().unwrap_or('\0');
            out.push(next_ch);
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if bytes[i] == q {
            return Some((out, i + 1));
        }
        if q != b'`' && bytes[i] == b'\n' {
            return None;
        }
        if q == b'`' && bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            // Stop at template interpolation so caller only treats literal prefix as URL
            return Some((out, i));
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Skip a template-literal text segment starting immediately after `` ` `` or `}`.
/// Returns `(new_index, entered_interpolation, newlines_counted)`.
fn skip_template_text(src: &str, mut i: usize) -> (usize, bool, usize) {
    let bytes = src.as_bytes();
    let mut nl = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next_ch = src[i + 1..].chars().next().unwrap_or('\0');
            if next_ch == '\n' {
                nl += 1;
            }
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if b == b'\n' {
            nl += 1;
            i += 1;
            continue;
        }
        if b == b'`' {
            return (i + 1, false, nl);
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            return (i + 2, true, nl);
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }
    (bytes.len(), false, nl)
}

fn audit_vsweb_csp_js(rel: &str, content: &str, findings: &mut Vec<AuditFinding>) {
    audit_vsweb_csp_js_at(rel, content, 1, findings);
}

fn audit_vsweb_csp_js_at(
    rel: &str,
    content: &str,
    start_line: usize,
    findings: &mut Vec<AuditFinding>,
) {
    if is_test_or_audit_file(rel) {
        return;
    }
    let stripped = strip_js_comments(content);
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    let mut line_no = start_line;
    let mut prev_sig: Option<u8> = None;
    let mut prev_word = String::new();
    let mut paren_ctrl_stack: Vec<bool> = Vec::new();
    let mut tmpl_brace_stack: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'`' {
            let (next_i, entered_interp, nl) = skip_template_text(&stripped, i + 1);
            line_no += nl;
            i = next_i;
            prev_word.clear();
            if entered_interp {
                tmpl_brace_stack.push(0);
                prev_sig = Some(b'{');
            } else {
                prev_sig = Some(b'`');
            }
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            if let Some((_, next_i)) = read_js_string_literal(&stripped, i) {
                line_no += bytes[i..next_i].iter().filter(|&&c| c == b'\n').count();
                i = next_i;
            } else {
                i += 1;
            }
            prev_word.clear();
            prev_sig = Some(b);
            continue;
        }
        if b == b'{' {
            if let Some(top) = tmpl_brace_stack.last_mut() {
                *top += 1;
            }
            prev_word.clear();
            prev_sig = Some(b'{');
            i += 1;
            continue;
        }
        if b == b'}' {
            if let Some(&depth) = tmpl_brace_stack.last() {
                if depth == 0 {
                    tmpl_brace_stack.pop();
                    let (next_i, entered_interp, nl) = skip_template_text(&stripped, i + 1);
                    line_no += nl;
                    i = next_i;
                    prev_word.clear();
                    if entered_interp {
                        tmpl_brace_stack.push(0);
                        prev_sig = Some(b'{');
                    } else {
                        prev_sig = Some(b'`');
                    }
                    continue;
                } else if let Some(top) = tmpl_brace_stack.last_mut() {
                    *top -= 1;
                }
            }
            prev_word.clear();
            prev_sig = Some(b'}');
            i += 1;
            continue;
        }
        if b == b'(' {
            paren_ctrl_stack.push(matches!(
                prev_word.as_str(),
                "if" | "for" | "while" | "with"
            ));
            prev_word.clear();
            prev_sig = Some(b'(');
            i += 1;
            continue;
        }
        if b == b')' {
            let was_ctrl = paren_ctrl_stack.pop().unwrap_or(false);
            prev_word.clear();
            prev_sig = Some(if was_ctrl { b';' } else { b')' });
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            // Skip line comments preserved inside template `${...}` interpolations
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = stripped[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            // Skip block comments preserved inside template `${...}` interpolations
            i += 2;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    line_no += 1;
                }
                let ch = stripped[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'/' && is_regex_prev_state(prev_sig, &prev_word) {
            i += 1;
            let mut in_class = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let next_ch = stripped[i + 1..].chars().next().unwrap_or('\0');
                    if next_ch == '\n' {
                        line_no += 1;
                    }
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if bytes[i] == b'[' {
                    in_class = true;
                } else if bytes[i] == b']' {
                    in_class = false;
                } else if bytes[i] == b'\n' {
                    line_no += 1;
                    i += 1;
                    break;
                } else if bytes[i] == b'/' && !in_class {
                    i += 1;
                    break;
                }
                let ch = stripped[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
            prev_word.clear();
            prev_sig = Some(b')');
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let word_start = i;
            let word_line = line_no;
            while i < bytes.len() && is_js_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &stripped[word_start..i];
            let preceded_by_dot = prev_sig == Some(b'.');

            let mut k = i;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }

            if !preceded_by_dot
                && prev_word != "function"
                && word == "eval"
                && k < bytes.len()
                && bytes[k] == b'('
            {
                findings.push(AuditFinding {
                    rule: "VSWEB_CSP_DYNAMIC_EVAL".to_string(),
                    severity: Severity::Warning,
                    file: rel.to_string(),
                    line: Some(word_line),
                    message: "`eval(...)` is blocked by `.vsweb` SHELL_CSP (no `'unsafe-eval'`)"
                        .to_string(),
                    fix:
                        "Remove dynamic `eval()` calls; use static JS modules or `JSON.parse(...)`."
                            .to_string(),
                });
            } else if prev_word == "new"
                && word == "Function"
                && k < bytes.len()
                && bytes[k] == b'('
            {
                findings.push(AuditFinding {
                    rule: "VSWEB_CSP_DYNAMIC_EVAL".to_string(),
                    severity: Severity::Warning,
                    file: rel.to_string(),
                    line: Some(word_line),
                    message:
                        "`new Function(...)` is blocked by `.vsweb` SHELL_CSP (no `'unsafe-eval'`)"
                            .to_string(),
                    fix: "Replace dynamic `new Function(...)` construction with static bundled functions."
                        .to_string(),
                });
            } else if !preceded_by_dot
                && word == "WebAssembly"
                && k < bytes.len()
                && bytes[k] == b'.'
            {
                let mut m = k + 1;
                while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                    m += 1;
                }
                let m_start = m;
                while m < bytes.len() && is_js_ident_byte(bytes[m]) {
                    m += 1;
                }
                let method = &stripped[m_start..m];
                let mut call_k = m;
                while call_k < bytes.len() && bytes[call_k].is_ascii_whitespace() {
                    call_k += 1;
                }
                if matches!(
                    method,
                    "instantiate" | "instantiateStreaming" | "compile" | "compileStreaming"
                ) && call_k < bytes.len()
                    && bytes[call_k] == b'('
                {
                    findings.push(AuditFinding {
                        rule: "VSWEB_CSP_DYNAMIC_EVAL".to_string(),
                        severity: Severity::Warning,
                        file: rel.to_string(),
                        line: Some(word_line),
                        message: format!(
                            "`WebAssembly.{method}(...)` is blocked by `.vsweb` SHELL_CSP (no `'wasm-unsafe-eval'`)"
                        ),
                        fix: "`.vsweb` SHELL_CSP omits `'wasm-unsafe-eval'`; move proprietary compute server-side or host WebAssembly outside the sealed `.vsweb` shell."
                            .to_string(),
                    });
                }
            } else if matches!(word, "fetch" | "WebSocket" | "EventSource")
                && (!preceded_by_dot || word == "fetch")
                && k < bytes.len()
                && bytes[k] == b'('
            {
                let mut arg_pos = k + 1;
                while arg_pos < bytes.len() && bytes[arg_pos].is_ascii_whitespace() {
                    arg_pos += 1;
                }
                if let Some((url_lit, _)) = read_js_string_literal(&stripped, arg_pos) {
                    let lower_url = url_lit.trim().to_ascii_lowercase();
                    if lower_url.starts_with("http://")
                        || lower_url.starts_with("https://")
                        || lower_url.starts_with("ws://")
                        || lower_url.starts_with("wss://")
                        || lower_url.starts_with("//")
                    {
                        findings.push(AuditFinding {
                            rule: "VSWEB_CSP_EXTERNAL_CONNECT".to_string(),
                            severity: Severity::Warning,
                            file: rel.to_string(),
                            line: Some(word_line),
                            message: format!(
                                "External `{word}(\"{}\")` call is blocked by `.vsweb` SHELL_CSP (`connect-src 'self'`)",
                                sanitize_url_for_finding(&url_lit)
                            ),
                            fix: "Route external API/WebSocket calls through a same-origin backend proxy (`/api/...`) so `connect-src 'self'` holds."
                                .to_string(),
                        });
                    }
                }
            }

            prev_word.clear();
            prev_word.push_str(word);
            prev_sig = Some(bytes[i - 1]);
            continue;
        }

        let ch = stripped[i..].chars().next().unwrap_or('\0');
        prev_word.clear();
        prev_sig = Some(if ch.is_ascii() { b } else { b'a' });
        i += ch.len_utf8();
    }
}

fn extract_winning_color(block: &str, bg: (u8, u8, u8)) -> Option<(u8, u8, u8)> {
    let mut last_normal: Option<(u8, u8, u8)> = None;
    let mut last_important: Option<(u8, u8, u8)> = None;
    for decl in block.split(';') {
        let Some((prop, val)) = decl.split_once(':') else {
            continue;
        };
        if !prop.trim().eq_ignore_ascii_case("color") {
            continue;
        }
        let raw_val = val.trim();
        let lower_val = raw_val.to_ascii_lowercase();
        let (cleaned, is_important) = if let Some(idx) = lower_val.rfind("!important") {
            (raw_val[..idx].trim(), true)
        } else {
            (raw_val, false)
        };
        let parsed = parse_css_color(cleaned, bg).or_else(|| {
            cleaned
                .split_whitespace()
                .next()
                .and_then(|first| parse_css_color(first, bg))
        });
        if let Some(rgb) = parsed {
            if is_important {
                last_important = Some(rgb);
            } else {
                last_normal = Some(rgb);
            }
        }
    }
    last_important.or(last_normal)
}

fn find_next_light_ground(css: &str, start: usize) -> Option<usize> {
    let double = css[start..].find("data-hero-ground=\"light\"");
    let single = css[start..].find("data-hero-ground='light'");
    match (double, single) {
        (Some(a), Some(b)) => Some(start + a.min(b)),
        (Some(a), None) => Some(start + a),
        (None, Some(b)) => Some(start + b),
        (None, None) => None,
    }
}

fn parse_css_px_value(raw: &str) -> Option<f64> {
    let t = raw.trim().to_ascii_lowercase();
    if let Some(num) = t.strip_suffix("px") {
        let v: f64 = num.trim().parse().ok()?;
        return v.is_finite().then_some(v);
    }
    if let Some(num) = t.strip_suffix("rem").or_else(|| t.strip_suffix("em")) {
        let v: f64 = num.trim().parse().ok()?;
        return v.is_finite().then_some(v * 16.0);
    }
    None
}

fn media_prelude_covers_tablet_width(prelude: &str) -> bool {
    const TABLET_WIDTH_PX: f64 = 768.0;
    let lower = prelude.to_ascii_lowercase();
    // Ignore print-only media rules (never apply on screen tablets).
    if lower.contains("print") && !lower.contains("screen") && !lower.contains("all") {
        return false;
    }
    // Reject if a `min-width` excludes the 768px tablet viewport.
    let mut cur = 0usize;
    while let Some(pos) = lower[cur..].find("min-width") {
        let rest = &lower[cur + pos + 9..];
        if let Some(colon) = rest.find(':') {
            let val_part = rest[colon + 1..]
                .split([')', ',', ';', '{'])
                .next()
                .unwrap_or("");
            if let Some(px) = parse_css_px_value(val_part) {
                if px > TABLET_WIDTH_PX {
                    return false;
                }
            }
        }
        cur += pos + 9;
    }
    // Require at least one `max-width` covering >= 768px (e.g. `max-width: 1024px` or `max-width: 768px`).
    cur = 0;
    while let Some(pos) = lower[cur..].find("max-width") {
        let rest = &lower[cur + pos + 9..];
        if let Some(colon) = rest.find(':') {
            let val_part = rest[colon + 1..]
                .split([')', ',', ';', '{'])
                .next()
                .unwrap_or("");
            if let Some(px) = parse_css_px_value(val_part) {
                if px >= TABLET_WIDTH_PX {
                    return true;
                }
            }
        }
        cur += pos + 9;
    }
    false
}

struct CssScanSummary {
    scrim_location: Option<(String, Option<usize>)>,
    has_tablet_legibility_guard: bool,
}

fn audit_css_source(
    rel: &str,
    content: &str,
    line_offset: usize,
    findings: &mut Vec<AuditFinding>,
) -> CssScanSummary {
    let stripped = strip_css_comments(content);

    // 1. Check WCAG contrast on light-ground `.hero-sub` / `.hero-title` declarations when present.
    let light_ground = (248, 250, 252); // #f8fafc
    let stripped_bytes = stripped.as_bytes();
    let mut cursor = 0usize;
    let mut last_byte = 0usize;
    let mut last_line = 1usize;
    while let Some(abs) = find_next_light_ground(&stripped, cursor) {
        let clamped = abs.min(stripped_bytes.len());
        if clamped > last_byte {
            last_line += stripped_bytes[last_byte..clamped]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            last_byte = clamped;
        }
        let line_no = last_line + line_offset;
        if let Some(open_rel) = stripped[abs..].find('{') {
            let selector = &stripped[abs..abs + open_rel];
            let body_start = abs + open_rel + 1;
            if let Some(close_rel) = stripped[body_start..].find('}') {
                let body = &stripped[body_start..body_start + close_rel];
                if selector.contains(".hero-sub") || selector.contains(".hero-title") {
                    if let Some(fg) = extract_winning_color(body, light_ground) {
                        let ratio = wcag_contrast_ratio(fg, light_ground);
                        if ratio < 4.5 {
                            findings.push(AuditFinding {
                                rule: "UX_HERO_CONTRAST".to_string(),
                                severity: Severity::Error,
                                file: rel.to_string(),
                                line: Some(line_no),
                                message: format!(
                                    "Light-ground hero text contrast ratio is {ratio:.2}:1 (< 4.5:1 WCAG AA)"
                                ),
                                fix: "Darken hero ink (e.g. `#0f172a` / `#060a14`) for >= 4.5:1 WCAG AA contrast.".to_string(),
                            });
                        }
                    }
                }
                cursor = body_start + close_rel + 1;
                continue;
            }
        }
        break;
    }

    // 2. Collect animated hero scrim & tablet-covering (`@media (max-width: >=768px)`) guard evidence
    //    so multi-stylesheet layouts (e.g. `base.css` + `responsive.css`) are evaluated collectively.
    let scrim_location = if stripped.contains(".rb-hero-bg::after") {
        let line = find_line_of_substr(&stripped, ".rb-hero-bg::after").map(|l| l + line_offset);
        Some((rel.to_string(), line))
    } else {
        None
    };

    let mut has_tablet_legibility_guard = false;
    let mut m_cur = 0usize;
    while let Some(pos) = stripped[m_cur..].find("@media") {
        let abs = m_cur + pos;
        let slice = &stripped[abs..];
        let mut depth = 0i32;
        let mut started = false;
        let mut open_idx = slice.len();
        let mut end_idx = slice.len();
        for (i, ch) in slice.char_indices() {
            if ch == '{' {
                if !started {
                    open_idx = i;
                }
                depth += 1;
                started = true;
            } else if ch == '}' {
                depth -= 1;
                if started && depth == 0 {
                    end_idx = i + 1;
                    break;
                }
            }
        }
        let prelude = &slice[..open_idx];
        let block = &slice[..end_idx];
        if media_prelude_covers_tablet_width(prelude)
            && (block.contains(".rb-hero-bg::after")
                || (block.contains(".hero-sub")
                    && (block.contains("text-shadow") || block.contains("background"))))
        {
            has_tablet_legibility_guard = true;
            break;
        }
        m_cur = abs + end_idx.max(6);
    }

    CssScanSummary {
        scrim_location,
        has_tablet_legibility_guard,
    }
}

/// Audit a website or sealed-deployment directory for silent-UX, shield, route, viewport, asset,
/// symlink, and WCAG contrast issues.
pub fn audit_site_ux(root: &Path, strict: bool) -> Result<UxAuditReport, String> {
    audit_site_ux_with_progress(root, strict, |_, _, _| {})
}

/// Same as [`audit_site_ux`], invoking `on_progress(processed, total, rel_path)` as each
/// discovered file is inspected.
pub fn audit_site_ux_with_progress<F>(
    root: &Path,
    strict: bool,
    on_progress: F,
) -> Result<UxAuditReport, String>
where
    F: FnMut(usize, usize, &str),
{
    audit_site_ux_with_cancel_and_progress(root, strict, None, on_progress)
}

/// Same as [`audit_site_ux_with_progress`], supporting cooperative cancellation via `cancel`.
pub fn audit_site_ux_with_cancel_and_progress<F>(
    root: &Path,
    strict: bool,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> Result<UxAuditReport, String>
where
    F: FnMut(usize, usize, &str),
{
    let root_meta = fs::symlink_metadata(root)
        .map_err(|_| format!("path does not exist: {}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("refusing symlink audit root: {}", root.display()));
    }
    if !root_meta.is_file() && !root_meta.is_dir() {
        return Err(format!(
            "audit root must be a regular file or directory: {}",
            root.display()
        ));
    }

    let base_root = if root_meta.is_file() {
        root.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        root
    };
    let canonical_root = fs::canonicalize(base_root).ok();
    let ctx = AuditCtx {
        root: base_root,
        canonical_root: canonical_root.as_deref(),
        root_is_sealed: is_sealed_root_dir(base_root),
    };

    let mut findings = Vec::new();
    let mut files = Vec::new();
    if root_meta.is_file() {
        files.push(root.to_path_buf());
    } else {
        collect_files(root, &ctx, &mut files, &mut findings, cancel)?;
    }
    files.sort();

    let mut queued_canon: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut pending: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    for file in files {
        let key = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        if queued_canon.insert(key) {
            pending.push_back(file);
        }
    }
    let mut total_expected = pending.len();
    let mut processed = 0usize;
    let mut files_scanned = 0usize;
    let mut total_bytes_read = 0u64;
    let mut has_animated_hero_bg = false;
    let mut first_scrim_loc: Option<(String, Option<usize>)> = None;
    let mut any_tablet_guard = false;

    while let Some(path) = pending.pop_front() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("audit cancelled".into());
        }
        processed += 1;
        let rel = rel_display(base_root, &path);
        on_progress(processed, total_expected, &rel);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Flag raw private keys or .vsweb archives (including bare `.key`/`.vsweb` filenames) anywhere outside `sealed-deploy/`.
        if is_secret_ext(&path) && !is_in_sealed_deploy(&rel, ctx.root_is_sealed) {
            findings.push(AuditFinding {
                rule: "SEC_EXPOSED_SECRETS_IN_WEBROOT".to_string(),
                severity: Severity::Error,
                file: rel.clone(),
                line: None,
                message: format!("Sensitive file `{rel}` is exposed inside the webroot"),
                fix: "Move `.key` and `.vsweb` files outside the static webroot (e.g. `sealed-deploy/` with 0600 permissions).".to_string(),
            });
            continue;
        }

        if !matches!(
            ext.as_str(),
            "html" | "htm" | "js" | "mjs" | "cjs" | "ts" | "css"
        ) {
            continue;
        }
        let content = match read_text_bounded(&path) {
            Ok(text) => text,
            Err(reason) => {
                findings.push(AuditFinding {
                    rule: "AUDIT_UNINSPECTED_FILE".to_string(),
                    severity: Severity::Error,
                    file: rel.clone(),
                    line: None,
                    message: format!("Unable to inspect `{rel}`: {reason}"),
                    fix: "Ensure auditable HTML/JS/CSS files are readable UTF-8 and <= 4 MiB so silent-UX and shield checks remain complete.".to_string(),
                });
                continue;
            }
        };
        total_bytes_read = total_bytes_read.saturating_add(content.len() as u64);
        if total_bytes_read > MAX_AUDIT_TOTAL_BYTES {
            findings.push(AuditFinding {
                rule: "AUDIT_UNINSPECTED_FILE".to_string(),
                severity: Severity::Error,
                file: rel.clone(),
                line: None,
                message: format!(
                    "Total audited bytes exceeded {} byte safety limit",
                    MAX_AUDIT_TOTAL_BYTES
                ),
                fix: "Target a narrower static build directory (e.g. ./dist) so every asset fits within audit bounds.".to_string(),
            });
            break;
        }
        files_scanned += 1;

        if matches!(ext.as_str(), "html" | "htm") {
            if content.contains("data-hero-bg") || content.contains("rb-hero-bg") {
                has_animated_hero_bg = true;
            }
            let mut extra_refs = Vec::new();
            audit_html_file(&ctx, &path, &rel, &content, &mut extra_refs, &mut findings);
            for extra in extra_refs {
                let extra_key = fs::canonicalize(&extra).unwrap_or_else(|_| extra.clone());
                if queued_canon.contains(&extra_key) {
                    continue;
                }
                if queued_canon.len() >= MAX_AUDIT_FILES {
                    findings.push(AuditFinding {
                        rule: "AUDIT_UNINSPECTED_FILE".to_string(),
                        severity: Severity::Error,
                        file: rel.clone(),
                        line: None,
                        message: format!(
                            "Referenced local asset queue exceeded {MAX_AUDIT_FILES} file safety limit"
                        ),
                        fix: "Target a narrower static build directory (e.g. ./dist) so every referenced asset can be audited.".to_string(),
                    });
                    break;
                }
                queued_canon.insert(extra_key);
                pending.push_back(extra);
                total_expected += 1;
            }
            for (line_offset, style_css) in
                extract_embedded_style_blocks(&strip_html_comments(&content))
            {
                let summary = audit_css_source(&rel, &style_css, line_offset, &mut findings);
                if first_scrim_loc.is_none() {
                    first_scrim_loc = summary.scrim_location;
                }
                if summary.has_tablet_legibility_guard {
                    any_tablet_guard = true;
                }
            }
            audit_blocking_interstitials(&rel, &content, true, &mut findings);
        } else if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "ts") {
            if content.contains("rb-hero-bg") {
                has_animated_hero_bg = true;
            }
            audit_blocking_interstitials(&rel, &content, false, &mut findings);
            if !is_in_sealed_deploy(&rel, ctx.root_is_sealed) {
                audit_vsweb_csp_js(&rel, &content, &mut findings);
            }
        } else if ext == "css" {
            let summary = audit_css_source(&rel, &content, 0, &mut findings);
            if first_scrim_loc.is_none() {
                first_scrim_loc = summary.scrim_location;
            }
            if summary.has_tablet_legibility_guard {
                any_tablet_guard = true;
            }
        }
    }
    if has_animated_hero_bg {
        if let Some((scrim_file, scrim_line)) = first_scrim_loc {
            if !any_tablet_guard {
                findings.push(AuditFinding {
                    rule: "UX_TABLET_HERO_CONTRAST".to_string(),
                    severity: Severity::Error,
                    file: scrim_file,
                    line: scrim_line,
                    message: "Animated hero background has no `@media (max-width: ...)` tablet-covering (>=768px) legibility veil or `.hero-sub` contrast guard".to_string(),
                    fix: "Add an `@media (max-width: 1024px)` rule widening `.rb-hero-bg::after` and tightening `.hero-sub` contrast/text-shadow so animated waves never obscure tablet copy.".to_string(),
                });
            }
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let ok = error_count == 0 && (!strict || warning_count == 0);

    // Cap stored findings with separate error/warning budgets so errors are never crowded out
    // while keeping exact `error_count` and `warning_count` intact.
    if error_count > MAX_AUDIT_ERRORS_STORED || warning_count > MAX_AUDIT_WARNINGS_STORED {
        let mut errors = Vec::with_capacity(error_count.min(MAX_AUDIT_ERRORS_STORED));
        let mut warnings = Vec::with_capacity(warning_count.min(MAX_AUDIT_WARNINGS_STORED));
        for f in findings {
            match f.severity {
                Severity::Error => {
                    if errors.len() < MAX_AUDIT_ERRORS_STORED {
                        errors.push(f);
                    }
                }
                Severity::Warning => {
                    if warnings.len() < MAX_AUDIT_WARNINGS_STORED {
                        warnings.push(f);
                    }
                }
            }
        }
        errors.extend(warnings);
        findings = errors;
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    Ok(UxAuditReport {
        ok,
        strict,
        root: root.display().to_string(),
        files_scanned,
        error_count,
        warning_count,
        findings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn mk_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vs_ux_audit_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn wcag_contrast_and_css_color_parsing_match_spec() {
        let ratio_bw = wcag_contrast_ratio((0, 0, 0), (255, 255, 255));
        assert!((ratio_bw - 21.0).abs() < 0.01);
        let ratio_slate = wcag_contrast_ratio((15, 23, 42), (248, 250, 252));
        assert!(ratio_slate > 16.0);
        let ratio_poor = wcag_contrast_ratio((180, 190, 200), (248, 250, 252));
        assert!(ratio_poor < 2.0);

        let bg = (248, 250, 252);
        // rgba(15, 23, 42, 0.25) over #f8fafc composites to light grey -> fails 4.5:1!
        let faint = parse_css_color("rgba(15, 23, 42, 0.25)", bg).unwrap();
        assert!(wcag_contrast_ratio(faint, bg) < 2.5);
        // rgb(15 23 42 / 1) -> full contrast
        let solid = parse_css_color("rgb(15 23 42 / 1)", bg).unwrap();
        assert_eq!(solid, (15, 23, 42));
        // #0f172a40 (25% alpha hex) -> fails 4.5:1
        let hex_a = parse_css_color("#0f172a40", bg).unwrap();
        assert!(wcag_contrast_ratio(hex_a, bg) < 2.5);
    }

    #[test]
    fn catches_blocking_cursor_prompt_bad_contrast_and_html_links() {
        let dir = mk_temp_dir("bad");
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::create_dir_all(dir.join("assets/private")).unwrap();
        fs::write(dir.join("assets/private/leak.key"), "deadbeef").unwrap();
        fs::write(
            dir.join("index.html"),
            r#"<!doctype html><html data-hero-bg="dither-wave"><head><title>Bad</title></head><body><a href='/docs.html'>Docs</a><img src='missing.png'></body></html>"#,
        )
        .unwrap();
        fs::write(
            dir.join("styles.css"),
            r#".rb-hero-bg::after { content: ''; }
html[data-hero-ground='light'] .hero-sub { font-size: 16px; color: rgba(15, 23, 42, 0.25); }
/* @media (max-width: 1024px) { .rb-hero-bg::after { opacity: 1; } } */"#,
        )
        .unwrap();
        fs::write(
            dir.join("sealed-deploy/attest-shield.js"),
            r#"function build({requireHumanKinematics=true}){return '<div id="_vs_gate">Move cursor or tap anywhere to continue</div>';}"#,
        )
        .unwrap();
        fs::write(
            dir.join("sealed-deploy/unified-shield.js"),
            r#"const ALLOW_PLAYWRIGHT = true; signCapabilityCookie(); buildStage1PolymorphicScript();"#,
        )
        .unwrap();

        let report = audit_site_ux(&dir, true).unwrap();
        fs::remove_dir_all(&dir).ok();

        assert!(!report.ok);
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"UX_BLOCKING_INTERSTITIAL"), "{rules:?}");
        assert!(rules.contains(&"UX_DEFAULT_KINEMATICS_GATE"), "{rules:?}");
        assert!(rules.contains(&"SEC_DEV_BYPASS_IN_SHIELD"), "{rules:?}");
        assert!(
            rules.contains(&"UX_MISSING_SESSION_CONTINUITY"),
            "{rules:?}"
        );
        assert!(rules.contains(&"UX_MISSING_VIEWPORT"), "{rules:?}");
        assert!(rules.contains(&"UX_CLEAN_ROUTES"), "{rules:?}");
        assert!(rules.contains(&"UX_BROKEN_LOCAL_ASSET"), "{rules:?}");
        assert!(rules.contains(&"UX_HERO_CONTRAST"), "{rules:?}");
        assert!(rules.contains(&"UX_TABLET_HERO_CONTRAST"), "{rules:?}");
        assert!(
            rules.contains(&"SEC_EXPOSED_SECRETS_IN_WEBROOT"),
            "nested .key MUST be caught: {rules:?}"
        );
    }

    #[test]
    fn clean_silent_site_and_edge_cases_pass_without_false_positives() {
        let dir = mk_temp_dir("good");
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::create_dir_all(dir.join("blog")).unwrap();
        fs::write(dir.join("assets/logo.png"), b"PNG").unwrap();
        fs::write(dir.join("blog/thumb.png"), b"PNG").unwrap();
        fs::write(dir.join("sealed-deploy/origin.key"), "ok-in-sealed-deploy").unwrap();
        fs::write(
            dir.join("index.html"),
            r#"<!doctype html><html data-hero-bg="dither-wave"><head><meta name='viewport' content='width=device-width, initial-scale=1.0'><title>Good</title></head><body><!-- Move your cursor old comment --><p>Move cursor over cards to inspect details.</p><a href="/pricing">Pricing</a><a href="//cdn.example.com/a">CDN</a><a href="tel:+12345">Call</a><img data-src="lazy.png" src="assets/logo.png"></body></html>"#,
        )
        .unwrap();
        fs::write(
            dir.join("blog/post.html"),
            r#"<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Post</title></head><body><img src="thumb.png"></body></html>"#,
        )
        .unwrap();
        fs::write(
            dir.join("styles.css"),
            r#".rb-hero-bg::after { content: ''; }
html[data-hero-ground="light"] .hero-sub { font-weight: 500; color: #0f172a; }
@media (max-width: 1024px) { .rb-hero-bg::after { opacity: 0.95; } html[data-hero-ground="light"] .hero-sub { text-shadow: 0 1px 12px #fff; } }"#,
        )
        .unwrap();
        fs::write(
            dir.join("sealed-deploy/stage1-builder.js"),
            r#"// Never re-enable requireHumanKinematics: true or "Move cursor"
function build({ requireHumanKinematics = false }) { return 'silent'; }"#,
        )
        .unwrap();
        fs::write(
            dir.join("sealed-deploy/unified-shield.js"),
            r#"const sess = signCapabilityCookie(s, {routeKey:'*'}); buildStage1PolymorphicScript();"#,
        )
        .unwrap();

        let report = audit_site_ux(&dir, true).unwrap();
        fs::remove_dir_all(&dir).ok();

        assert!(report.ok, "unexpected findings: {:?}", report.findings);
        assert_eq!(report.error_count, 0);
        assert_eq!(report.warning_count, 0);
    }

    #[cfg(unix)]
    #[test]
    fn catches_symlink_escape_outside_webroot() {
        use std::os::unix::fs::symlink;
        let dir = mk_temp_dir("sym");
        let outside = mk_temp_dir("outside");
        let secret = outside.join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();
        symlink(&secret, dir.join("escape.txt")).unwrap();
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        symlink(dir.join("sealed-deploy"), dir.join("public-sealed-link")).unwrap();

        let report = audit_site_ux(&dir, true).unwrap();
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&outside).ok();

        assert!(!report.ok);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "SEC_SYMLINK_ESCAPE"),
            "expected SEC_SYMLINK_ESCAPE, got {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "SEC_EXPOSED_SECRETS_IN_WEBROOT"),
            "expected symlinked sealed-deploy to trigger SEC_EXPOSED_SECRETS_IN_WEBROOT, got {:?}",
            report.findings
        );
    }

    #[test]
    fn regex_literals_and_css_cascade_override_are_handled_accurately() {
        let dir = mk_temp_dir("regex_css");
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        // Regex ending in `\/` + `/` MUST NOT hide ALLOW_PLAYWRIGHT on minified line;
        // Regex containing `'` MUST NOT prevent stripping the trailing `//` comment.
        fs::write(
            dir.join("sealed-deploy/minified-shield.js"),
            "const urlRe=/^https?:\\/\\//;const ALLOW_PLAYWRIGHT=true;\nconst qRe=/'/g; // safe comment: requireHumanKinematics: true\n",
        )
        .unwrap();
        // Cascade override: dark fallback overridden by faint !IMPORTANT must be caught!
        fs::write(
            dir.join("styles.css"),
            "html[data-hero-ground=\"light\"] .hero-sub { color: #0f172a; color: rgba(15, 23, 42, 0.20) !IMPORTANT; }",
        )
        .unwrap();

        let report = audit_site_ux(&dir, true).unwrap();
        fs::remove_dir_all(&dir).ok();

        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"SEC_DEV_BYPASS_IN_SHIELD"),
            "regex literal blinded ALLOW_PLAYWRIGHT detection: {rules:?}"
        );
        assert!(
            !rules.contains(&"UX_DEFAULT_KINEMATICS_GATE"),
            "regex quote desynced comment stripping: {rules:?}"
        );
        assert!(
            rules.contains(&"UX_HERO_CONTRAST"),
            "CSS cascade override with !IMPORTANT must be caught: {rules:?}"
        );
    }

    #[test]
    fn coderabbit_regressions_non_ascii_hex_tablet_width_dist_script_and_sealed_root() {
        // 1. Non-ASCII hex color (`#éa` = 3 bytes!) must NEVER panic!
        assert_eq!(parse_hex_color("#éa"), None);
        assert_eq!(parse_css_color("#éa", (248, 250, 252)), None);
        assert_eq!(parse_css_color("#éabc", (248, 250, 252)), None);

        // 2. `@media (max-width: 480px)` does NOT cover 768px tablet, while `max-width: 1024px` does.
        assert!(!media_prelude_covers_tablet_width(
            "@media (max-width: 480px)"
        ));
        assert!(media_prelude_covers_tablet_width(
            "@media (max-width: 1024px)"
        ));
        assert!(media_prelude_covers_tablet_width(
            "@media (max-width: 48rem)"
        ));

        // 3. HTML referencing `/assets/dist/shield.js` MUST still inspect that script;
        //    `blog/post.html` referencing `logo.png` when only `/logo.png` exists MUST flag UX_BROKEN_LOCAL_ASSET;
        //    oversized >4MiB JS file MUST emit AUDIT_UNINSPECTED_FILE.
        let dir = mk_temp_dir("cr_reg");
        fs::create_dir_all(dir.join("assets/dist")).unwrap();
        fs::create_dir_all(dir.join("blog")).unwrap();
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::write(dir.join("logo.png"), b"PNG").unwrap();
        fs::write(
            dir.join("index.html"),
            r#"<!doctype html><html data-hero-bg="dither-wave"><head><meta name="viewport" content="width=device-width"></head><body><script src="/assets/dist/shield.js"></script></body></html>"#,
        )
        .unwrap();
        fs::write(
            dir.join("blog/post.html"),
            r#"<!doctype html><html><head><meta name="viewport" content="width=device-width"></head><body><img src="logo.png"></body></html>"#,
        )
        .unwrap();
        fs::write(
            dir.join("assets/dist/shield.js"),
            "const ALLOW_PLAYWRIGHT = true;",
        )
        .unwrap();
        fs::write(
            dir.join("styles.css"),
            ".rb-hero-bg::after { content: ''; }\n@media (max-width: 480px) { .rb-hero-bg::after { opacity: 1; } }\n",
        )
        .unwrap();
        fs::write(
            dir.join("huge.js"),
            vec![b'a'; (MAX_AUDIT_FILE_BYTES as usize) + 16],
        )
        .unwrap();

        let report = audit_site_ux(&dir, true).unwrap();
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"SEC_DEV_BYPASS_IN_SHIELD"),
            "linked dist/shield.js skipped: {rules:?}"
        );
        assert!(
            rules.contains(&"UX_BROKEN_LOCAL_ASSET"),
            "page-relative logo.png fell back to root: {rules:?}"
        );
        assert!(
            rules.contains(&"UX_TABLET_HERO_CONTRAST"),
            "480px media query wrongly passed tablet check: {rules:?}"
        );
        assert!(
            rules.contains(&"AUDIT_UNINSPECTED_FILE"),
            "oversized >4MiB JS silently skipped: {rules:?}"
        );

        // 4. Auditing `sealed-deploy/` directly MUST NOT flag its own `.key`/`.vsweb`!
        fs::write(dir.join("sealed-deploy/origin.key"), "deadbeef").unwrap();
        fs::write(dir.join("sealed-deploy/site.vsweb"), "VSWEB").unwrap();
        let sealed_report = audit_site_ux(&dir.join("sealed-deploy"), true).unwrap();
        fs::remove_dir_all(&dir).ok();
        assert!(
            sealed_report.ok,
            "direct audit of sealed-deploy/ wrongly flagged own keys: {:?}",
            sealed_report.findings
        );

        // 5. Unquoted HTML attrs, embedded `<style>` contrast, multi-stylesheet tablet guard, and `if (...) /regex/`.
        let dir2 = mk_temp_dir("cr_reg2");
        fs::create_dir_all(dir2.join("sealed-deploy")).unwrap();
        fs::write(
            dir2.join("index.html"),
            "<!doctype html><html data-hero-bg=dither-wave><head><meta name=viewport content=\"width=device-width\">\n<style>html[data-hero-ground=\"light\"] .hero-sub { color: #ffffff; }</style></head><body><a href=/docs>Docs</a></body></html>",
        )
        .unwrap();
        fs::write(
            dir2.join("base.css"),
            ".rb-hero-bg::after { content: ''; }\n",
        )
        .unwrap();
        fs::write(
            dir2.join("responsive.css"),
            "@media (max-width: 1024px) { .rb-hero-bg::after { opacity: 0.95; } }\n",
        )
        .unwrap();
        fs::write(
            dir2.join("sealed-deploy/clean-shield.js"),
            "if (ok) /'/g.test(s); // safe comment: requireHumanKinematics: true\n",
        )
        .unwrap();

        let rep2 = audit_site_ux(&dir2, true).unwrap();
        fs::remove_dir_all(&dir2).ok();
        let rules2: Vec<&str> = rep2.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            !rules2.contains(&"UX_MISSING_VIEWPORT"),
            "unquoted name=viewport wrongly flagged: {rules2:?}"
        );
        assert!(
            !rules2.contains(&"UX_TABLET_HERO_CONTRAST"),
            "cross-stylesheet tablet guard missed: {rules2:?}"
        );
        assert!(
            !rules2.contains(&"UX_DEFAULT_KINEMATICS_GATE"),
            "if (...) /'/ regex broke comment stripping: {rules2:?}"
        );
        assert!(
            rules2.contains(&"UX_HERO_CONTRAST"),
            "embedded <style> white-on-light contrast missed: {rules2:?}"
        );
    }

    #[test]
    fn audit_progress_deduplicates_already_queued_script_refs() {
        let dir = mk_temp_dir("prog_dedup");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("index.html"),
            "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width\"></head><body><script src=\"app.js\"></script></body></html>",
        )
        .unwrap();
        fs::write(dir.join("app.js"), "console.log('ok');\n").unwrap();

        let mut events = Vec::new();
        let report = audit_site_ux_with_progress(&dir, true, |done, total, _rel| {
            events.push((done, total));
        })
        .unwrap();
        fs::remove_dir_all(&dir).ok();

        assert!(report.ok);
        assert_eq!(events, vec![(1, 2), (2, 2)]);
    }

    #[test]
    fn vsweb_shell_csp_readiness_catches_conflicts_without_false_positives() {
        let dir = mk_temp_dir("vsweb_csp");
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::write(
            dir.join("index.html"),
            r#"<!doctype html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="canonical" href="https://example.com/">
  <link rel="stylesheet" href="https://cdn.example.com/app.css">
  <script src="https://cdn.example.com/lib.js"></script>
</head>
<body>
  <a href="https://docs.example.com/">External Nav OK</a>
  <button onclick="doWork()">Click</button>
  <a href="javascript:void(0)">JS Link</a>
  <script>
    // HTML inside inline script string must NOT trigger HTML tag false positive
    const tpl = '<img src="https://ignored-inside-script.example/a.png">';
  </script>
  <script src="app.js"></script>
</body>
</html>
"#,
        )
        .unwrap();
        fs::write(
            dir.join("app.js"),
            r#"// Commented out fetch("https://ignored.example/api") and eval("x")
const note = "eval('not executed') fetch('https://not-called.example')";
if(ok)/'/g.test(note);const safeMin='eval("not-live") fetch("https://not-live.example")';
const hasWasm = typeof WebAssembly.instantiate === "function";
function eval(x) { return x; }
const tmpl = `prefix ${`eval("nested-safe")`} ${fetch("https://user:supersecret@api.thirdparty.example/v1/data?api_key=LEAKME")}`;
export async function run() {
  const f = new Function("return 1");
  const v = eval("1+1");
  await WebAssembly.instantiate(new Uint8Array([]));
  return [hasWasm, safeMin, tmpl, f, v];
}
"#,
        )
        .unwrap();
        // Shield code inside sealed-deploy/ is excluded from browser app CSP warnings
        fs::write(
            dir.join("sealed-deploy/worker.js"),
            r#"const url = "https://ok"; fetch("https://origin-internal.local/check");"#,
        )
        .unwrap();

        // Standard mode (`strict = false`): CSP readiness checks are Warnings, so `ok` remains true (0 errors)
        let non_strict = audit_site_ux(&dir, false).unwrap();
        assert!(
            non_strict.ok,
            "CSP readiness checks must be warnings (non-blocking in standard mode): {:?}",
            non_strict.findings
        );
        assert_eq!(non_strict.error_count, 0);
        assert!(non_strict.warning_count >= 7, "{:?}", non_strict.findings);

        // Strict mode (`strict = true`): fails with exact rules and zero false positives
        let strict = audit_site_ux(&dir, true).unwrap();
        fs::remove_dir_all(&dir).ok();
        assert!(!strict.ok);
        let rules: Vec<&str> = strict.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"VSWEB_CSP_INLINE_EVENT_HANDLER"),
            "{rules:?}"
        );
        assert!(
            rules.contains(&"VSWEB_CSP_EXTERNAL_SUBRESOURCE"),
            "{rules:?}"
        );
        assert!(rules.contains(&"VSWEB_CSP_EXTERNAL_CONNECT"), "{rules:?}");
        assert!(rules.contains(&"VSWEB_CSP_DYNAMIC_EVAL"), "{rules:?}");
        // Verify minified regex, feature detection, nested template, function decl, and URL credential/query redaction
        assert!(
            !strict
                .findings
                .iter()
                .any(|f| f.message.contains("docs.example.com")
                    || f.message.contains("canonical")
                    || f.message.contains("ignored-inside-script")
                    || f.message.contains("not-called.example")
                    || f.message.contains("not-live.example")
                    || f.message.contains("supersecret")
                    || f.message.contains("LEAKME")
                    || f.file.contains("sealed-deploy")),
            "false positive or secret leak detected: {:?}",
            strict.findings
        );
        // Exactly 3 dynamic eval findings (`new Function`, `eval("1+1")`, `WebAssembly.instantiate(...)`) — NOT `typeof WebAssembly.instantiate`, NOT `function eval`, NOT nested template literal
        let eval_count = strict
            .findings
            .iter()
            .filter(|f| f.rule == "VSWEB_CSP_DYNAMIC_EVAL")
            .count();
        assert_eq!(
            eval_count, 3,
            "unexpected dynamic eval findings: {:?}",
            strict.findings
        );

        // Regression tests for HTML/JS encoded credential redaction, template interpolation comments,
        // inline executable <script> auditing, and entity-encoded javascript: hrefs
        let dir_esc = mk_temp_dir("vsweb_csp_escapes");
        fs::write(
            dir_esc.join("index.html"),
            r#"<!doctype html><html><head><meta name="viewport" content="width=device-width"></head><body>
<img src="https://user:TOPSECRET_HTML_PW&#64;cdn.example/a.png">
<a href="java&#x73;cript:alert(1)">Bad Link</a>
<script type="application/json">{"ignored":"eval(1)"}</script>
<template><script>eval("inert_template_only")</script></template>
<svg><desc><template><script>eval("inert_svg_desc_template")</script></template></desc></svg>
<math><mtext><template><script>eval("inert_math_mtext_template")</script></template></mtext></math>
<math><annotation-xml encoding="text&#x2f;html"><template><script>eval("inert_math_ann_template")</script></template></annotation-xml></math>
<svg><template/></svg>
<textarea><template></textarea>
<noscript><template></noscript>
<template><svg></template><script>eval("inline_blocked_after_foreign_close")</script>
<svg><script data-x=x/>eval("inline_blocked_unquoted_slash")</script></svg>
<script src="app.js"></script>
</body></html>"#,
        )
        .unwrap();
        fs::write(
            dir_esc.join("app.js"),
            "const safeCommentInTpl = `${1 /* eval(\"ignored\") */}`;\nfetch(\"https://user:TOPSECRET_JS_PW\\x40api.example/v1\");\n",
        )
        .unwrap();
        let rep_esc = audit_site_ux(&dir_esc, true).unwrap();
        fs::remove_dir_all(&dir_esc).ok();
        assert!(
            !rep_esc
                .findings
                .iter()
                .any(|f| f.message.contains("TOPSECRET_HTML_PW")
                    || f.message.contains("TOPSECRET_JS_PW")),
            "entity/hex-escaped credentials leaked in findings: {:?}",
            rep_esc.findings
        );
        // Exactly 2 active inline <script>eval(...)</script> findings on index.html
        // (`inline_blocked_after_foreign_close` + `inline_blocked_unquoted_slash`),
        // skipping all inert `<template>` scripts (including inside SVG `<desc>`, MathML `<mtext>`, and HTML-encoded `<annotation-xml>`)
        let html_eval_count = rep_esc
            .findings
            .iter()
            .filter(|f| f.rule == "VSWEB_CSP_DYNAMIC_EVAL" && f.file == "index.html")
            .count();
        assert_eq!(
            html_eval_count, 2,
            "expected exactly 2 active inline <script> eval() findings (skipping inert <template> across HTML/SVG/MathML integration points): {:?}",
            rep_esc.findings
        );
        assert!(
            !rep_esc
                .findings
                .iter()
                .any(|f| f.rule == "VSWEB_CSP_DYNAMIC_EVAL" && f.file == "app.js"),
            "comment inside template interpolation triggered false VSWEB_CSP_DYNAMIC_EVAL: {:?}",
            rep_esc.findings
        );
        assert!(
            rep_esc
                .findings
                .iter()
                .any(|f| f.rule == "VSWEB_CSP_INLINE_EVENT_HANDLER"),
            "entity-encoded javascript: href was missed: {:?}",
            rep_esc.findings
        );
        assert!(
            rep_esc
                .findings
                .iter()
                .any(|f| f.rule == "VSWEB_CSP_EXTERNAL_SUBRESOURCE"),
            "expected VSWEB_CSP_EXTERNAL_SUBRESOURCE: {:?}",
            rep_esc.findings
        );
        assert!(
            rep_esc
                .findings
                .iter()
                .any(|f| f.rule == "VSWEB_CSP_EXTERNAL_CONNECT"),
            "expected VSWEB_CSP_EXTERNAL_CONNECT: {:?}",
            rep_esc.findings
        );

        // Case-sensitive HTML5 named entities (`TEXT&sol;HTML` valid, `text&SOL;html` invalid)
        assert!(is_html_annotation_xml_encoding("TEXT&sol;HTML"));
        assert!(!is_html_annotation_xml_encoding("text&SOL;html"));
        assert!(!is_html_annotation_xml_encoding(
            "application/xhtml&PLUS;xml"
        ));

        // Deeply nested SVG + blocked `<p><button><div>x50k` linear-time O(N) guarantees
        let mut deep_scope = HtmlScopeStack::default();
        for _ in 0..50_000 {
            deep_scope.on_open_tag("svg", false, false, false);
        }
        for _ in 0..50_000 {
            deep_scope.on_close_tag("svg");
        }
        assert!(!deep_scope.in_foreign() && !deep_scope.in_template());

        let mut blocked_scope = HtmlScopeStack::default();
        blocked_scope.on_open_tag("svg", false, false, false);
        blocked_scope.on_open_tag("foreignobject", false, false, false);
        blocked_scope.on_open_tag("p", false, false, false);
        blocked_scope.on_open_tag("button", false, false, false);
        for _ in 0..50_000 {
            blocked_scope.on_open_tag("div", false, false, false);
        }
        blocked_scope.on_close_tag("foreignobject");
        assert!(
            !blocked_scope.in_foreign(),
            "open HTML children behind button barrier must preserve integration scope in O(1)"
        );

        // Regression tests for HTML5 scope barriers (applet/section/ruby/option) preserving active <script/>
        for case_html in [
            r#"<svg><foreignObject><p><applet><p></p></foreignObject><script/>eval("applet")</script>"#,
            r#"<svg><foreignObject><li><section><li></li></foreignObject><script/>eval("section")</script>"#,
            r#"<svg><foreignObject><rt><div><rt></rt></foreignObject><script/>eval("rt")</script>"#,
            r#"<svg><foreignObject><option><div><option></option></foreignObject><script/>eval("opt")</script>"#,
        ] {
            let mut f = Vec::new();
            audit_vsweb_csp_html("barrier.html", case_html, &mut f);
            assert!(
                f.iter().any(|x| x.rule == "VSWEB_CSP_DYNAMIC_EVAL"),
                "expected active script eval() finding for {case_html}, got: {f:?}"
            );
        }
    }
}
