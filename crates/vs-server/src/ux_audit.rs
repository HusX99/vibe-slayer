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

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_AUDIT_FILE_BYTES: u64 = 4 * 1024 * 1024;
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
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("read_dir {} failed: {e}", dir.display()))?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata {} failed: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            let rel = rel_display(ctx.root, &path);
            if let Some(canon_root) = ctx.canonical_root {
                if let Ok(target) = fs::canonicalize(&path) {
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
                    let exposes_sealed_dir =
                        target_rel == "sealed-deploy" || target_rel.starts_with("sealed-deploy/");
                    if !is_in_sealed_deploy(&rel, ctx.root_is_sealed)
                        && (is_secret_ext(&path) || is_secret_ext(&target) || exposes_sealed_dir)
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
            }
            continue;
        }
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
            }
            children.push(path);
        } else if meta.is_file() {
            out.push(path);
        }
    }
    children.sort();
    for sub in children {
        collect_files(&sub, ctx, out, findings)?;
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
    let file = File::open(path).map_err(|e| format!("cannot open file: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_AUDIT_FILE_BYTES + 1)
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
    let mut cur = 0usize;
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
        let line_offset = line_number_at(stripped_html, css_start).saturating_sub(1);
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

            // Resolve root-relative paths (`/foo`) against `ctx.root`, and relative paths strictly against `html_dir`.
            let candidate = if let Some(rooted) = bare.strip_prefix('/') {
                ctx.root.join(rooted)
            } else {
                html_dir.join(bare)
            };

            if let Some(canon_root) = ctx.canonical_root {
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
                            fix: "Keep all HTML asset references strictly inside the site root."
                                .to_string(),
                        });
                        continue;
                    }
                    if canon_cand.is_file() {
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
            } else if candidate.is_file() {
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
    let mut cursor = 0usize;
    while let Some(abs) = find_next_light_ground(&stripped, cursor) {
        let line_no = line_number_at(&stripped, abs) + line_offset;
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
    mut on_progress: F,
) -> Result<UxAuditReport, String>
where
    F: FnMut(usize, usize, &str),
{
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }

    let base_root = if root.is_file() {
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
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        collect_files(root, &ctx, &mut files, &mut findings)?;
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
    let mut has_animated_hero_bg = false;
    let mut css_sources: Vec<(String, usize, String)> = Vec::new();

    while let Some(path) = pending.pop_front() {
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
        files_scanned += 1;

        if matches!(ext.as_str(), "html" | "htm") {
            if content.contains("data-hero-bg") || content.contains("rb-hero-bg") {
                has_animated_hero_bg = true;
            }
            let mut extra_refs = Vec::new();
            audit_html_file(&ctx, &path, &rel, &content, &mut extra_refs, &mut findings);
            for extra in extra_refs {
                let extra_key = fs::canonicalize(&extra).unwrap_or_else(|_| extra.clone());
                if queued_canon.insert(extra_key) {
                    pending.push_back(extra);
                    total_expected += 1;
                }
            }
            for (line_offset, style_css) in
                extract_embedded_style_blocks(&strip_html_comments(&content))
            {
                css_sources.push((rel.clone(), line_offset, style_css));
            }
            audit_blocking_interstitials(&rel, &content, true, &mut findings);
        } else if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "ts") {
            if content.contains("rb-hero-bg") {
                has_animated_hero_bg = true;
            }
            audit_blocking_interstitials(&rel, &content, false, &mut findings);
        } else if ext == "css" {
            css_sources.push((rel, 0, content));
        }
    }

    let mut first_scrim_loc: Option<(String, Option<usize>)> = None;
    let mut any_tablet_guard = false;
    for (rel, line_offset, content) in css_sources {
        let summary = audit_css_source(&rel, &content, line_offset, &mut findings);
        if first_scrim_loc.is_none() {
            first_scrim_loc = summary.scrim_location;
        }
        if summary.has_tablet_legibility_guard {
            any_tablet_guard = true;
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

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let error_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let ok = error_count == 0 && (!strict || warning_count == 0);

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
}
