//! Static secret & credential leak scanner for source files and project directories.
//!
//! Shared between `vibeslayer-core::scan` (unconditional, `serde`-only) and
//! `vs-mcp` (adds depth/file/finding caps, separated HIGH-priority retention,
//! cooperative cancellation, and non-blocking `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`
//! file opens on Unix).

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanFinding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_files: usize,
    pub findings: Vec<ScanFinding>,
}

/// Bounded scan configuration used by MCP to guarantee finite time and memory.
#[derive(Debug, Clone, Copy)]
pub struct ScanLimits {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_dirs: usize,
    pub max_entries: usize,
    pub max_findings: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_files: 4096,
            max_dirs: 4096,
            max_entries: 65_536,
            max_findings: 500,
            max_file_bytes: 4 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BoundedScanResult {
    pub report: ScanReport,
    pub total_findings: usize,
    pub truncated: bool,
    pub truncation_reasons: Vec<String>,
    pub cancelled: bool,
}

const RULES: &[(&str, &str, &str)] = &[
    (
        "PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
    ),
    (
        "RSA_PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
    ),
    (
        "EC_PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
    ),
    (
        "OPENSSH_PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
    ),
    (
        "DSA_PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "DSA PRIVATE KEY-----"),
    ),
    (
        "ENCRYPTED_PRIVATE_KEY_PEM",
        "HIGH",
        concat!("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----"),
    ),
    (
        "PGP_PRIVATE_KEY_BLOCK",
        "HIGH",
        concat!("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"),
    ),
    ("AWS_ACCESS_KEY", "HIGH", "AKIA"),
    ("AWS_SESSION_KEY", "HIGH", "ASIA"),
    ("GITHUB_FINE_GRAINED_PAT", "HIGH", "github_pat_"),
    ("GITHUB_PAT", "HIGH", "ghp_"),
    ("GITHUB_OAUTH_TOKEN", "HIGH", "gho_"),
    ("GITHUB_APP_TOKEN", "HIGH", "ghs_"),
    ("GITHUB_USER_TOKEN", "HIGH", "ghu_"),
    ("GITHUB_REFRESH_TOKEN", "HIGH", "ghr_"),
    ("STRIPE_LIVE_SECRET", "HIGH", "sk_live_"),
    ("STRIPE_RESTRICTED_LIVE", "HIGH", "rk_live_"),
    ("ANTHROPIC_API_KEY", "HIGH", "sk-ant-"),
    ("OPENAI_KEY", "MEDIUM", "sk-proj-"),
];

fn is_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".vibeslayer"
            | "dist"
            | ".venv"
            | ".next"
            | "build"
            | "coverage"
            | "vendor"
    )
}

fn is_likely_binary_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "avif"
            | "gif"
            | "ico"
            | "bmp"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "pdf"
            | "zip"
            | "gz"
            | "zst"
            | "xz"
            | "tar"
            | "sqz"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "ogg"
            | "wasm"
            | "glb"
            | "onnx"
            | "gguf"
            | "safetensors"
            | "vsp3"
            | "vsp2"
            | "vsweb"
            | "exe"
            | "dll"
            | "so"
            | "dylib"
            | "a"
            | "o"
            | "rlib"
            | "pyc"
            | "class"
            | "sqlite"
            | "sqlite3"
            | "db"
    )
}

enum ReadOutcome {
    Text { content: String, bytes: u64 },
    BinarySkipped,
    Uninspected,
}

fn read_regular_text_bounded(path: &Path, max_file_bytes: u64) -> ReadOutcome {
    if is_likely_binary_ext(path) {
        return ReadOutcome::BinarySkipped;
    }
    let Ok(pre) = fs::symlink_metadata(path) else {
        return ReadOutcome::Uninspected;
    };
    if pre.file_type().is_symlink() {
        return ReadOutcome::BinarySkipped;
    }
    if !pre.is_file() || pre.len() > max_file_bytes {
        return ReadOutcome::Uninspected;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let Ok(mut file) = opts.open(path) else {
        return ReadOutcome::Uninspected;
    };
    let Ok(meta) = file.metadata() else {
        return ReadOutcome::Uninspected;
    };
    if !meta.is_file() || meta.len() > max_file_bytes {
        return ReadOutcome::Uninspected;
    }
    #[cfg(unix)]
    if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
        return ReadOutcome::Uninspected;
    }
    // Probe first 4 KiB on stack: skip NUL-containing binaries immediately without 4 MiB alloc.
    let mut head = [0u8; 4096];
    let head_len = match file.read(&mut head) {
        Ok(n) => n,
        Err(_) => return ReadOutcome::Uninspected,
    };
    if head[..head_len].contains(&0) {
        return ReadOutcome::BinarySkipped;
    }
    if (head_len as u64) > max_file_bytes {
        return ReadOutcome::Uninspected;
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).clamp(head_len, 1024 * 1024));
    bytes.extend_from_slice(&head[..head_len]);
    let rem_cap = max_file_bytes.saturating_sub(head_len as u64);
    if file
        .take(rem_cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return ReadOutcome::Uninspected;
    }
    let read_len = bytes.len() as u64;
    if read_len > max_file_bytes {
        return ReadOutcome::Uninspected;
    }
    // Decode non-UTF-8 text files lossily (after the 4 KiB NUL binary screen) so Latin-1 /
    // ISO-8859-1 files containing ASCII credentials are still inspected instead of silently skipped.
    let content = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    ReadOutcome::Text {
        content,
        bytes: read_len,
    }
}

fn has_token_left_boundary(line: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = line.as_bytes()[pos - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn match_token_rule(line: &str, rule: &str, needle: &str) -> bool {
    match rule {
        "AWS_ACCESS_KEY" | "AWS_SESSION_KEY" => line.match_indices(needle).any(|(pos, _)| {
            if !has_token_left_boundary(line, pos) {
                return false;
            }
            let tail = &line[pos + 4..];
            tail.len() >= 16
                && tail
                    .bytes()
                    .take(16)
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && !tail
                    .as_bytes()
                    .get(16)
                    .is_some_and(|b| b.is_ascii_alphanumeric())
        }),
        "GITHUB_PAT"
        | "GITHUB_OAUTH_TOKEN"
        | "GITHUB_APP_TOKEN"
        | "GITHUB_USER_TOKEN"
        | "GITHUB_REFRESH_TOKEN" => line.match_indices(needle).any(|(pos, _)| {
            if !has_token_left_boundary(line, pos) {
                return false;
            }
            let tail = &line[pos + needle.len()..];
            tail.len() >= 20 && tail.bytes().take(20).all(|b| b.is_ascii_alphanumeric())
        }),
        "GITHUB_FINE_GRAINED_PAT" => line.match_indices(needle).any(|(pos, _)| {
            if !has_token_left_boundary(line, pos) {
                return false;
            }
            let tail = &line[pos + needle.len()..];
            tail.len() >= 20
                && tail
                    .bytes()
                    .take(20)
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }),
        "STRIPE_LIVE_SECRET" | "STRIPE_RESTRICTED_LIVE" => {
            line.match_indices(needle).any(|(pos, _)| {
                if !has_token_left_boundary(line, pos) {
                    return false;
                }
                let tail = &line[pos + needle.len()..];
                tail.len() >= 16 && tail.bytes().take(16).all(|b| b.is_ascii_alphanumeric())
            })
        }
        "ANTHROPIC_API_KEY" | "OPENAI_KEY" => line.match_indices(needle).any(|(pos, _)| {
            if !has_token_left_boundary(line, pos) {
                return false;
            }
            let tail = &line[pos + needle.len()..];
            tail.len() >= 20
                && tail
                    .bytes()
                    .take(20)
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }),
        _ => line.contains(needle),
    }
}

fn scan_text_into_buckets(
    display_path: &str,
    text: &str,
    high_findings: &mut Vec<ScanFinding>,
    other_findings: &mut Vec<ScanFinding>,
    total_findings: &mut usize,
    max_per_bucket: Option<usize>,
) {
    for (idx, line) in text.lines().enumerate() {
        for (rule, sev, needle) in RULES {
            let matched = match_token_rule(line, rule, needle);
            if matched {
                *total_findings = total_findings.saturating_add(1);
                let bucket = if *sev == "HIGH" {
                    &mut *high_findings
                } else {
                    &mut *other_findings
                };
                if max_per_bucket.is_none_or(|cap| bucket.len() < cap) {
                    bucket.push(ScanFinding {
                        file: display_path.to_string(),
                        line: idx + 1,
                        rule: (*rule).to_string(),
                        severity: (*sev).to_string(),
                    });
                }
            }
        }
    }
}

pub fn scan_path(root: &Path) -> ScanReport {
    scan_path_with_progress(root, |_, _| {})
}

/// Scan a file or directory for hardcoded credentials, invoking
/// `on_file(scanned_count, path)` for each file inspected.
pub fn scan_path_with_progress<F>(root: &Path, mut on_file: F) -> ScanReport
where
    F: FnMut(usize, &Path),
{
    let mut high_findings = Vec::new();
    let mut other_findings = Vec::new();
    let mut total_findings = 0usize;
    let mut scanned_files = 0usize;
    let max_file_bytes = 4 * 1024 * 1024;
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.is_file() {
            if let ReadOutcome::Text { content, .. } =
                read_regular_text_bounded(root, max_file_bytes)
            {
                scan_text_into_buckets(
                    &root.display().to_string(),
                    &content,
                    &mut high_findings,
                    &mut other_findings,
                    &mut total_findings,
                    None,
                );
                scanned_files += 1;
            }
            on_file(scanned_files, root);
        } else if meta.is_dir() {
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let p = entry.path();
                    if ft.is_dir() {
                        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                            if !is_skipped_dir(name) {
                                stack.push(p);
                            }
                        }
                    } else if ft.is_file() {
                        if let ReadOutcome::Text { content, .. } =
                            read_regular_text_bounded(&p, max_file_bytes)
                        {
                            scan_text_into_buckets(
                                &p.display().to_string(),
                                &content,
                                &mut high_findings,
                                &mut other_findings,
                                &mut total_findings,
                                None,
                            );
                            scanned_files += 1;
                        }
                        on_file(scanned_files, &p);
                    }
                }
            }
        }
    }
    high_findings.extend(other_findings);
    ScanReport {
        scanned_files,
        findings: high_findings,
    }
}

/// Bounded, deterministically ordered (`A -> Z`), HIGH-priority-preserving, cooperatively
/// cancellable secret scan for MCP.
pub fn scan_path_bounded(
    root: &Path,
    limits: ScanLimits,
    cancel: Option<&AtomicBool>,
) -> BoundedScanResult {
    let mut high_findings = Vec::new();
    let mut other_findings = Vec::new();
    let mut total_findings = 0usize;
    let mut scanned_files = 0usize;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut total_bytes = 0u64;
    let mut hit_depth = false;
    let mut hit_files = false;
    let mut hit_dirs = false;
    let mut hit_entries = false;
    let mut hit_bytes = false;
    let mut skipped_uninspected = 0usize;
    let mut cancelled = false;

    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            // Never traverse a symlink target
        } else if meta.is_file() {
            match read_regular_text_bounded(root, limits.max_file_bytes) {
                ReadOutcome::Text { content, .. } => {
                    scan_text_into_buckets(
                        &root.display().to_string(),
                        &content,
                        &mut high_findings,
                        &mut other_findings,
                        &mut total_findings,
                        Some(limits.max_findings),
                    );
                    scanned_files = 1;
                }
                ReadOutcome::BinarySkipped => {}
                ReadOutcome::Uninspected => {
                    skipped_uninspected = skipped_uninspected.saturating_add(1);
                }
            }
        } else if meta.is_dir() {
            let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
            while let Some((dir, depth)) = stack.pop() {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    cancelled = true;
                    break;
                }
                if dirs_visited >= limits.max_dirs {
                    hit_dirs = true;
                    break;
                }
                let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
                    skipped_uninspected = skipped_uninspected.saturating_add(1);
                    continue;
                };
                if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                    continue;
                }
                dirs_visited += 1;
                let Ok(rd) = fs::read_dir(&dir) else {
                    skipped_uninspected = skipped_uninspected.saturating_add(1);
                    continue;
                };
                let mut entries = Vec::new();
                for entry_res in rd {
                    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                        cancelled = true;
                        break;
                    }
                    let Ok(entry) = entry_res else {
                        skipped_uninspected = skipped_uninspected.saturating_add(1);
                        continue;
                    };
                    if entries_visited >= limits.max_entries {
                        hit_entries = true;
                        break;
                    }
                    entries_visited += 1;
                    entries.push(entry);
                }
                if cancelled {
                    break;
                }
                entries.sort_by_key(|e| e.file_name());
                let mut subdirs = Vec::new();

                for entry in entries {
                    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                        cancelled = true;
                        break;
                    }
                    let Ok(ft) = entry.file_type() else {
                        skipped_uninspected = skipped_uninspected.saturating_add(1);
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let p = entry.path();
                    if ft.is_dir() {
                        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                            if !is_skipped_dir(name) {
                                if depth >= limits.max_depth {
                                    hit_depth = true;
                                } else if dirs_visited + stack.len() + subdirs.len()
                                    >= limits.max_dirs
                                {
                                    hit_dirs = true;
                                } else {
                                    subdirs.push((p, depth + 1));
                                }
                            }
                        }
                    } else if ft.is_file() {
                        if scanned_files >= limits.max_files {
                            hit_files = true;
                            break;
                        }
                        match read_regular_text_bounded(&p, limits.max_file_bytes) {
                            ReadOutcome::Text { content, bytes } => {
                                if total_bytes.saturating_add(bytes) > limits.max_total_bytes {
                                    hit_bytes = true;
                                    break;
                                }
                                total_bytes = total_bytes.saturating_add(bytes);
                                scan_text_into_buckets(
                                    &p.display().to_string(),
                                    &content,
                                    &mut high_findings,
                                    &mut other_findings,
                                    &mut total_findings,
                                    Some(limits.max_findings),
                                );
                                scanned_files += 1;
                            }
                            ReadOutcome::BinarySkipped => {}
                            ReadOutcome::Uninspected => {
                                skipped_uninspected = skipped_uninspected.saturating_add(1);
                            }
                        }
                    }
                }
                if cancelled || hit_files || hit_bytes || hit_entries {
                    break;
                }
                for sub in subdirs.into_iter().rev() {
                    stack.push(sub);
                }
            }
        }
    } else {
        skipped_uninspected = skipped_uninspected.saturating_add(1);
    }

    let sort_bucket = |bucket: &mut Vec<ScanFinding>| {
        bucket.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.rule.cmp(&b.rule))
        });
    };
    sort_bucket(&mut high_findings);
    sort_bucket(&mut other_findings);

    let mut findings = high_findings;
    if findings.len() < limits.max_findings {
        let remaining = limits.max_findings - findings.len();
        findings.extend(other_findings.into_iter().take(remaining));
    } else {
        findings.truncate(limits.max_findings);
    }

    let mut truncation_reasons = Vec::new();
    if hit_depth {
        truncation_reasons.push(format!("max depth ({}) reached", limits.max_depth));
    }
    if hit_files {
        truncation_reasons.push(format!("max file cap ({}) reached", limits.max_files));
    }
    if hit_dirs {
        truncation_reasons.push(format!("max directory cap ({}) reached", limits.max_dirs));
    }
    if hit_entries {
        truncation_reasons.push(format!("max entry cap ({}) reached", limits.max_entries));
    }
    if hit_bytes {
        truncation_reasons.push("max total bytes scanned reached".into());
    }
    if skipped_uninspected > 0 {
        truncation_reasons.push(format!(
            "{skipped_uninspected} file(s) or dir(s) skipped (oversized or unreadable)"
        ));
    }
    if total_findings > findings.len() {
        truncation_reasons.push(format!(
            "findings capped at {} of {} total",
            findings.len(),
            total_findings
        ));
    }
    let truncated = !truncation_reasons.is_empty();

    BoundedScanResult {
        report: ScanReport {
            scanned_files,
            findings,
        },
        total_findings,
        truncated,
        truncation_reasons,
        cancelled,
    }
}
