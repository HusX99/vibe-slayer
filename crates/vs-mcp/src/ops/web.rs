//! Shared `.vsweb v2` static asset collector & MIME classifier reused by
//! both `vs-cli website` and `vs-mcp seal_website` (zero duplication).

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::ops::fs::open_regular_file_nonblocking;

pub const MAX_WEB_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_WEB_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_WEB_FILE_COUNT: usize = 4096;
pub const MAX_WEB_DEPTH: usize = 32;
pub const MAX_WEB_VISITED_ENTRIES: usize = 65_536;

pub fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs" | "cjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("eot") => "application/vnd.ms-fontobject",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("ogv") => "video/ogg",
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "oga") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("m4a") => "audio/mp4",
        Some("flac") => "audio/flac",
        Some("vtt") => "text/vtt; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("glb") => "model/gltf-binary",
        Some("gltf") => "model/gltf+json",
        _ => "application/octet-stream",
    }
}

fn is_excluded_web_filename(fname_lower: &str, include_sourcemaps: bool) -> bool {
    fname_lower.starts_with('.')
        || (!include_sourcemaps && fname_lower.ends_with(".map"))
        || fname_lower.ends_with(".env")
        || fname_lower.ends_with(".key")
        || fname_lower.ends_with(".vsweb")
        || fname_lower.ends_with(".pem")
        || fname_lower.ends_with(".p8")
        || fname_lower.ends_with(".pk8")
        || fname_lower.ends_with(".ppk")
        || fname_lower.ends_with(".p12")
        || fname_lower.ends_with(".pfx")
        || fname_lower.ends_with(".jks")
        || fname_lower.ends_with(".keystore")
        || fname_lower.ends_with(".kdbx")
        || fname_lower.ends_with(".sqlite")
        || fname_lower.ends_with(".sqlite3")
        || fname_lower.ends_with(".sqlite-wal")
        || fname_lower.ends_with(".sqlite-shm")
        || fname_lower.ends_with(".db")
        || fname_lower.ends_with(".db-wal")
        || fname_lower.ends_with(".db-shm")
        || fname_lower.ends_with(".vsp3")
        || fname_lower.ends_with(".vsp2")
        || fname_lower.ends_with(".vstmp")
        || fname_lower.ends_with(".bans.json")
        || fname_lower.contains(".tfstate")
        || matches!(
            fname_lower,
            "id_rsa"
                | "id_ed25519"
                | "id_ed25519_sk"
                | "id_ecdsa"
                | "id_ecdsa_sk"
                | "id_dsa"
                | "authorized_keys"
                | "keys.json"
                | "bans.json"
        )
}

/// Collect web assets deterministically while enforcing CWE-552 secret exclusion,
/// non-blocking `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` opens, `(dev, ino)` TOCTOU checks,
/// depth/entry/size/count caps, and optional cooperative cancellation.
pub fn collect_web_files_with_progress<F>(
    root: &Path,
    include_sourcemaps: bool,
    on_file: F,
) -> Result<Vec<(String, String, Vec<u8>)>, String>
where
    F: FnMut(usize, &str),
{
    collect_web_files_with_cancel_and_progress(root, include_sourcemaps, None, on_file)
}

/// Same as [`collect_web_files_with_progress`] with cooperative cancellation support.
pub fn collect_web_files_with_cancel_and_progress<F>(
    root: &Path,
    include_sourcemaps: bool,
    cancel: Option<&AtomicBool>,
    mut on_file: F,
) -> Result<Vec<(String, String, Vec<u8>)>, String>
where
    F: FnMut(usize, &str),
{
    let root_meta = fs::symlink_metadata(root).map_err(|e| format!("stat dir failed: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }
    let canon_root =
        fs::canonicalize(root).map_err(|e| format!("canonicalize root failed: {e}"))?;
    let mut out = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut visited_entries: usize = 0;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("web bundle collection cancelled".into());
        }
        let dmeta = fs::symlink_metadata(&dir).map_err(|e| format!("stat dir failed: {e}"))?;
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        let rd = fs::read_dir(&dir).map_err(|e| format!("read_dir failed: {e}"))?;
        let mut entries = Vec::new();
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("web bundle collection cancelled".into());
            }
            visited_entries += 1;
            if visited_entries > MAX_WEB_VISITED_ENTRIES {
                return Err(format!(
                    "web source directory exceeds {MAX_WEB_VISITED_ENTRIES} inspected entry cap"
                ));
            }
            entries.push(entry);
        }
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();
        for entry in entries {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("web bundle collection cancelled".into());
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.starts_with('.')
                    && !name.eq_ignore_ascii_case("node_modules")
                    && !name.eq_ignore_ascii_case("sealed-deploy")
                {
                    if depth >= MAX_WEB_DEPTH {
                        return Err(format!(
                            "web source directory exceeds {MAX_WEB_DEPTH}-level nesting depth cap"
                        ));
                    }
                    subdirs.push((p, depth + 1));
                }
            } else if ft.is_file() {
                // Fail-closed on non-UTF-8 filenames so CWE-552 secret patterns cannot be bypassed.
                let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let fname_lower = fname.to_ascii_lowercase();
                if is_excluded_web_filename(&fname_lower, include_sourcemaps) {
                    continue;
                }
                if out.len() >= MAX_WEB_FILE_COUNT {
                    return Err(format!(
                        "web bundle exceeds {MAX_WEB_FILE_COUNT} file-count cap"
                    ));
                }
                let (file, meta) = open_regular_file_nonblocking(&p, true, "web asset")?;
                let canon_parent = fs::canonicalize(p.parent().unwrap_or(root))
                    .map_err(|_| "cannot verify web asset parent directory".to_string())?;
                if !canon_parent.starts_with(&canon_root) {
                    return Err("web asset parent directory escaped source root".into());
                }
                if meta.len() > MAX_WEB_FILE_BYTES {
                    return Err(format!(
                        "file {} exceeds 16 MiB web bundle per-file cap",
                        p.display()
                    ));
                }
                let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
                file.take(MAX_WEB_FILE_BYTES.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("read {} failed: {e}", p.display()))?;
                if (bytes.len() as u64) > MAX_WEB_FILE_BYTES {
                    return Err(format!(
                        "file {} exceeds 16 MiB web bundle per-file cap",
                        p.display()
                    ));
                }
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                if total_bytes > MAX_WEB_BUNDLE_BYTES {
                    return Err("total web bundle exceeds 128 MiB cap".into());
                }
                let rel = p
                    .strip_prefix(root)
                    .map_err(|e| format!("strip_prefix failed: {e}"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                on_file(out.len() + 1, &rel);
                out.push((rel, guess_content_type(&p).to_string(), bytes));
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
