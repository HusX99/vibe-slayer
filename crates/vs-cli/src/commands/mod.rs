#![forbid(unsafe_code)]

pub(crate) mod security;
pub(crate) mod stream3d;
pub(crate) mod vault;
pub(crate) mod web;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use clap::{Args, ValueEnum};
use vibeslayer_core::VERSION;
use vs_crypto::{random_bytes, SecretKey32};
use zeroize::Zeroizing;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    /// Human-readable terminal output (or JSON when --json is set)
    Text,
    /// Machine-readable JSON report
    Json,
    /// OASIS SARIF 2.1.0 report (GitHub Code Scanning compatible)
    Sarif,
}

pub(crate) struct SarifItem {
    pub(crate) rule_id: String,
    pub(crate) short_description: String,
    pub(crate) level: &'static str,
    pub(crate) file: String,
    pub(crate) line: Option<usize>,
    pub(crate) message: String,
}

fn has_unsafe_path_component(p: &Path) -> bool {
    p.components().any(|c| {
        matches!(
            c,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        )
    })
}

pub(crate) fn normalize_sarif_uri(root: &Path, file: &str) -> String {
    let raw_path = Path::new(file);
    let cwd = std::env::current_dir().ok();
    let rebase_against = |base: &Path, target: &Path| -> Option<PathBuf> {
        if let Ok(stripped) = target.strip_prefix(base) {
            if !stripped.as_os_str().is_empty() && !has_unsafe_path_component(stripped) {
                return Some(stripped.to_path_buf());
            }
        }
        if let (Ok(c_base), Ok(c_target)) = (fs::canonicalize(base), fs::canonicalize(target)) {
            if let Ok(stripped) = c_target.strip_prefix(&c_base) {
                if !stripped.as_os_str().is_empty() && !has_unsafe_path_component(stripped) {
                    return Some(stripped.to_path_buf());
                }
            }
        }
        None
    };

    // Prefer checkout-root (CWD)-relative paths for GitHub Code Scanning accuracy (e.g.
    // `scan src/secrets.js --format sarif` or `audit-ux site/index.html --format sarif`),
    // falling back to `root` and failing closed to `file_name()` if outside both or containing `..`.
    // Callers with root-relative findings (e.g. `audit-ux`) resolve them against their explicit
    // base before calling `build_sarif_210`, so we never guess whether `file` already starts with `root`.
    let candidate_path = if raw_path.is_absolute() || has_unsafe_path_component(raw_path) {
        raw_path.to_path_buf()
    } else if let Some(ref c) = cwd {
        c.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    let rel_buf: PathBuf = cwd
        .as_deref()
        .and_then(|c| rebase_against(c, &candidate_path))
        .or_else(|| {
            if !root.is_file() {
                rebase_against(root, &candidate_path)
            } else {
                None
            }
        })
        .or_else(|| {
            if !raw_path.is_absolute() && !has_unsafe_path_component(raw_path) {
                Some(raw_path.to_path_buf())
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            raw_path
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("file"))
        });

    let safe_rel: PathBuf = if has_unsafe_path_component(&rel_buf) {
        rel_buf
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("file"))
    } else {
        rel_buf
    };
    let posix = safe_rel.to_string_lossy().replace('\\', "/");
    let trimmed = posix.trim_start_matches("./").trim_start_matches('/');
    let mut encoded = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        // Strict RFC 3986 path-safe unreserved + slash characters; percent-encode `[` `]` spaces, etc.
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    if encoded.is_empty() {
        "file".to_string()
    } else {
        encoded
    }
}

/// Build an OASIS SARIF v2.1.0 JSON document compatible with GitHub Code Scanning.
pub(crate) fn build_sarif_210(root: &Path, items: &[SarifItem]) -> serde_json::Value {
    let mut rules_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut sorted: Vec<(String, &SarifItem)> = items
        .iter()
        .map(|item| (normalize_sarif_uri(root, &item.file), item))
        .collect();
    sorted.sort_by(|(ua, ia), (ub, ib)| {
        ua.cmp(ub)
            .then_with(|| ia.line.unwrap_or(0).cmp(&ib.line.unwrap_or(0)))
            .then_with(|| ia.rule_id.cmp(&ib.rule_id))
            .then_with(|| ia.message.cmp(&ib.message))
    });

    let mut results = Vec::with_capacity(sorted.len());
    for (uri, item) in sorted {
        rules_map
            .entry(item.rule_id.as_str())
            .or_insert((item.short_description.as_str(), item.level));

        let mut phys = serde_json::json!({
            "artifactLocation": { "uri": uri }
        });
        if let Some(ln) = item.line.filter(|&n| n >= 1) {
            phys["region"] = serde_json::json!({ "startLine": ln });
        }
        results.push(serde_json::json!({
            "ruleId": item.rule_id,
            "level": item.level,
            "message": { "text": item.message },
            "locations": [{ "physicalLocation": phys }]
        }));
    }

    let rules: Vec<serde_json::Value> = rules_map
        .into_iter()
        .map(|(id, (desc, level))| {
            serde_json::json!({
                "id": id,
                "shortDescription": { "text": desc },
                "defaultConfiguration": { "level": level }
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "vibe-slayer",
                    "version": VERSION,
                    "informationUri": "https://github.com/HusX99/vibe-slayer",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

use crate::ui::{ProgressReader, Ui};

pub(crate) type CmdResult = Result<(), (u8, String)>;

/// Return an oracle-safe actionable operator hint for common CLI errors.
/// All vault authentication failures map to a single uniform hint so wrong key,
/// wrong AAD metadata, wrong cipher, and tampered ciphertext stay indistinguishable.
pub(crate) fn oracle_safe_error_hint(msg: &str) -> Option<&'static str> {
    if msg.starts_with("vault authentication failed") {
        Some(
            "Verify that --key-file / VIBESLAYER_KEY, --domain, --asset-id, --context, and file integrity all match the values used during seal.",
        )
    } else if msg.starts_with("missing key:") {
        Some(
            "Generate a 0600 key with `vibe-slayer keygen -o ./vault.key` and pass `--key-file ./vault.key`.",
        )
    } else {
        None
    }
}

pub(crate) struct RunCtx<'a> {
    pub(crate) ui: &'a Ui,
    pub(crate) json: bool,
    pub(crate) no_anim: bool,
    pub(crate) nested: bool,
    pub(crate) banner_shown: &'a mut bool,
}

impl<'a> RunCtx<'a> {
    pub(crate) fn is_pretty(&self) -> bool {
        self.ui.is_pretty()
    }

    pub(crate) fn show_banner(&mut self, subtitle: &str, animate: bool, server_mode: bool) {
        if !self.nested && self.ui.persistent_rail(server_mode) {
            self.ui.banner(subtitle, animate, server_mode);
            *self.banner_shown = true;
        }
    }
}

/// Secure reusable key input flags (`--key-file`, `--key-stdin`, `VIBESLAYER_KEY` env fallback, or `--key`).
#[derive(Args, Debug, Clone)]
pub(crate) struct KeyArgs {
    /// 64-hex-char 32-byte key (prefer --key-file, --key-stdin, or VIBESLAYER_KEY env to avoid argv exposure)
    #[arg(long, conflicts_with_all = ["key_file", "key_stdin"])]
    key: Option<String>,
    /// Read 64-hex-char 32-byte key from a 0600 file
    #[arg(long, conflicts_with_all = ["key", "key_stdin"])]
    key_file: Option<PathBuf>,
    /// Read 64-hex-char 32-byte key from standard input
    #[arg(long, default_value_t = false, conflicts_with_all = ["key", "key_file"])]
    key_stdin: bool,
    /// Allow reading --key-file even if group/other permissions are set on Unix
    #[arg(long, default_value_t = false)]
    pub(crate) allow_insecure_key_file: bool,
}

impl KeyArgs {
    pub(crate) fn resolve_required(&self) -> Result<SecretKey32, String> {
        self.resolve_optional()?.ok_or_else(|| {
            "missing key: pass --key-file <PATH>, --key-stdin, or set VIBESLAYER_KEY".into()
        })
    }

    pub(crate) fn resolve_optional(&self) -> Result<Option<SecretKey32>, String> {
        if let Some(ref path) = self.key_file {
            return read_key_file(path, self.allow_insecure_key_file).map(Some);
        }
        if self.key_stdin {
            let mut line = Zeroizing::new(String::new());
            io::stdin()
                .take(256)
                .read_to_string(&mut line)
                .map_err(|e| format!("read key from stdin failed: {e}"))?;
            return SecretKey32::from_hex(line.trim())
                .map(Some)
                .map_err(|_| "invalid stdin key: expected 64 hex chars (32 bytes)".into());
        }
        if let Some(ref raw) = self.key {
            let zeroed = Zeroizing::new(raw.clone());
            return SecretKey32::from_hex(zeroed.trim())
                .map(Some)
                .map_err(|_| "invalid key: expected 64 hex chars (32 bytes)".into());
        }
        // Fallback to VIBESLAYER_KEY env ONLY when no explicit CLI key flag was passed
        if let Ok(env_val) = std::env::var("VIBESLAYER_KEY") {
            let zeroed = Zeroizing::new(env_val);
            if !zeroed.trim().is_empty() {
                return SecretKey32::from_hex(zeroed.trim()).map(Some).map_err(|_| {
                    "invalid VIBESLAYER_KEY env: expected 64 hex chars (32 bytes)".into()
                });
            }
        }
        Ok(None)
    }
}

pub(crate) fn check_regular_non_symlink(path: &Path, label: &str) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {label} {} failed: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} {} must not be a symlink", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    Ok(meta)
}

pub(crate) fn read_key_file(path: &Path, allow_insecure: bool) -> Result<SecretKey32, String> {
    read_key_file_inner(path, allow_insecure, false)
}

pub(crate) fn read_key_file_strict_no_symlink(path: &Path) -> Result<SecretKey32, String> {
    read_key_file_inner(path, false, true)
}

/// Atomically open a regular file without blocking on FIFOs (and without following symlinks
/// when `reject_symlink` is true) via kernel `O_NONBLOCK | O_NOFOLLOW` on Unix.
pub(crate) fn open_regular_file_nonblocking(
    path: &Path,
    reject_symlink: bool,
    label: &str,
) -> Result<(File, fs::Metadata), String> {
    let pre_meta = if reject_symlink {
        Some(check_regular_non_symlink(path, label)?)
    } else {
        let m = fs::metadata(path)
            .map_err(|e| format!("open {label} {} failed: {e}", path.display()))?;
        if !m.is_file() {
            return Err(format!("{label} {} must be a regular file", path.display()));
        }
        None
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        let mut flags = libc::O_NONBLOCK;
        if reject_symlink {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {label} {} failed: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {label} {} failed: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    #[cfg(unix)]
    if let Some(ref pre) = pre_meta {
        if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
            return Err(format!(
                "{label} {} changed concurrently during open",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok((file, meta))
}

fn read_key_file_inner(
    path: &Path,
    allow_insecure: bool,
    reject_symlink: bool,
) -> Result<SecretKey32, String> {
    let (file, meta) = open_regular_file_nonblocking(path, reject_symlink, "key file")?;
    if meta.len() > 256 {
        return Err(format!(
            "key file {} exceeds 256 byte safety cap ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    #[cfg(unix)]
    if !allow_insecure {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            if reject_symlink {
                return Err(format!(
                    "refusing insecure key file {} (mode {:04o}; run `chmod 600 {}`)",
                    path.display(),
                    mode,
                    path.display()
                ));
            }
            return Err(format!(
                "refusing insecure key file {} (mode {:04o}; run `chmod 600` or pass --allow-insecure-key-file)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = allow_insecure;

    let mut raw = Zeroizing::new(String::new());
    file.take(257)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read key file failed: {e}"))?;
    if raw.len() > 256 {
        return Err(format!(
            "key file {} exceeds 256 byte safety cap",
            path.display()
        ));
    }
    SecretKey32::from_hex(raw.trim())
        .map_err(|_| "invalid key file contents: expected 64 hex chars (32 bytes)".into())
}

pub(crate) fn read_bounded_file_with_progress(
    path: &Path,
    max_bytes: u64,
    counter: Option<Arc<AtomicU64>>,
) -> Result<Vec<u8>, String> {
    read_bounded_file_inner(path, max_bytes, counter, false)
}

pub(crate) fn read_bounded_file_no_symlink(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    read_bounded_file_inner(path, max_bytes, None, true)
}

fn read_bounded_file_inner(
    path: &Path,
    max_bytes: u64,
    counter: Option<Arc<AtomicU64>>,
    reject_symlink: bool,
) -> Result<Vec<u8>, String> {
    let (file, meta) = open_regular_file_nonblocking(path, reject_symlink, "file")?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap ({} bytes)",
            path.display(),
            max_bytes,
            meta.len()
        ));
    }
    let mut out = Vec::with_capacity((meta.len() as usize).min(16 * 1024 * 1024));
    let mut limited = file.take(max_bytes + 1);
    if let Some(c) = counter {
        ProgressReader::new(limited, c)
            .read_to_end(&mut out)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
    } else {
        limited
            .read_to_end(&mut out)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
    }
    if (out.len() as u64) > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap",
            path.display(),
            max_bytes
        ));
    }
    Ok(out)
}

pub(crate) fn write_key_file_0600(path: &Path, key: &SecretKey32) -> Result<(), String> {
    let mut buf = Zeroizing::new([0u8; 65]);
    hex::encode_to_slice(key.as_bytes(), &mut buf[..64])
        .map_err(|e| format!("encode key failed: {e}"))?;
    buf[64] = b'\n';
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!(
                "key file {} already exists; refusing to overwrite",
                path.display()
            )
        } else {
            format!("create key file {} failed: {e}", path.display())
        }
    })?;
    if let Err(e) = f.write_all(&buf[..]).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(format!("write/sync key file failed: {e}"));
    }
    Ok(())
}

/// RAII guard that guarantees sibling temporary files are deleted on ANY error path (Loop 3 MED-12).
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn persist(mut self, target: &Path) -> Result<(), String> {
        if let Some(ref p) = self.path {
            fs::rename(p, target).map_err(|e| format!("atomic rename failed: {e}"))?;
            self.path = None;
        }
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn create_unique_sibling_temp(out_path: &Path) -> Result<(TempFileGuard, File), String> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("out");
    let pid = std::process::id();
    for _ in 0..8 {
        let rand8 = random_bytes::<8>().map_err(|e| format!("rng failed: {e}"))?;
        let candidate = parent.join(format!(".{stem}.{pid}.{}.vstmp", hex::encode(rand8)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(f) => return Ok((TempFileGuard::new(candidate), f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp file failed: {e}")),
        }
    }
    Err("unable to allocate unique temp file".into())
}

pub(crate) fn write_atomic_0600(out_path: &Path, data: &[u8]) -> Result<(), String> {
    let (tmp_guard, mut out_f) = create_unique_sibling_temp(out_path)?;
    out_f
        .write_all(data)
        .map_err(|e| format!("write output failed: {e}"))?;
    out_f
        .sync_all()
        .map_err(|e| format!("sync output failed: {e}"))?;
    drop(out_f);
    tmp_guard.persist(out_path)
}

pub(crate) fn kv_row(
    ui: &Ui,
    key: &str,
    val: &str,
    styled_val: Option<String>,
) -> (String, String) {
    let plain = format!("{key:<11} {val}");
    let formatted = format!(
        "{} {}",
        ui.dim(&format!("{key:<11}")),
        styled_val.unwrap_or_else(|| val.to_string())
    );
    (plain, formatted)
}
