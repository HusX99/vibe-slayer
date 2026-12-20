#![forbid(unsafe_code)]

pub(crate) mod security;
pub(crate) mod stream3d;
pub(crate) mod vault;
pub(crate) mod web;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use clap::Args;
use vs_crypto::{random_bytes, SecretKey32};
use zeroize::Zeroizing;

use crate::ui::{ProgressReader, Ui};

pub(crate) type CmdResult = Result<(), (u8, String)>;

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

pub(crate) fn read_key_file(path: &Path, allow_insecure: bool) -> Result<SecretKey32, String> {
    // Open once, fstat the open fd for regular file & permissions, and cap reads to 256 bytes.
    let file = File::open(path).map_err(|e| format!("open key file failed: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat key file failed: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "key file {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    if !allow_insecure {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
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
    file.take(256)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read key file failed: {e}"))?;
    SecretKey32::from_hex(raw.trim())
        .map_err(|_| "invalid key file contents: expected 64 hex chars (32 bytes)".into())
}

pub(crate) fn read_bounded_file_with_progress(
    path: &Path,
    max_bytes: u64,
    counter: Option<Arc<AtomicU64>>,
) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("open {} failed: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {} failed: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} must be a regular file", path.display()));
    }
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
    let hex_str = Zeroizing::new(format!("{}\n", hex::encode(key.as_bytes())));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create key file {} failed: {e}", path.display()))?;
    f.write_all(hex_str.as_bytes())
        .map_err(|e| format!("write key file failed: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync key file failed: {e}"))?;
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
