#![forbid(unsafe_code)]

pub(crate) mod security;
pub(crate) mod stream3d;
pub(crate) mod vault;
pub(crate) mod web;

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use clap::{Args, ValueEnum};
use vs_crypto::SecretKey32;
pub(crate) use vs_mcp::ops::fs::{
    create_unique_sibling_temp, open_regular_file_nonblocking, oracle_safe_error_hint,
    read_bounded_file_no_symlink, read_key_file, read_key_file_strict_no_symlink,
    write_atomic_0600, write_key_file_0600,
};
#[cfg(test)]
pub(crate) use vs_mcp::ops::sarif::normalize_sarif_uri;
pub(crate) use vs_mcp::ops::sarif::{build_sarif_210, SarifItem};
use zeroize::Zeroizing;

use crate::ui::{ProgressReader, Ui};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    /// Human-readable terminal output (or JSON when --json is set)
    Text,
    /// Machine-readable JSON report
    Json,
    /// OASIS SARIF 2.1.0 report (GitHub Code Scanning compatible)
    Sarif,
}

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

pub(crate) fn read_bounded_file_with_progress(
    path: &Path,
    max_bytes: u64,
    counter: Option<Arc<AtomicU64>>,
) -> Result<Vec<u8>, String> {
    let (file, meta) = open_regular_file_nonblocking(path, false, "file")?;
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
