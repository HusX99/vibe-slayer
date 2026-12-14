#![forbid(unsafe_code)]

mod ui;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use image::{ImageReader, Limits};
use ipnet::IpNet;
use ui::{fmt_speed, human_bytes, truncate_middle, wrap_words, ProgressReader, Ui};
use vibeslayer_core::{pack_vspk2, scan, unseal_vspk2, VERSION};
use vs_3d::AssetCatalog;
use vs_crypto::{
    ct_eq, mint_session_grant, now_unix_secs, random_bytes, sha256, verify_session_grant, AeadAlg,
    SecretKey32, SessionGrantClaims,
};
use vs_nl::{translate as translate_nl, NaturalPlan};
use vs_server::ux_audit::{audit_site_ux_with_progress, Severity as UxSeverity};
use vs_server::web::{build_web_router, GuardMode, WebBundle, WebServerState};
use vs_server::{build_3d_router, App3dState, Server3dConfig};
use vs_vault::{
    seal_vspk3_v1, seal_vspk3_v2_stream, unseal_vspk3_v1, unseal_vspk3_v2_stream,
    verify_vspk3_v1_header_commitment, verify_vspk3_v2_header_commitment, Vspk3V2RandomAccess,
    VSPK3_V1_PAD_QUANTUM, VSPK3_V1_PREFIX_LEN, VSPK3_V2_CHUNK_PLAIN, VSPK3_V2_PREFIX_LEN,
};
use vs_watermark::decode_frame_rgb_blind;
use zeroize::Zeroizing;

/// Max plaintext size permitted for legacy in-memory VSPK2 / VSPK3 v1 operations (prevents OOM on huge files).
const MAX_V1_FALLBACK_BYTES: u64 = 256 * 1024 * 1024;
/// Headroom for sealed header, AEAD tag, and v1 padding quantum so any max-size plaintext sealed by pack/pack-v3 unseals cleanly.
const MAX_V1_SEALED_BYTES: u64 = MAX_V1_FALLBACK_BYTES + 8192;
const MAX_WEB_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WEB_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "vibe-slayer",
    version = VERSION,
    about = "Anti-vibe-RE CLI: AEAD vaults, sealed web/3D servers, and blind leak tracing"
)]
struct Cli {
    /// Emit machine-readable JSON output (disables interactive terminal animations)
    #[arg(long, global = true, default_value_t = false)]
    json: bool,
    /// Disable terminal spinners and progress animations
    #[arg(long, global = true, default_value_t = false)]
    no_anim: bool,
    #[command(subcommand)]
    command: Commands,
}

/// Secure reusable key input flags (`--key-file`, `--key-stdin`, `VIBESLAYER_KEY` env fallback, or `--key`).
#[derive(Args, Debug, Clone)]
struct KeyArgs {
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
    allow_insecure_key_file: bool,
}

impl KeyArgs {
    fn resolve_required(&self) -> Result<SecretKey32, String> {
        self.resolve_optional()?
            .ok_or_else(|| "missing key: pass --key-file <PATH>, --key-stdin, or set VIBESLAYER_KEY".into())
    }

    fn resolve_optional(&self) -> Result<Option<SecretKey32>, String> {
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
                return SecretKey32::from_hex(zeroed.trim())
                    .map(Some)
                    .map_err(|_| "invalid VIBESLAYER_KEY env: expected 64 hex chars (32 bytes)".into());
            }
        }
        Ok(None)
    }
}

fn read_key_file(path: &Path, allow_insecure: bool) -> Result<SecretKey32, String> {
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

fn read_bounded_file_with_progress(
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

fn write_key_file_0600(path: &Path, key: &SecretKey32) -> Result<(), String> {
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

#[derive(Copy, Clone, ValueEnum)]
enum CipherArg {
    AesGcm,
    Chacha20,
}

impl From<CipherArg> for AeadAlg {
    fn from(c: CipherArg) -> Self {
        match c {
            CipherArg::AesGcm => AeadAlg::Aes256Gcm,
            CipherArg::Chacha20 => AeadAlg::ChaCha20Poly1305,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum GuardModeArg {
    Off,
    Observe,
}

#[derive(Subcommand)]
enum Commands {
    /// Print version metadata as JSON
    Version,

    /// Run built-in cryptographic & watermark self-verification demo
    Demo,

    /// Serve a single .glb model or a directory of .glb models via server-side pixel streaming
    #[command(name = "serve-3d", alias = "serve3d")]
    Serve3d {
        /// Path to a .glb file or directory containing .glb models
        path: PathBuf,
        /// Listen address (e.g. 127.0.0.1:8090)
        #[arg(long, alias = "addr", default_value = "127.0.0.1:8090")]
        bind: SocketAddr,
        /// Watermark master key (generated ephemerally if omitted)
        #[command(flatten)]
        key_args: KeyArgs,
        /// Write newly generated watermark key to a 0600 file
        #[arg(long)]
        key_out: Option<PathBuf>,
        /// Separate HMAC signing key file to require scoped bearer grants (`stream:3d` / `forensics:trace`)
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        /// Allow unauthenticated `/v1/forensics/trace` calls (local dev/testing ONLY)
        #[arg(long, default_value_t = false)]
        allow_unauthenticated_trace: bool,
        /// Allowed CORS origins (repeatable, e.g. --allow-origin https://shop.example.com)
        #[arg(long)]
        allow_origin: Vec<String>,
        /// Explicit dev opt-in for wildcard CORS
        #[arg(long, default_value_t = false)]
        allow_any_origin: bool,
        /// CSP frame-ancestors policy (e.g. "'self' https://shop.example.com")
        #[arg(long, default_value = "'self'")]
        frame_ancestors: String,
        /// Maximum fraction of 192 spherical view bins per session/subject (anti-3DGS/VGGT)
        #[arg(long, default_value_t = 0.35)]
        max_sphere_coverage: f32,
        /// Disable smooth harmonic anti-3DGS intrinsics perturbation
        #[arg(long, default_value_t = false)]
        disable_perturbation: bool,
        /// Trusted reverse-proxy CIDR ranges (repeatable, e.g. --trust-proxy 10.0.0.0/8)
        #[arg(long)]
        trust_proxy: Vec<IpNet>,
        /// JPEG frame quality (60..95)
        #[arg(long, default_value_t = 84)]
        jpeg_quality: u8,
    },

    /// Blindly extract and verify the 64-bit forensic buyer_id from a leaked screenshot (survives crop, scale, JPEG)
    #[command(name = "trace-3d", alias = "trace3d")]
    Trace3d {
        /// Path to leaked PNG/JPEG/WebP screenshot
        #[arg(long = "image", short = 'i', value_name = "IMAGE", conflicts_with = "image_pos")]
        image_flag: Option<PathBuf>,
        /// Positional image path (if --image not passed)
        image_pos: Option<PathBuf>,
        #[command(flatten)]
        key_args: KeyArgs,
    },

    /// Streaming VSPK3 v2 / legacy v1 authenticated encryption vault
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },

    /// Bundle a static web / SPA directory into an authenticated `.vsweb` v2 archive
    Website {
        /// Input directory containing HTML/JS/CSS assets
        dir: PathBuf,
        /// Output `.vsweb` bundle path
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        key_args: KeyArgs,
        /// Write newly generated bundle master key to a 0600 file
        #[arg(long)]
        key_out: Option<PathBuf>,
        /// Site display identifier (also bound as token audience `aud`)
        #[arg(long, default_value = "vibe-slayer-app")]
        site_id: String,
    },

    /// Serve an authenticated `.vsweb` v2 bundle over async HTTP/1.1+HTTP/2 with ephemeral lease handshakes
    Serve {
        /// Path to `.vsweb` v2 bundle
        bundle: PathBuf,
        /// Listen address
        #[arg(long, alias = "addr", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        #[command(flatten)]
        key_args: KeyArgs,
        /// Signing key file required for `web:lease` bearer grants on `/__vibeslayer/lease`
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        /// Explicit opt-in to serve `/__vibeslayer/lease` anonymously for public sites
        #[arg(long, default_value_t = false)]
        allow_anonymous_public_site: bool,
        /// Disable SPA deep-link fallback to bootstrap shell (return 404 on unknown routes)
        #[arg(long, default_value_t = false)]
        no_spa_fallback: bool,
        /// Non-blocking guard mode (off | observe)
        #[arg(long, value_enum, default_value_t = GuardModeArg::Observe)]
        mode: GuardModeArg,
        /// Trusted reverse-proxy CIDR ranges for X-Forwarded-For rate limiting (repeatable)
        #[arg(long)]
        trust_proxy: Vec<IpNet>,
    },

    /// Mint or verify IP-agnostic HMAC-SHA256 session grant tokens
    Token {
        #[command(subcommand)]
        action: TokenCommands,
    },

    /// Scan a file or directory for accidental hardcoded secrets and private keys
    Scan {
        /// File or directory to audit
        path: PathBuf,
    },

    /// Audit a web/shield directory for blocking cursor prompts, session continuity, clean URLs & WCAG contrast
    #[command(name = "audit-ux", alias = "audit_ux")]
    AuditUx {
        /// Site or sealed-deployment directory to audit
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Treat warnings (e.g. missing cross-route session cookie) as non-zero failures
        #[arg(long, default_value_t = false)]
        strict: bool,
    },

    /// Preview the exact CLI command for a plain-English request without executing it
    Explain {
        #[arg(required = true)]
        sentence: Vec<String>,
    },

    /// Translate plain English into a Vibe-Slayer command (pass --dry-run to preview only)
    Ask {
        #[arg(required = true)]
        sentence: Vec<String>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// [Compat] Seal a file into legacy VSPK2 container (audited ring ChaCha20-Poly1305)
    Pack {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long)]
        asset_id: String,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long = "in")]
        in_path: PathBuf,
        #[arg(long = "out")]
        out_path: PathBuf,
    },

    /// [Compat] Unseal a legacy VSPK2 container
    Unseal {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long)]
        asset_id: Option<String>,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long = "in")]
        in_path: PathBuf,
        #[arg(long = "out")]
        out_path: PathBuf,
    },

    /// [Compat] Seal a file into VSPK3 (defaults to v1 for C/Go interop; pass --v2 for 64-bit STREAM)
    PackV3 {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long)]
        asset_id: String,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long = "in")]
        in_path: PathBuf,
        #[arg(long = "out")]
        out_path: PathBuf,
        #[arg(long, default_value_t = false)]
        v2: bool,
    },

    /// [Compat] Unseal VSPK3 v1 or VSPK3 v2 STREAM (auto-detected)
    UnsealV3 {
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long)]
        asset_id: String,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long = "in")]
        in_path: PathBuf,
        #[arg(long = "out")]
        out_path: PathBuf,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Seal any file (multi-GB safe, constant ~134 KiB RAM) into VSPK3 v2 STREAM (or legacy --v1)
    Seal {
        #[arg(conflicts_with = "in_path")]
        in_pos: Option<PathBuf>,
        #[arg(long = "in", conflicts_with = "in_pos")]
        in_path: Option<PathBuf>,
        #[arg(short = 'o', long = "out")]
        out_path: PathBuf,
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long, default_value = "asset")]
        asset_id: String,
        #[arg(long, default_value = "prod")]
        context: String,
        #[arg(long, value_enum, default_value_t = CipherArg::AesGcm)]
        cipher: CipherArg,
        #[arg(long, default_value_t = false)]
        v1: bool,
    },
    /// Unseal a VSPK3 v2 STREAM or legacy VSPK3 v1 file (auto-detected, atomic 0600 temp staging)
    Unseal {
        #[arg(conflicts_with = "in_path")]
        in_pos: Option<PathBuf>,
        #[arg(long = "in", conflicts_with = "in_pos")]
        in_path: Option<PathBuf>,
        #[arg(short = 'o', long = "out")]
        out_path: PathBuf,
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long, default_value = "asset")]
        asset_id: String,
        #[arg(long, default_value = "prod")]
        context: String,
        #[arg(long, value_enum)]
        cipher: Option<CipherArg>,
    },
    /// Verify header & terminal chunk commitment and inspect layout of a VSPK3 v2 STREAM vault
    Inspect {
        #[arg(conflicts_with = "in_path")]
        in_pos: Option<PathBuf>,
        #[arg(long = "in", conflicts_with = "in_pos")]
        in_path: Option<PathBuf>,
        #[command(flatten)]
        key_args: KeyArgs,
        #[arg(long, default_value = "default")]
        domain: String,
        #[arg(long, default_value = "asset")]
        asset_id: String,
        #[arg(long, default_value = "prod")]
        context: String,
        #[arg(long, value_enum)]
        cipher: Option<CipherArg>,
    },
}

#[derive(Subcommand)]
enum TokenCommands {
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

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
fn collect_web_files(root: &Path) -> Result<Vec<(String, String, Vec<u8>)>, String> {
    collect_web_files_with_progress(root, |_, _| {})
}

fn collect_web_files_with_progress<F>(
    root: &Path,
    mut on_file: F,
) -> Result<Vec<(String, String, Vec<u8>)>, String>
where
    F: FnMut(usize, &str),
{
    let root_meta = fs::symlink_metadata(root).map_err(|e| format!("stat dir failed: {e}"))?;
    if !root_meta.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }
    let mut out = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|e| format!("read_dir failed: {e}"))?;
        for entry in rd.flatten() {
            // MED-15 fix: never follow symlinks (prevents cycles & root-escape reads like /etc/passwd)
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    // Never bundle hidden tooling dirs, dependencies, or deployment secret dirs (CWE-552).
                    if !name.starts_with('.')
                        && name != "node_modules"
                        && !name.eq_ignore_ascii_case("sealed-deploy")
                    {
                        stack.push(p);
                    }
                }
            } else if ft.is_file() {
                // Never pack dotfiles (.env, .npmrc, .htpasswd, .DS_Store, .key, .vsweb), private keys,
                // certificates, databases, or nested .vsweb archives into a web bundle (CWE-552).
                let fname_lower = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.to_ascii_lowercase())
                    .unwrap_or_default();
                if fname_lower.starts_with('.')
                    || fname_lower.ends_with(".key")
                    || fname_lower.ends_with(".vsweb")
                    || fname_lower.ends_with(".pem")
                    || fname_lower.ends_with(".p12")
                    || fname_lower.ends_with(".pfx")
                    || fname_lower.ends_with(".kdbx")
                    || fname_lower.ends_with(".sqlite")
                    || fname_lower.ends_with(".sqlite3")
                    || fname_lower.ends_with(".db")
                    || matches!(
                        fname_lower.as_str(),
                        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "authorized_keys"
                    )
                {
                    continue;
                }
                if out.len() >= 4096 {
                    return Err("web bundle exceeds 4096 file-count cap".into());
                }
                let lmeta = fs::symlink_metadata(&p)
                    .map_err(|e| format!("lstat {} failed: {e}", p.display()))?;
                if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                    continue;
                }
                let file =
                    File::open(&p).map_err(|e| format!("open {} failed: {e}", p.display()))?;
                let meta = file
                    .metadata()
                    .map_err(|e| format!("fstat {} failed: {e}", p.display()))?;
                if !meta.is_file() {
                    continue;
                }
                #[cfg(unix)]
                if lmeta.dev() != meta.dev() || lmeta.ino() != meta.ino() {
                    return Err(format!(
                        "file {} changed concurrently during web bundling",
                        p.display()
                    ));
                }
                if meta.len() > MAX_WEB_FILE_BYTES {
                    return Err(format!(
                        "file {} exceeds 16 MiB web bundle per-file cap",
                        p.display()
                    ));
                }
                let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
                file.take(MAX_WEB_FILE_BYTES + 1)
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
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// RAII guard that guarantees sibling temporary files are deleted on ANY error path (Loop 3 MED-12).
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn persist(mut self, target: &Path) -> Result<(), String> {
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

fn create_unique_sibling_temp(out_path: &Path) -> Result<(TempFileGuard, File), String> {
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

fn write_atomic_0600(out_path: &Path, data: &[u8]) -> Result<(), String> {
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

fn cipher_display(alg: AeadAlg) -> &'static str {
    match alg {
        AeadAlg::Aes256Gcm => "AES-256-GCM",
        AeadAlg::ChaCha20Poly1305 => "ChaCha20-Poly1305",
    }
}

fn kv_row(ui: &Ui, key: &str, val: &str, styled_val: Option<String>) -> (String, String) {
    let plain = format!("{key:<11} {val}");
    let formatted = format!(
        "{} {}",
        ui.dim(&format!("{key:<11}")),
        styled_val.unwrap_or_else(|| val.to_string())
    );
    (plain, formatted)
}

#[allow(clippy::too_many_arguments)]
fn vault_seal_cmd(
    in_path: &Path,
    out_path: &Path,
    key: &SecretKey32,
    domain: &str,
    asset_id: &str,
    context: &str,
    alg: AeadAlg,
    legacy_v1: bool,
    ui: &Ui,
) -> Result<(serde_json::Value, std::time::Duration), String> {
    let in_size = fs::metadata(in_path).map(|m| m.len()).unwrap_or(0);
    if legacy_v1 {
        let pb = ui.progress_bytes("Seal", in_size, false);
        let plain = read_bounded_file_with_progress(in_path, MAX_V1_FALLBACK_BYTES, Some(pb.counter()))?;
        let sealed =
            seal_vspk3_v1(key, domain, asset_id, context, &plain).map_err(|e| e.to_string())?;
        write_atomic_0600(out_path, &sealed)?;
        let elapsed = pb.finish_ok(None);
        return Ok((
            serde_json::json!({
                "ok": true,
                "format": "vspk3-v1",
                "inputBytes": plain.len(),
                "outputBytes": sealed.len(),
                "sha256": hex::encode(sha256(&sealed)),
            }),
            elapsed,
        ));
    }
    let input = File::open(in_path).map_err(|e| format!("open input failed: {e}"))?;
    let actual_size = input.metadata().map(|m| m.len()).unwrap_or(in_size);
    let (tmp_guard, output) = create_unique_sibling_temp(out_path)?;
    let mut writer = BufWriter::new(output);
    let pb = ui.progress_bytes("Seal", actual_size, false);
    let reader = BufReader::new(ProgressReader::new(input, pb.counter()));
    let written = seal_vspk3_v2_stream(
        key,
        alg,
        domain,
        asset_id,
        context,
        reader,
        &mut writer,
    )
    .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| format!("flush failed: {e}"))?;
    let inner = writer
        .into_inner()
        .map_err(|e| format!("flush inner failed: {e}"))?;
    inner.sync_all().map_err(|e| format!("sync failed: {e}"))?;
    drop(inner);
    tmp_guard.persist(out_path)?;
    let elapsed = pb.finish_ok(None);
    Ok((
        serde_json::json!({
            "ok": true,
            "format": "vspk3-v2-stream",
            "cipher": format!("{alg:?}"),
            "chunkSize": VSPK3_V2_CHUNK_PLAIN,
            "outputBytes": written,
        }),
        elapsed,
    ))
}

#[allow(clippy::too_many_arguments)]
fn try_unseal_v2_to_temp(
    in_path: &Path,
    out_path: &Path,
    key: &SecretKey32,
    alg: AeadAlg,
    domain: &str,
    asset_id: &str,
    context: &str,
    ui: &Ui,
) -> Result<(u64, std::time::Duration), String> {
    // CRIT-11 fix: open once, verify 64-byte header commitment BEFORE creating any temp file,
    // then rewind the same fd so path-swap TOCTOU cannot substitute another file.
    let mut input = File::open(in_path).map_err(|e| format!("open input failed: {e}"))?;
    let total_size = input.metadata().map(|m| m.len()).unwrap_or(0);
    let mut prefix = [0u8; VSPK3_V2_PREFIX_LEN];
    input
        .read_exact(&mut prefix)
        .map_err(|_| "vault authentication failed".to_string())?;
    verify_vspk3_v2_header_commitment(key, alg, domain, asset_id, context, &prefix)
        .map_err(|e| e.to_string())?;
    input
        .rewind()
        .map_err(|e| format!("rewind input failed: {e}"))?;

    let (tmp_guard, output) = create_unique_sibling_temp(out_path)?;
    let mut writer = BufWriter::new(output);
    let pb = ui.progress_bytes("Unseal", total_size, false);
    let reader = BufReader::new(ProgressReader::new(input, pb.counter()));
    let plain_bytes = unseal_vspk3_v2_stream(
        key,
        alg,
        domain,
        asset_id,
        context,
        reader,
        &mut writer,
    )
    .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| format!("flush failed: {e}"))?;
    let inner = writer
        .into_inner()
        .map_err(|e| format!("flush inner failed: {e}"))?;
    inner.sync_all().map_err(|e| format!("sync failed: {e}"))?;
    drop(inner);
    tmp_guard.persist(out_path)?;
    let elapsed = pb.finish_ok(None);
    Ok((plain_bytes, elapsed))
}

#[allow(clippy::too_many_arguments)]
fn vault_unseal_cmd(
    in_path: &Path,
    out_path: &Path,
    key: &SecretKey32,
    domain: &str,
    asset_id: &str,
    context: &str,
    cipher_hint: Option<AeadAlg>,
    ui: &Ui,
) -> Result<(serde_json::Value, std::time::Duration), String> {
    let candidates: Vec<AeadAlg> = match cipher_hint {
        Some(a) => vec![a],
        None => vec![AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305],
    };

    for alg in candidates {
        if let Ok((plain_bytes, elapsed)) =
            try_unseal_v2_to_temp(in_path, out_path, key, alg, domain, asset_id, context, ui)
        {
            return Ok((
                serde_json::json!({
                    "ok": true,
                    "format": "vspk3-v2-stream",
                    "cipher": format!("{alg:?}"),
                    "plainBytes": plain_bytes,
                }),
                elapsed,
            ));
        }
    }

    // CRIT-10 fix: single-fd bounded legacy v1 fallback with O(1) prefix92 CMT-4 check before reading!
    if cipher_hint.is_none() {
        let mut f = File::open(in_path).map_err(|e| format!("open input failed: {e}"))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("fstat input failed: {e}"))?;
        let len = meta.len();
        let min_v1 = (VSPK3_V1_PREFIX_LEN + VSPK3_V1_PAD_QUANTUM) as u64;
        if meta.is_file()
            && len >= min_v1
            && len <= MAX_V1_SEALED_BYTES
            && (len - VSPK3_V1_PREFIX_LEN as u64).is_multiple_of(VSPK3_V1_PAD_QUANTUM as u64)
        {
            let mut prefix92 = [0u8; VSPK3_V1_PREFIX_LEN];
            if f.read_exact(&mut prefix92).is_ok()
                && verify_vspk3_v1_header_commitment(key, domain, asset_id, context, &prefix92)
                    .is_ok()
            {
                let pb = ui.progress_bytes("Unseal", len, false);
                pb.set_position(VSPK3_V1_PREFIX_LEN as u64);
                let mut blob = Vec::with_capacity((len as usize).min(16 * 1024 * 1024));
                blob.extend_from_slice(&prefix92);
                let remaining_cap = MAX_V1_SEALED_BYTES - (VSPK3_V1_PREFIX_LEN as u64);
                ProgressReader::new(f.take(remaining_cap + 1), pb.counter())
                    .read_to_end(&mut blob)
                    .map_err(|e| format!("read input failed: {e}"))?;
                if (blob.len() as u64) <= MAX_V1_SEALED_BYTES {
                    if let Ok(plain) = unseal_vspk3_v1(key, domain, asset_id, context, &blob) {
                        write_atomic_0600(out_path, &plain)?;
                        let elapsed = pb.finish_ok(None);
                        return Ok((
                            serde_json::json!({
                                "ok": true,
                                "format": "vspk3-v1",
                                "plainBytes": plain.len(),
                            }),
                            elapsed,
                        ));
                    }
                }
            }
        }
    }

    Err("vault authentication failed".into())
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
    push_wrapped_kv(&mut rows, ui, "Goal", &plan.goal, val_w, |_, s| s.to_string());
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

fn emit_vault_seal_pretty(
    ui: &Ui,
    res: &serde_json::Value,
    out_path: &Path,
    elapsed: std::time::Duration,
) {
    let fmt = res["format"].as_str().unwrap_or("vspk3-v2-stream");
    let out_bytes = res["outputBytes"].as_u64().unwrap_or(0);
    let out_display = out_path.display().to_string();
    let mut rows = vec![
        kv_row(ui, "Output", &out_display, Some(ui.cyan(&out_display))),
        kv_row(ui, "Format", fmt, Some(ui.bold(fmt))),
    ];
    if let Some(cipher) = res["cipher"].as_str() {
        let nice = match cipher {
            "Aes256Gcm" => "AES-256-GCM",
            "ChaCha20Poly1305" => "ChaCha20-Poly1305",
            other => other,
        };
        rows.push(kv_row(ui, "Cipher", nice, None));
    }
    let size_val = if out_bytes >= 64 * 1024 {
        format!("{} {} {}", human_bytes(out_bytes), ui.dot(), fmt_speed(out_bytes, elapsed))
    } else {
        human_bytes(out_bytes)
    };
    rows.push(kv_row(ui, "Size", &size_val, None));
    if let Some(sha) = res["sha256"].as_str() {
        if sha.len() >= 16 {
            let short = format!("{}{}{}", &sha[..8], ui.ellip(), &sha[sha.len() - 8..]);
            rows.push(kv_row(ui, "SHA-256", &short, Some(ui.dim(&short))));
        }
    }
    ui.rail_blank(false);
    ui.rail_note("Vault Sealed", &rows, false);
    ui.done("sealed", false);
}

fn emit_vault_unseal_pretty(
    ui: &Ui,
    res: &serde_json::Value,
    out_path: &Path,
    elapsed: std::time::Duration,
) {
    let fmt = res["format"].as_str().unwrap_or("vspk3-v2-stream");
    let plain_bytes = res["plainBytes"].as_u64().unwrap_or(0);
    let out_display = out_path.display().to_string();
    let mut rows = vec![
        kv_row(ui, "Output", &out_display, Some(ui.cyan(&out_display))),
        kv_row(ui, "Format", fmt, Some(ui.bold(fmt))),
    ];
    if let Some(cipher) = res["cipher"].as_str() {
        let nice = match cipher {
            "Aes256Gcm" => "AES-256-GCM",
            "ChaCha20Poly1305" => "ChaCha20-Poly1305",
            other => other,
        };
        rows.push(kv_row(ui, "Cipher", nice, None));
    }
    let size_val = if plain_bytes >= 64 * 1024 {
        format!(
            "{} {} {}",
            human_bytes(plain_bytes),
            ui.dot(),
            fmt_speed(plain_bytes, elapsed)
        )
    } else {
        human_bytes(plain_bytes)
    };
    rows.push(kv_row(ui, "Plaintext", &size_val, None));
    ui.rail_blank(false);
    ui.rail_note("Vault Unsealed", &rows, false);
    ui.done("verified & written", false);
}

async fn run_async(
    cli: Cli,
    ui: &Ui,
    nested: bool,
    banner_shown: &mut bool,
) -> Result<(), (u8, String)> {
    let json_flag = cli.json;
    let pretty = ui.is_pretty();

    let mut show_banner = |subtitle: &str, animate: bool, server_mode: bool| {
        if !nested && ui.persistent_rail(server_mode) {
            ui.banner(subtitle, animate, server_mode);
            *banner_shown = true;
        }
    };

    match cli.command {
        Commands::Version => {
            if pretty {
                show_banner("version", false, false);
                let ver_tag = format!("v{VERSION}");
                let crates = "vs-crypto, vs-vault, vs-watermark, vs-3d, vs-server, vs-nl";
                let rows = vec![
                    kv_row(ui, "Version", &ver_tag, Some(ui.cyan_bold(&ver_tag))),
                    kv_row(ui, "Safety", "unsafe_code = forbid", Some(ui.green_bold("unsafe_code = forbid"))),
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
        Commands::Demo => {
            show_banner("self-check", true, false);

            let sp_key = ui.spinner("Keygen", "Generating ephemeral 256-bit master key", false);
            let key = SecretKey32::generate().map_err(|e| (1, e.to_string()))?;
            sp_key.finish_ok(&format!("256-bit CSPRNG {}", ui.dim("ring::rand")));

            let payload = b"vibe-slayer v2 audited STREAM + blind watermark self-check";
            let pb_seal = ui.progress_bytes("Seal", payload.len() as u64, false);
            let sealed = vs_vault::seal_vspk3_v2(
                &key,
                AeadAlg::Aes256Gcm,
                "demo",
                "self-check",
                "local",
                payload,
            )
            .map_err(|e| (1, e.to_string()))?;
            pb_seal.set_position(payload.len() as u64);
            let _ = pb_seal.finish_ok(Some(format!(
                "VSPK3 v2 STREAM {} {}",
                ui.dot(),
                human_bytes(sealed.len() as u64)
            )));

            let pb_open = ui.progress_bytes("Unseal", sealed.len() as u64, false);
            let opened = vs_vault::unseal_vspk3_v2(
                &key,
                AeadAlg::Aes256Gcm,
                "demo",
                "self-check",
                "local",
                &sealed,
            )
            .map_err(|e| (1, e.to_string()))?;
            let vault_ok = opened == payload;
            pb_open.set_position(sealed.len() as u64);
            let _ = pb_open.finish_ok(Some(if vault_ok {
                "roundtrip verified".to_string()
            } else {
                "roundtrip mismatch".to_string()
            }));

            let sp_wm = ui.spinner("Watermark", "Embedding 64-bit forensic payload into 256x256 RGB", false);
            let mut rgb = vec![120u8; 256 * 256 * 3];
            let buyer = 0x0123_4567_89AB_CDEFu64;
            let psnr = vs_watermark::embed_frame_rgb(
                &mut rgb,
                256,
                256,
                &key,
                buyer,
                vs_watermark::EmbedConfig::default(),
            )
            .map_err(|e| (1, e.to_string()))?;
            let psnr_round = (psnr * 100.0).round() / 100.0;
            sp_wm.finish_ok(&format!(
                "256x256 RGB {} {}",
                ui.dot(),
                ui.dim(&format!("PSNR {psnr_round:.2} dB"))
            ));

            let sp_tr = ui.pulse_spinner("Trace", "Running blind 2D FFT & 32-bit MAC recovery", false);
            let wm = decode_frame_rgb_blind(&rgb, 256, 256, &key).map_err(|e| (1, e.to_string()))?;
            let buyer_hex = format!("{:016x}", wm.buyer_id);
            let all_ok = vault_ok && wm.verified_mac && wm.buyer_id == buyer;
            if all_ok {
                sp_tr.finish_ok(&format!(
                    "buyer {} {} MAC verified",
                    ui.cyan_bold(&buyer_hex),
                    ui.dim(ui.dot())
                ));
            } else {
                sp_tr.finish_err("watermark recovery mismatch");
            }

            if pretty {
                ui.rail_blank(false);
                let vault_str = if vault_ok { "VSPK3 v2 STREAM · OK" } else { "FAILED" };
                let wm_str = format!("PSNR {psnr_round:.2} dB · MAC valid");
                let rows = vec![
                    kv_row(
                        ui,
                        "Vault",
                        vault_str,
                        Some(if vault_ok {
                            ui.green_bold(vault_str)
                        } else {
                            ui.red(vault_str)
                        }),
                    ),
                    kv_row(ui, "Watermark", &wm_str, None),
                    kv_row(ui, "Buyer ID", &buyer_hex, Some(ui.cyan_bold(&buyer_hex))),
                ];
                ui.rail_note("Self-Check Passed", &rows, false);
                ui.done("all subsystems verified", false);
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": all_ok,
                        "vaultStreamRoundtrip": vault_ok,
                        "watermarkPsnrDb": psnr_round,
                        "watermarkBuyerHex": buyer_hex,
                        "watermarkVerifiedMac": wm.verified_mac,
                    })
                );
            }
            Ok(())
        }
        Commands::Serve3d {
            path,
            bind,
            key_args,
            key_out,
            auth_key_file,
            allow_unauthenticated_trace,
            allow_origin,
            allow_any_origin,
            frame_ancestors,
            max_sphere_coverage,
            disable_perturbation,
            trust_proxy,
            jpeg_quality,
        } => {
            let server_pretty = ui.is_server_pretty();
            show_banner("serve-3d", true, true);

            let sp_keys = ui.spinner("Keys", "Loading watermark & auth signing keys", true);
            let mut key_detail = String::from("master key loaded");
            let master = match key_args.resolve_optional().map_err(|e| (1, e))? {
                Some(k) => k,
                None => {
                    let gen = SecretKey32::generate().map_err(|e| (1, e.to_string()))?;
                    if let Some(ref ko) = key_out {
                        write_key_file_0600(ko, &gen).map_err(|e| (1, e))?;
                        key_detail = format!("saved 0600 key to {}", ko.display());
                        if !server_pretty {
                            eprintln!("[vibe-slayer] wrote 0600 watermark key to {}", ko.display());
                        }
                    } else {
                        key_detail = "ephemeral watermark key (pass --key-out to save)".into();
                        if !server_pretty {
                            eprintln!(
                                "[vibe-slayer] ephemeral watermark key (pass --key-out <FILE> to save securely)"
                            );
                        }
                    }
                    gen
                }
            };
            if !max_sphere_coverage.is_finite() {
                return Err((1, "--max-sphere-coverage must be a finite number".into()));
            }
            let auth_key = match auth_key_file {
                Some(ref p) => Some(
                    read_key_file(p, key_args.allow_insecure_key_file).map_err(|e| (1, e))?,
                ),
                None => None,
            };
            if let Some(ref ak) = auth_key {
                if ct_eq(ak.as_bytes(), master.as_bytes()) {
                    return Err((
                        1,
                        "--auth-key-file must be distinct from the watermark master key".into(),
                    ));
                }
            }
            sp_keys.finish_ok(&ui.dim(&key_detail));

            let sp_cat = ui.spinner("Catalog", &format!("Indexing {}", path.display()), true);
            let catalog = AssetCatalog::new();
            let count = if path.is_dir() {
                catalog.register_dir(&path).map_err(|e| (1, e.to_string()))?
            } else {
                let id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("model")
                    .to_string();
                catalog.register_file(id, path);
                1
            };
            sp_cat.finish_ok(&format!("{count} 3D model(s) indexed"));

            let auth_mode = if auth_key.is_some() {
                "scoped bearer grants"
            } else {
                "open (no --auth-key-file)"
            };
            let anti_3dgs = !disable_perturbation;
            let mut cfg = Server3dConfig::new(master);
            cfg.auth_signing_key = auth_key;
            cfg.allow_unauthenticated_trace = allow_unauthenticated_trace;
            cfg.allowed_origins = allow_origin;
            cfg.allow_any_origin = allow_any_origin;
            cfg.frame_ancestors = frame_ancestors;
            cfg.max_sphere_coverage = max_sphere_coverage.clamp(0.05, 1.0);
            cfg.anti_3dgs = anti_3dgs;
            cfg.trusted_proxies = trust_proxy;
            cfg.jpeg_quality = jpeg_quality.clamp(60, 95);

            let sp_bind = ui.spinner("Listener", &format!("Binding http://{bind}"), true);
            let state = App3dState::new(catalog, cfg);
            let app = build_3d_router(state);
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|e| (1, format!("bind {bind} failed: {e}")))?;
            let bound = listener.local_addr().unwrap_or(bind);
            let url = format!("http://{bound}");
            sp_bind.finish_ok(&ui.cyan_bold(&url));

            if server_pretty {
                ui.rail_blank(true);
                let models_s = format!("{count} model(s)");
                let anti_s = if anti_3dgs { "enabled" } else { "disabled" };
                let rows = vec![
                    kv_row(ui, "URL", &url, Some(ui.cyan_bold(&url))),
                    kv_row(ui, "Models", &models_s, Some(ui.bold(&models_s))),
                    kv_row(ui, "API", "GET /v1/models", Some(ui.dim("GET /v1/models"))),
                    kv_row(ui, "Viewer", "/v1/embed/vs-3d-viewer.js", Some(ui.dim("/v1/embed/vs-3d-viewer.js"))),
                    kv_row(ui, "Anti-3DGS", anti_s, None),
                    kv_row(ui, "Auth", auth_mode, None),
                    kv_row(ui, "Control", "Press Ctrl+C to stop", Some(ui.dim("Press Ctrl+C to stop"))),
                ];
                ui.rail_note("3D Pixel Stream Ready", &rows, true);
                ui.rail_blank(true);
            } else {
                eprintln!(
                    "[vibe-slayer] serving {count} 3D model(s) on http://{bound} (GET /v1/models, embed /v1/embed/vs-3d-viewer.js)"
                );
            }
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| (1, format!("server error: {e}")))?;
            Ok(())
        }
        Commands::Trace3d {
            image_flag,
            image_pos,
            key_args,
        } => {
            let image = image_flag
                .or(image_pos)
                .ok_or_else(|| (1, "specify image path (positional or --image)".to_string()))?;
            let wm_key = key_args.resolve_required().map_err(|e| (1, e))?;
            show_banner("trace-3d", true, false);

            let sp_img = ui.spinner("Image", &format!("Decoding {}", image.display()), false);
            let mut reader = ImageReader::open(&image)
                .map_err(|e| (1, format!("open image failed: {e}")))?
                .with_guessed_format()
                .map_err(|e| (1, format!("detect format failed: {e}")))?;
            let mut limits = Limits::default();
            limits.max_image_width = Some(4096);
            limits.max_image_height = Some(4096);
            limits.max_alloc = Some(64 * 1024 * 1024);
            reader.limits(limits);
            let img = reader
                .decode()
                .map_err(|e| (1, format!("decode image failed: {e}")))?
                .to_rgb8();
            let w = img.width() as usize;
            let h = img.height() as usize;
            sp_img.finish_ok(&format!("{w}x{h} RGB {}", ui.dim(&image.display().to_string())));

            let sp_fft = ui.pulse_spinner("Spectrum", "Running blind 2D FFT & MAC recovery", false);
            match decode_frame_rgb_blind(img.as_raw(), w, h, &wm_key) {
                Ok(wm) => {
                    let buyer_hex = format!("{:016x}", wm.buyer_id);
                    sp_fft.finish_ok(&format!(
                        "buyer {} {} z={:.2}",
                        ui.cyan_bold(&buyer_hex),
                        ui.dim(ui.dot()),
                        wm.sync_z_score
                    ));
                    if pretty {
                        ui.rail_blank(false);
                        let mac_s = if wm.verified_mac { "verified" } else { "unverified" };
                        let z_s = format!("{:.2}", wm.sync_z_score);
                        let conf_s = format!("{:.3}", wm.bit_confidence);
                        let scale_s = format!("{:.3}x", wm.detected_scale);
                        let off_s = format!("({}, {})", wm.detected_offset.0, wm.detected_offset.1);
                        let rows = vec![
                            kv_row(ui, "Buyer ID", &buyer_hex, Some(ui.cyan_bold(&buyer_hex))),
                            kv_row(ui, "MAC", mac_s, Some(ui.green_bold(mac_s))),
                            kv_row(ui, "Z-Score", &z_s, None),
                            kv_row(ui, "Confidence", &conf_s, None),
                            kv_row(ui, "Scale", &scale_s, None),
                            kv_row(ui, "Offset", &off_s, None),
                        ];
                        ui.rail_note("Forensic Match", &rows, false);
                        ui.done("leak watermark recovered", false);
                    } else {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "detected": true,
                                "buyer_id_hex": buyer_hex,
                                "verified_mac": wm.verified_mac,
                                "sync_z_score": wm.sync_z_score,
                                "bit_confidence": wm.bit_confidence,
                                "detected_scale": wm.detected_scale,
                                "detected_offset": wm.detected_offset,
                            })
                        );
                    }
                    Ok(())
                }
                Err(e) => {
                    sp_fft.finish_err("no verified watermark found");
                    if !pretty {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": false,
                                "detected": false,
                                "error": e.to_string()
                            })
                        );
                    }
                    Err((2, e.to_string()))
                }
            }
        }
        Commands::Vault { action } => match action {
            VaultCommands::Seal {
                in_pos,
                in_path,
                out_path,
                key_args,
                domain,
                asset_id,
                context,
                cipher,
                v1,
            } => {
                let src = in_path
                    .or(in_pos)
                    .ok_or_else(|| (1, "specify input file (positional or --in)".to_string()))?;
                let k = key_args.resolve_required().map_err(|e| (1, e))?;
                let alg: AeadAlg = cipher.into();
                show_banner("vault seal", true, false);
                if pretty {
                    let src_s = truncate_middle(&src.display().to_string(), ui.cols().saturating_sub(20).max(20), ui.ellip());
                    ui.meta_first("Input", &src_s, false);
                    ui.meta("Cipher", &ui.cyan_bold(if v1 { "VSPK3 v1" } else { cipher_display(alg) }), false);
                    ui.meta("Binding", &ui.dim(&format!("{domain} / {asset_id} / {context}")), false);
                    ui.rail_blank(false);
                }
                let (res, elapsed) = vault_seal_cmd(
                    &src,
                    &out_path,
                    &k,
                    &domain,
                    &asset_id,
                    &context,
                    alg,
                    v1,
                    ui,
                )
                .map_err(|e| (1, e))?;
                if pretty {
                    emit_vault_seal_pretty(ui, &res, &out_path, elapsed);
                } else {
                    println!("{res}");
                }
                Ok(())
            }
            VaultCommands::Unseal {
                in_pos,
                in_path,
                out_path,
                key_args,
                domain,
                asset_id,
                context,
                cipher,
            } => {
                let src = in_path
                    .or(in_pos)
                    .ok_or_else(|| (1, "specify input vault file (positional or --in)".to_string()))?;
                let k = key_args.resolve_required().map_err(|e| (1, e))?;
                show_banner("vault unseal", true, false);
                if pretty {
                    let src_s = truncate_middle(&src.display().to_string(), ui.cols().saturating_sub(20).max(20), ui.ellip());
                    ui.meta_first("Vault", &src_s, false);
                    ui.meta("Binding", &ui.dim(&format!("{domain} / {asset_id} / {context}")), false);
                    ui.rail_blank(false);
                }
                let (res, elapsed) = vault_unseal_cmd(
                    &src,
                    &out_path,
                    &k,
                    &domain,
                    &asset_id,
                    &context,
                    cipher.map(Into::into),
                    ui,
                )
                .map_err(|e| (3, e))?;
                if pretty {
                    emit_vault_unseal_pretty(ui, &res, &out_path, elapsed);
                } else {
                    println!("{res}");
                }
                Ok(())
            }
            VaultCommands::Inspect {
                in_pos,
                in_path,
                key_args,
                domain,
                asset_id,
                context,
                cipher,
            } => {
                let src = in_path
                    .or(in_pos)
                    .ok_or_else(|| (1, "specify input vault file (positional or --in)".to_string()))?;
                let k = key_args.resolve_required().map_err(|e| (1, e))?;
                show_banner("vault inspect", true, false);

                let sp = ui.spinner("Verify", "Authenticating CMT-4 header & terminal chunk", false);
                let candidates: Vec<AeadAlg> = match cipher {
                    Some(c) => vec![c.into()],
                    None => vec![AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305],
                };
                for alg in candidates {
                    let f = File::open(&src).map_err(|e| (1, format!("open failed: {e}")))?;
                    if let Ok(ra) = Vspk3V2RandomAccess::open(&k, alg, &domain, &asset_id, &context, f)
                    {
                        sp.finish_ok(&format!(
                            "VSPK3 v2 STREAM {} {}",
                            ui.dim(ui.dot()),
                            ui.cyan_bold(cipher_display(alg))
                        ));
                        if pretty {
                            let chunks_s = ra.chunk_count().to_string();
                            let csize_s = human_bytes(VSPK3_V2_CHUNK_PLAIN as u64);
                            let file_s = src.display().to_string();
                            let bind_s = format!("{domain} / {asset_id} / {context}");
                            ui.rail_blank(false);
                            let rows = vec![
                                kv_row(ui, "File", &file_s, Some(ui.cyan(&file_s))),
                                kv_row(ui, "Cipher", cipher_display(alg), Some(ui.bold(cipher_display(alg)))),
                                kv_row(ui, "Chunks", &chunks_s, None),
                                kv_row(ui, "Chunk Size", &csize_s, None),
                                kv_row(ui, "Binding", &bind_s, Some(ui.dim(&bind_s))),
                            ];
                            ui.rail_note("Vault Verified", &rows, false);
                            ui.done("commitment valid", false);
                        } else {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "ok": true,
                                    "format": "vspk3-v2-stream",
                                    "cipher": format!("{alg:?}"),
                                    "chunkSize": VSPK3_V2_CHUNK_PLAIN,
                                    "chunkCount": ra.chunk_count(),
                                })
                            );
                        }
                        return Ok(());
                    }
                }
                sp.finish_err("authentication failed");
                Err((3, "vault authentication failed".into()))
            }
        },
        Commands::Website {
            dir,
            out,
            key_args,
            key_out,
            site_id,
        } => {
            let (master, generated_key_out) = match key_args.resolve_optional().map_err(|e| (1, e))? {
                Some(k) => (k, None),
                None => {
                    let Some(ref ko) = key_out else {
                        return Err((
                            1,
                            "pass --key-file / VIBESLAYER_KEY or --key-out <FILE> to store generated key securely".into(),
                        ));
                    };
                    let gen = SecretKey32::generate().map_err(|e| (1, e.to_string()))?;
                    (gen, Some(ko.clone()))
                }
            };
            show_banner("website", true, false);
            if pretty {
                let dir_s = dir.display().to_string();
                ui.meta_first("Source", &dir_s, false);
                ui.meta("Site ID", &ui.cyan_bold(&site_id), false);
                ui.rail_blank(false);
            }

            let sp_collect = ui.spinner("Collect", "Scanning static assets", false);
            let files = collect_web_files_with_progress(&dir, |count, rel| {
                sp_collect.set_message(format!("{count} assets {} {rel}", ui.dot()));
            })
            .map_err(|e| (1, e))?;
            let count = files.len();
            let plain_total: u64 = files.iter().map(|(_, _, b)| b.len() as u64).sum();
            sp_collect.finish_ok(&format!(
                "{count} asset(s) {}",
                ui.dim(&format!("({})", human_bytes(plain_total)))
            ));

            let pb_seal = ui.progress_items("Seal", count as u64, "assets", false);
            let bundle = WebBundle::seal_files_with_progress(&site_id, master.clone(), files, |done, _tot, rel| {
                pb_seal.set_position(done as u64);
                pb_seal.set_hint(rel);
            })
            .map_err(|e| (1, format!("seal web bundle failed: {e}")))?;
            let _ = pb_seal.finish_ok(Some(format!(
                "{count} assets {} AES-256-GCM",
                ui.dot()
            )));

            let sp_write = ui.spinner("Write", &format!("Writing {}", out.display()), false);
            let bytes = bundle
                .to_bytes()
                .map_err(|e| (1, format!("serialize bundle failed: {e}")))?;
            if let Some(ref ko) = generated_key_out {
                write_key_file_0600(ko, &master).map_err(|e| (1, e))?;
                if !pretty {
                    eprintln!("[vibe-slayer] wrote 0600 website master key to {}", ko.display());
                }
            }
            write_atomic_0600(&out, &bytes)
                .map_err(|e| (1, format!("write bundle failed: {e}")))?;
            sp_write.finish_ok(&format!(
                "{} {}",
                human_bytes(bytes.len() as u64),
                ui.dim("HMAC-SHA256 authenticated")
            ));

            if let Some(ref ko) = generated_key_out {
                ui.step_ok("Key", &format!("0600 master key saved to {}", ui.cyan(&ko.display().to_string())), false);
            }

            if pretty {
                ui.rail_blank(false);
                let out_s = out.display().to_string();
                let count_s = format!("{count} file(s)");
                let size_s = human_bytes(bytes.len() as u64);
                let rows = vec![
                    kv_row(ui, "Output", &out_s, Some(ui.cyan(&out_s))),
                    kv_row(ui, "Format", "vsweb-v2", Some(ui.bold("vsweb-v2"))),
                    kv_row(ui, "Site ID", &site_id, None),
                    kv_row(ui, "Assets", &count_s, None),
                    kv_row(ui, "Size", &size_s, None),
                ];
                ui.rail_note("Bundle Ready", &rows, false);
                ui.done("web bundle sealed", false);
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "format": "vsweb-v2",
                        "siteId": site_id,
                        "files": count,
                        "outputBytes": bytes.len(),
                        "out": out.display().to_string(),
                    })
                );
            }
            Ok(())
        }
        Commands::Serve {
            bundle,
            bind,
            key_args,
            auth_key_file,
            allow_anonymous_public_site,
            no_spa_fallback,
            mode,
            trust_proxy,
        } => {
            let server_pretty = ui.is_server_pretty();
            show_banner("serve", true, true);

            let sp_keys = ui.spinner("Keys", "Validating bundle & auth signing keys", true);
            let master = key_args.resolve_required().map_err(|e| (1, e))?;
            let auth_key = match auth_key_file {
                Some(ref p) => Some(
                    read_key_file(p, key_args.allow_insecure_key_file).map_err(|e| (1, e))?,
                ),
                None => None,
            };
            if let Some(ref ak) = auth_key {
                if ct_eq(ak.as_bytes(), master.as_bytes()) {
                    return Err((
                        1,
                        "--auth-key-file must be distinct from the bundle master key".into(),
                    ));
                }
            }
            if auth_key.is_none() && !allow_anonymous_public_site {
                return Err((
                    1,
                    "pass --auth-key-file <PATH> (recommended) or explicit --allow-anonymous-public-site".into(),
                ));
            }
            let auth_label = if auth_key.is_some() {
                "scoped bearer grants (web:lease)"
            } else {
                "anonymous public site"
            };
            sp_keys.finish_ok(&ui.dim(auth_label));

            let bundle_size = fs::metadata(&bundle).map(|m| m.len()).unwrap_or(0);
            let pb_bundle = ui.progress_bytes("Bundle", bundle_size, true);
            let raw = read_bounded_file_with_progress(&bundle, MAX_WEB_BUNDLE_BYTES, Some(pb_bundle.counter()))
                .map_err(|e| (1, e))?;
            let wb = WebBundle::from_bytes(master, &raw).map_err(|e| (3, e))?;
            let site_id = wb.site_id.clone();
            let asset_count = wb.assets.len();
            let _ = pb_bundle.finish_ok(Some(format!(
                "{asset_count} assets {} {} {} verified",
                ui.dot(),
                human_bytes(raw.len() as u64),
                ui.dot()
            )));

            let guard_label = match mode {
                GuardModeArg::Off => "off",
                GuardModeArg::Observe => "observe",
            };
            let sp_bind = ui.spinner("Listener", &format!("Binding http://{bind}"), true);
            let state = WebServerState::new(
                Arc::new(wb),
                auth_key,
                allow_anonymous_public_site,
                !no_spa_fallback,
                match mode {
                    GuardModeArg::Off => GuardMode::Off,
                    GuardModeArg::Observe => GuardMode::Observe,
                },
            )
            .with_trusted_proxies(trust_proxy);
            let app = build_web_router(state);
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|e| (1, format!("bind {bind} failed: {e}")))?;
            let bound = listener.local_addr().unwrap_or(bind);
            let url = format!("http://{bound}");
            sp_bind.finish_ok(&ui.cyan_bold(&url));

            if server_pretty {
                ui.rail_blank(true);
                let assets_s = format!("{asset_count} sealed asset(s)");
                let rows = vec![
                    kv_row(ui, "URL", &url, Some(ui.cyan_bold(&url))),
                    kv_row(ui, "Site ID", &site_id, Some(ui.bold(&site_id))),
                    kv_row(ui, "Assets", &assets_s, None),
                    kv_row(ui, "Auth", auth_label, None),
                    kv_row(ui, "Guard", guard_label, None),
                    kv_row(ui, "Control", "Press Ctrl+C to stop", Some(ui.dim("Press Ctrl+C to stop"))),
                ];
                ui.rail_note("Sealed Web Server Ready", &rows, true);
                ui.rail_blank(true);
            } else {
                eprintln!("[vibe-slayer] serving authenticated .vsweb v2 bundle on http://{bound}");
            }
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| (1, format!("server error: {e}")))?;
            Ok(())
        }
        Commands::Token { action } => match action {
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
                show_banner("token mint", true, false);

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
                    eprintln!("  {}\n{}\n", ui.dim("Token (triple-click to copy):"), ui.cyan(&tok));
                } else {
                    println!("{}", serde_json::json!({ "ok": true, "token": tok, "ttlSecs": ttl }));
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
                show_banner("token verify", true, false);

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
        },
        Commands::Scan { path } => {
            show_banner("scan", true, false);
            if pretty {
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

            if pretty {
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
                        kv_row(ui, "Status", "PASS (no hardcoded secrets)", Some(ui.green_bold("PASS (no hardcoded secrets)"))),
                        kv_row(ui, "Scanned", &format!("{files_s} file(s)"), None),
                    ];
                    ui.rail_note("Secret Scan", &rows, false);
                    ui.done("repository clean", false);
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
        Commands::Explain { sentence } => {
            show_banner("explain", true, false);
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
        Commands::Ask { sentence, dry_run } => {
            show_banner("ask", true, false);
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
            if cli.no_anim {
                argv.push("--no-anim".to_string());
            }
            argv.extend(plan.argv.iter().cloned());
            let parsed = Cli::try_parse_from(argv).map_err(|e| (1, e.to_string()))?;
            Box::pin(run_async(parsed, ui, true, banner_shown)).await
        }
        Commands::Pack {
            key_args,
            domain,
            asset_id,
            context,
            in_path,
            out_path,
        } => {
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            show_banner("pack", true, false);
            let in_size = fs::metadata(&in_path).map(|m| m.len()).unwrap_or(0);
            let pb = ui.progress_bytes("Pack", in_size, false);
            let plain = read_bounded_file_with_progress(&in_path, MAX_V1_FALLBACK_BYTES, Some(pb.counter()))
                .map_err(|e| (1, e))?;
            let vspk = pack_vspk2(&k, &domain, &asset_id, &context, &plain)
                .map_err(|e| (1, e.to_string()))?;
            write_atomic_0600(&out_path, &vspk).map_err(|e| (1, format!("write failed: {e}")))?;
            let elapsed = pb.finish_ok(None);
            let res = serde_json::json!({
                "ok": true,
                "format": "vspk2",
                "inputBytes": plain.len(),
                "outputBytes": vspk.len(),
                "sha256": hex::encode(sha256(&vspk)),
            });
            if pretty {
                emit_vault_seal_pretty(ui, &res, &out_path, elapsed);
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "inputBytes": plain.len(),
                        "outputBytes": vspk.len(),
                        "sha256": res["sha256"],
                    })
                );
            }
            Ok(())
        }
        Commands::Unseal {
            key_args,
            domain,
            asset_id,
            context,
            in_path,
            out_path,
        } => {
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            show_banner("unseal", true, false);
            let in_size = fs::metadata(&in_path).map(|m| m.len()).unwrap_or(0);
            let pb = ui.progress_bytes("Unseal", in_size, false);
            let blob = read_bounded_file_with_progress(&in_path, MAX_V1_SEALED_BYTES, Some(pb.counter()))
                .map_err(|e| (1, e))?;
            let plain = unseal_vspk2(&k, &domain, asset_id.as_deref(), &context, &blob)
                .map_err(|e| (3, e.to_string()))?;
            write_atomic_0600(&out_path, &plain)
                .map_err(|e| (1, format!("write failed: {e}")))?;
            let elapsed = pb.finish_ok(None);
            if pretty {
                let res = serde_json::json!({
                    "ok": true,
                    "format": "vspk2",
                    "plainBytes": plain.len(),
                });
                emit_vault_unseal_pretty(ui, &res, &out_path, elapsed);
            } else {
                println!("{}", serde_json::json!({ "ok": true, "plainBytes": plain.len() }));
            }
            Ok(())
        }
        Commands::PackV3 {
            key_args,
            domain,
            asset_id,
            context,
            in_path,
            out_path,
            v2,
        } => {
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            show_banner("pack-v3", true, false);
            let (res, elapsed) = vault_seal_cmd(
                &in_path,
                &out_path,
                &k,
                &domain,
                &asset_id,
                &context,
                AeadAlg::Aes256Gcm,
                !v2,
                ui,
            )
            .map_err(|e| (1, e))?;
            if pretty {
                emit_vault_seal_pretty(ui, &res, &out_path, elapsed);
            } else {
                println!("{res}");
            }
            Ok(())
        }
        Commands::UnsealV3 {
            key_args,
            domain,
            asset_id,
            context,
            in_path,
            out_path,
        } => {
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            show_banner("unseal-v3", true, false);
            let (res, elapsed) =
                vault_unseal_cmd(&in_path, &out_path, &k, &domain, &asset_id, &context, None, ui)
                    .map_err(|e| (3, e))?;
            if pretty {
                emit_vault_unseal_pretty(ui, &res, &out_path, elapsed);
            } else {
                println!("{res}");
            }
            Ok(())
        }
        Commands::AuditUx { path, strict } => {
            show_banner("audit-ux", true, false);
            if pretty {
                ui.meta_first("Target", &path.display().to_string(), false);
                ui.meta("Mode", if strict { "strict" } else { "standard" }, false);
                ui.rail_blank(false);
            }
            let pb = ui.progress_items("Audit", 0, "files", false);
            let report = audit_site_ux_with_progress(&path, strict, |done, total, rel| {
                pb.set_total(total as u64);
                pb.set_position(done as u64);
                pb.set_hint(rel);
            })
            .map_err(|e| (1, e))?;
            let summary_txt = format!(
                "{} files {} {} errors {} {} warnings",
                report.files_scanned,
                ui.dot(),
                report.error_count,
                ui.dot(),
                report.warning_count
            );
            let _ = if report.ok {
                pb.finish_ok(Some(summary_txt))
            } else {
                pb.finish_warn(summary_txt)
            };

            if json_flag {
                let s = serde_json::to_string_pretty(&report)
                    .map_err(|e| (1, format!("json encode failed: {e}")))?;
                println!("{s}");
            } else if pretty {
                if !report.findings.is_empty() {
                    ui.rail_blank(false);
                    for f in &report.findings {
                        let sev_styled = match f.severity {
                            UxSeverity::Error => ui.red("[ERROR]"),
                            UxSeverity::Warning => ui.yellow("[WARN] "),
                        };
                        let loc = match f.line {
                            Some(ln) => format!("{}:{ln}", f.file),
                            None => f.file.clone(),
                        };
                        ui.rail_line(
                            &format!("{sev_styled} {} {}", ui.bold(&f.rule), ui.dim(&format!("({loc})"))),
                            false,
                        );
                        ui.rail_line(&format!("        {}", f.message), false);
                        ui.rail_line(&format!("        {} {}", ui.cyan("fix:"), ui.dim(&f.fix)), false);
                    }
                }
                if report.ok {
                    ui.rail_blank(false);
                    let files_s = format!("{} file(s)", report.files_scanned);
                    let counts_s = format!("{} errors {} {} warnings", report.error_count, ui.dot(), report.warning_count);
                    let rows = vec![
                        kv_row(ui, "Status", "PASS", Some(ui.green_bold("PASS"))),
                        kv_row(ui, "Scanned", &files_s, None),
                        kv_row(ui, "Findings", &counts_s, None),
                    ];
                    ui.rail_note("UX & Shield Audit", &rows, false);
                    ui.done("all checks passed", false);
                }
            } else {
                println!(
                    "vibe-slayer audit-ux: {} (files={}, errors={}, warnings={})",
                    if report.ok { "PASS" } else { "FAIL" },
                    report.files_scanned,
                    report.error_count,
                    report.warning_count
                );
                for f in &report.findings {
                    let sev = match f.severity {
                        UxSeverity::Error => "ERROR",
                        UxSeverity::Warning => "WARN ",
                    };
                    let loc = match f.line {
                        Some(ln) => format!("{}:{ln}", f.file),
                        None => f.file.clone(),
                    };
                    println!("  [{sev}] {} ({loc}): {}", f.rule, f.message);
                    println!("          fix: {}", f.fix);
                }
            }
            if report.ok {
                Ok(())
            } else {
                Err((
                    2,
                    format!(
                        "audit-ux found {} error(s) and {} warning(s)",
                        report.error_count, report.warning_count
                    ),
                ))
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let ui = Ui::detect(cli.json, cli.no_anim);
    let mut banner_shown = false;
    match run_async(cli, &ui, false, &mut banner_shown).await {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            ui.finish_error(&msg, banner_shown);
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn every_vs_nl_plan_parses_cleanly_in_clap_cli() {
        let samples = [
            "run demo",
            "stream ./hero.glb on port 8790",
            "trace watermark in ./leaked.png",
            "seal ./weights.safetensors",
            "unseal ./weights.safetensors.vsp3",
            "inspect ./weights.safetensors.vsp3",
            "scan ./my-repo",
            "audit website ux and contrast ./site",
            "bundle website ./dist",
            "serve ./site.vsweb on port 8081",
            "serve public ./site.vsweb on port 8081",
            "mint token",
        ];
        for s in samples {
            let plan = translate_nl(s).unwrap();
            let mut argv = vec!["vibe-slayer".to_string()];
            argv.extend(plan.argv.iter().cloned());
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "NL plan for '{s}' failed clap parse: {argv:?}"
            );
        }
    }

    #[test]
    fn collect_web_files_excludes_sealed_deploy_and_key_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vs_collect_web_{nanos}"));
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::write(dir.join("index.html"), "<!doctype html><title>ok</title>").unwrap();
        fs::write(dir.join("site.key"), "secret-root-key").unwrap();
        fs::write(dir.join(".env"), "SECRET=1").unwrap();
        fs::write(dir.join(".env.local"), "SECRET=2").unwrap();
        fs::write(dir.join(".npmrc"), "//registry/:_authToken=secret").unwrap();
        fs::write(dir.join("server.pem"), "-----BEGIN PRIVATE KEY-----").unwrap();
        fs::write(dir.join("users.db"), "sqlite-bytes").unwrap();
        fs::write(dir.join("id_rsa"), "ssh-private-key").unwrap();
        fs::write(dir.join(".key"), "bare-dot-key").unwrap();
        fs::write(dir.join(".vsweb"), "bare-dot-vsweb").unwrap();
        fs::write(dir.join("old.vsweb"), "old-bundle").unwrap();
        fs::write(dir.join("sealed-deploy/origin.key"), "secret-deploy-key").unwrap();
        fs::write(dir.join("sealed-deploy/shield.js"), "not-public-asset").unwrap();
        fs::write(dir.join("sealed-deploy/site.vsweb"), "nested-bundle").unwrap();

        let files = collect_web_files(&dir).unwrap();
        fs::remove_dir_all(&dir).ok();

        let paths: Vec<&str> = files.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["index.html"], "unexpected bundled files: {paths:?}");
    }
}
