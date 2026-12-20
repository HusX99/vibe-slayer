#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Read;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, ValueEnum};
use ipnet::IpNet;
use vs_crypto::{ct_eq, SecretKey32};
use vs_server::ux_audit::{audit_site_ux_with_progress, Severity as UxSeverity};
use vs_server::web::{
    build_web_router, extract_public_meta_from_html, is_disallowed_public_content_type,
    validate_public_asset_path, GuardMode, WebBundle, WebServerState, MAX_PUBLIC_ASSET_BYTES,
    MAX_PUBLIC_ASSET_COUNT, MAX_TOTAL_PUBLIC_ASSETS_BYTES,
};

use super::{
    build_sarif_210, kv_row, read_bounded_file_with_progress, read_key_file, write_atomic_0600,
    write_key_file_0600, CmdResult, KeyArgs, OutputFormat, RunCtx, SarifItem,
};
use crate::ui::human_bytes;

const MAX_WEB_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WEB_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum GuardModeArg {
    Off,
    Observe,
}

#[derive(Args)]
pub(crate) struct WebsiteArgs {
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
    /// Include `*.map` JavaScript/CSS sourcemaps in the bundle (excluded by default)
    #[arg(long, default_value_t = false)]
    include_sourcemaps: bool,
    /// Explicit opt-in: embed strictly allowlisted, HTML-escaped Open Graph / Twitter / SEO `<head>` tags from `index.html` into the public shell
    #[arg(long, default_value_t = false)]
    public_meta: bool,
    /// Explicit opt-in: allowlist bundle-relative non-code assets (e.g. `og-card.png`, `favicon.ico`, `robots.txt`) to be served unencrypted at `/<path>` (repeatable)
    #[arg(long = "public-assets", value_name = "PATH")]
    public_assets: Vec<String>,
}

#[derive(Args)]
pub(crate) struct ServeArgs {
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
    /// Disable SPA/multi-page fallback to bootstrap shell (serve only `/` and `--public-assets`; return 404 on other routes)
    #[arg(long, default_value_t = false)]
    no_spa_fallback: bool,
    /// Non-blocking guard mode (off | observe)
    #[arg(long, value_enum, default_value_t = GuardModeArg::Observe)]
    mode: GuardModeArg,
    /// Trusted reverse-proxy CIDR ranges for X-Forwarded-For rate limiting (repeatable)
    #[arg(long)]
    trust_proxy: Vec<IpNet>,
    /// Require valid X-VeilBreak-Verified (VB_VERIFIED_V1) HMAC header on `/__vibeslayer/lease` and `/assets/*` (>= 32 UTF-8 bytes; env: VS_VEILBREAK_KEY)
    #[arg(long, env = "VS_VEILBREAK_KEY", hide_env_values = true)]
    pub(crate) require_veilbreak_key: Option<String>,
    /// Explicit opt-in: render strictly allowlisted public `<head>` metadata (Open Graph / Twitter / SEO) from `index.html` in the shell HTML
    #[arg(long, default_value_t = false)]
    public_meta: bool,
    /// Explicit opt-in: serve allowlisted non-code bundle assets unencrypted at `/<path>` (repeatable, e.g. `og-card.png`, `favicon.ico`, `robots.txt`)
    #[arg(long = "public-assets", value_name = "PATH")]
    public_assets: Vec<String>,
}

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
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

#[cfg(test)]
fn collect_web_files(root: &Path) -> Result<Vec<(String, String, Vec<u8>)>, String> {
    collect_web_files_with_progress(root, false, |_, _| {})
}

fn collect_web_files_with_progress<F>(
    root: &Path,
    include_sourcemaps: bool,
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
                    || (!include_sourcemaps && fname_lower.ends_with(".map"))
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

pub(crate) fn run_website(args: WebsiteArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let WebsiteArgs {
        dir,
        out,
        key_args,
        key_out,
        site_id,
        include_sourcemaps,
        public_meta,
        public_assets,
    } = args;
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    // Validate opt-in --public-assets paths upfront fail-closed before touching keys/disk.
    let mut normalized_public_assets = Vec::with_capacity(public_assets.len());
    for raw_p in &public_assets {
        normalized_public_assets.push(validate_public_asset_path(raw_p).map_err(|e| (1, e))?);
    }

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
    ctx.show_banner("website", true, false);
    if pretty {
        let dir_s = dir.display().to_string();
        ui.meta_first("Source", &dir_s, false);
        ui.meta("Site ID", &ui.cyan_bold(&site_id), false);
        ui.rail_blank(false);
    }

    let sp_collect = ui.spinner("Collect", "Scanning static assets", false);
    let files = collect_web_files_with_progress(&dir, include_sourcemaps, |count, rel| {
        sp_collect.set_message(format!("{count} assets {} {rel}", ui.dot()));
    })
    .map_err(|e| (1, e))?;
    let count = files.len();
    let plain_total: u64 = files.iter().map(|(_, _, b)| b.len() as u64).sum();
    sp_collect.finish_ok(&format!(
        "{count} asset(s) {}",
        ui.dim(&format!("({})", human_bytes(plain_total)))
    ));

    // Validate opt-in --public-assets existence, MIME policy, count, and size caps BEFORE sealing.
    if !normalized_public_assets.is_empty() {
        let mut seen = std::collections::HashSet::new();
        let mut total_pub_bytes = 0usize;
        for norm in &normalized_public_assets {
            let Some((_, ct, bytes)) = files
                .iter()
                .find(|(p, _, _)| p.trim_start_matches('/') == norm.as_str())
            else {
                return Err((
                    1,
                    format!("--public-assets path '{norm}' was not found in the source directory"),
                ));
            };
            if is_disallowed_public_content_type(ct) {
                return Err((
                    1,
                    format!("refusing to expose executable content-type '{ct}' for --public-assets '{norm}'"),
                ));
            }
            if bytes.len() > MAX_PUBLIC_ASSET_BYTES {
                return Err((
                    1,
                    format!(
                        "--public-assets '{norm}' exceeds {} byte cap ({} bytes)",
                        MAX_PUBLIC_ASSET_BYTES,
                        bytes.len()
                    ),
                ));
            }
            if seen.insert(norm.as_str()) {
                if seen.len() > MAX_PUBLIC_ASSET_COUNT {
                    return Err((
                        1,
                        format!(
                            "--public-assets exceeds max allowlist size ({MAX_PUBLIC_ASSET_COUNT})"
                        ),
                    ));
                }
                total_pub_bytes = total_pub_bytes.saturating_add(bytes.len());
                if total_pub_bytes > MAX_TOTAL_PUBLIC_ASSETS_BYTES {
                    return Err((
                        1,
                        format!(
                            "total --public-assets exceed {} byte cap",
                            MAX_TOTAL_PUBLIC_ASSETS_BYTES
                        ),
                    ));
                }
            }
        }
    }

    let extracted_meta = if public_meta {
        let html_bytes = files
            .iter()
            .find(|(p, _, _)| p == "index.html")
            .or_else(|| files.iter().find(|(p, _, _)| p == "index.htm"))
            .map(|(_, _, b)| b.as_slice())
            .ok_or_else(|| {
                (
                    1,
                    "--public-meta requires index.html (or index.htm) in the source directory"
                        .to_string(),
                )
            })?;
        let html_str = std::str::from_utf8(html_bytes)
            .map_err(|_| (1, "index.html is not valid UTF-8 for --public-meta".into()))?;
        extract_public_meta_from_html(html_str)
    } else {
        None
    };

    let pb_seal = ui.progress_items("Seal", count as u64, "assets", false);
    let mut bundle =
        WebBundle::seal_files_with_progress(&site_id, master.clone(), files, |done, _tot, rel| {
            pb_seal.set_position(done as u64);
            pb_seal.set_hint(rel);
        })
        .map_err(|e| (1, format!("seal web bundle failed: {e}")))?;
    if extracted_meta.is_some() {
        bundle = bundle.with_public_meta(extracted_meta);
    }
    if !normalized_public_assets.is_empty() {
        bundle = bundle
            .with_public_assets(&normalized_public_assets)
            .map_err(|e| (1, e))?;
    }
    let _ = pb_seal.finish_ok(Some(format!("{count} assets {} AES-256-GCM", ui.dot())));

    let sp_write = ui.spinner("Write", &format!("Writing {}", out.display()), false);
    let bytes = bundle
        .to_bytes()
        .map_err(|e| (1, format!("serialize bundle failed: {e}")))?;
    if let Some(ref ko) = generated_key_out {
        write_key_file_0600(ko, &master).map_err(|e| (1, e))?;
        if !pretty {
            eprintln!(
                "[vibe-slayer] wrote 0600 website master key to {}",
                ko.display()
            );
        }
    }
    write_atomic_0600(&out, &bytes).map_err(|e| (1, format!("write bundle failed: {e}")))?;
    sp_write.finish_ok(&format!(
        "{} {}",
        human_bytes(bytes.len() as u64),
        ui.dim("HMAC-SHA256 authenticated")
    ));

    if let Some(ref ko) = generated_key_out {
        ui.step_ok(
            "Key",
            &format!(
                "0600 master key saved to {}",
                ui.cyan(&ko.display().to_string())
            ),
            false,
        );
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

pub(crate) async fn run_serve(args: ServeArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ServeArgs {
        bundle,
        bind,
        key_args,
        auth_key_file,
        allow_anonymous_public_site,
        no_spa_fallback,
        mode,
        trust_proxy,
        require_veilbreak_key,
        public_meta,
        public_assets,
    } = args;
    let ui = ctx.ui;
    let server_pretty = ui.is_server_pretty();
    ctx.show_banner("serve", true, true);

    let sp_keys = ui.spinner("Keys", "Validating bundle & auth signing keys", true);
    if let Some(ref vb_key) = require_veilbreak_key {
        vs_server::validate_veilbreak_key(vb_key).map_err(|e| (1, e))?;
    }
    for raw_p in &public_assets {
        validate_public_asset_path(raw_p).map_err(|e| (1, e))?;
    }
    let master = key_args.resolve_required().map_err(|e| (1, e))?;
    let auth_key = match auth_key_file {
        Some(ref p) => {
            Some(read_key_file(p, key_args.allow_insecure_key_file).map_err(|e| (1, e))?)
        }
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
            "pass --auth-key-file <PATH> (recommended) or explicit --allow-anonymous-public-site"
                .into(),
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
    let raw =
        read_bounded_file_with_progress(&bundle, MAX_WEB_BUNDLE_BYTES, Some(pb_bundle.counter()))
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
    let veilbreak_enforced = require_veilbreak_key.is_some();
    let mut state = WebServerState::new(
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
    if let Some(vb_key) = require_veilbreak_key {
        state = state
            .with_require_veilbreak_key(vb_key)
            .map_err(|e| (1, e))?;
    }
    if public_meta {
        state = state.with_public_meta_enabled().map_err(|e| (1, e))?;
    }
    // Always call with_public_assets so any baked bundle public_assets hydration error fails closed.
    state = state
        .with_public_assets(&public_assets)
        .map_err(|e| (1, e))?;
    let app = build_web_router(state);
    let sp_bind = ui.spinner("Listener", &format!("Binding http://{bind}"), true);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| (1, format!("bind {bind} failed: {e}")))?;
    let bound = listener.local_addr().unwrap_or(bind);
    let url = format!("http://{bound}");
    sp_bind.finish_ok(&ui.cyan_bold(&url));

    if server_pretty {
        ui.rail_blank(true);
        let assets_s = format!("{asset_count} sealed asset(s)");
        let mut rows = vec![
            kv_row(ui, "URL", &url, Some(ui.cyan_bold(&url))),
            kv_row(ui, "Site ID", &site_id, Some(ui.bold(&site_id))),
            kv_row(ui, "Assets", &assets_s, None),
            kv_row(ui, "Auth", auth_label, None),
            kv_row(ui, "Guard", guard_label, None),
        ];
        if veilbreak_enforced {
            rows.push(kv_row(
                ui,
                "VeilBreak",
                "required (VB_VERIFIED_V1)",
                Some(ui.green_bold("required (VB_VERIFIED_V1)")),
            ));
        }
        rows.push(kv_row(
            ui,
            "Control",
            "Press Ctrl+C to stop",
            Some(ui.dim("Press Ctrl+C to stop")),
        ));
        ui.rail_note("Sealed Web Server Ready", &rows, true);
        ui.rail_blank(true);
    } else {
        eprintln!("[vibe-slayer] serving authenticated .vsweb v2 bundle on http://{bound}");
    }
    if allow_anonymous_public_site && !veilbreak_enforced {
        eprintln!(
            "[vibe-slayer] hint: anonymous public site has no upstream gate; for production, front with VeilBreak (`VEILBREAK_UPSTREAM_SIGN_KEY` on `veilbreak protect --paths /__vibeslayer/lease,/assets`) + `VS_VEILBREAK_KEY` on `vibe-slayer serve`"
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

fn ux_rule_short_description(rule_id: &str) -> &'static str {
    match rule_id {
        "UX_BLOCKING_INTERSTITIAL" => {
            "Blocking interstitial or human-verification gate disrupts normal visitors"
        }
        "UX_BOOT_CARD_FLASH" => "Visible boot-card flash during silent human shield startup",
        "UX_DEFAULT_KINEMATICS_GATE" => {
            "Default kinematics gate blocks visitors before pointer interaction"
        }
        "UX_MISSING_SESSION_CONTINUITY" => {
            "Shield config lacks cross-page session continuity for returning visitors"
        }
        "UX_MISSING_VIEWPORT" => "HTML page is missing a responsive viewport meta tag",
        "UX_CLEAN_ROUTES" => "HTML links reference non-canonical or unsafe route targets",
        "UX_BROKEN_LOCAL_ASSET" => "Referenced local HTML/CSS asset path does not exist",
        "UX_HERO_CONTRAST" => "Hero text contrast falls below WCAG 2.1 AA minimum ratio",
        "UX_TABLET_HERO_CONTRAST" => {
            "Tablet hero text contrast falls below WCAG 2.1 AA minimum ratio"
        }
        "SEC_SYMLINK_ESCAPE" => "Symlink in webroot escapes the audited site root directory",
        "SEC_EXPOSED_SECRETS_IN_WEBROOT" => {
            "Sensitive file or secret material is exposed inside the webroot"
        }
        "SEC_DEV_BYPASS_IN_SHIELD" => {
            "Development bypass flag or hook is enabled in production shield code"
        }
        "AUDIT_UNINSPECTED_FILE" => "File exceeded audit size or decoding limits and was skipped",
        "VSWEB_CSP_INLINE_EVENT_HANDLER" => {
            "Inline HTML event handler or javascript: URI conflicts with .vsweb SHELL_CSP"
        }
        "VSWEB_CSP_EXTERNAL_SUBRESOURCE" => {
            "External subresource or plugin element conflicts with .vsweb SHELL_CSP"
        }
        "VSWEB_CSP_EXTERNAL_CONNECT" => {
            "External fetch/WebSocket/EventSource origin is blocked by .vsweb SHELL_CSP connect-src 'self'"
        }
        "VSWEB_CSP_DYNAMIC_EVAL" => {
            "Dynamic eval, new Function, or WebAssembly compilation is blocked by .vsweb SHELL_CSP"
        }
        _ => "VibeSlayer UX and .vsweb CSP readiness check",
    }
}

pub(crate) fn run_audit_ux(
    path: PathBuf,
    strict: bool,
    format: Option<OutputFormat>,
    ctx: &mut RunCtx<'_>,
) -> CmdResult {
    let ui = ctx.ui;
    let is_sarif = format == Some(OutputFormat::Sarif);
    let is_json = !is_sarif && (format == Some(OutputFormat::Json) || ctx.json);
    let pretty = !is_sarif && !is_json && ctx.is_pretty();

    if pretty {
        ctx.show_banner("audit-ux", true, false);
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

    if is_sarif {
        // `audit_site_ux` emits paths relative to the audited directory (or input file's parent).
        // Resolve each finding against that explicit base so `audit-ux site/index.html` and nested
        // `site/site/page.html` keep accurate checkout-root SARIF URIs.
        let audit_base = if path.is_dir() {
            path.as_path()
        } else {
            path.parent().unwrap_or_else(|| Path::new(""))
        };
        let items: Vec<SarifItem> = report
            .findings
            .iter()
            .map(|f| {
                let raw_f = Path::new(&f.file);
                let resolved_file = if raw_f.is_absolute()
                    || audit_base.as_os_str().is_empty()
                    || audit_base == Path::new(".")
                {
                    f.file.clone()
                } else {
                    audit_base.join(raw_f).to_string_lossy().into_owned()
                };
                SarifItem {
                    rule_id: f.rule.clone(),
                    short_description: ux_rule_short_description(&f.rule).to_string(),
                    level: match f.severity {
                        UxSeverity::Error => "error",
                        UxSeverity::Warning => "warning",
                    },
                    file: resolved_file,
                    line: f.line,
                    message: format!("{} (Fix: {})", f.message, f.fix),
                }
            })
            .collect();
        let sarif = build_sarif_210(&path, &items);
        let s = serde_json::to_string_pretty(&sarif)
            .map_err(|e| (1, format!("sarif encode failed: {e}")))?;
        println!("{s}");
    } else if is_json {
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
                    &format!(
                        "{sev_styled} {} {}",
                        ui.bold(&f.rule),
                        ui.dim(&format!("({loc})"))
                    ),
                    false,
                );
                ui.rail_line(&format!("        {}", f.message), false);
                ui.rail_line(
                    &format!("        {} {}", ui.cyan("fix:"), ui.dim(&f.fix)),
                    false,
                );
            }
        }
        if report.ok {
            ui.rail_blank(false);
            let files_s = format!("{} file(s)", report.files_scanned);
            let counts_s = format!(
                "{} errors {} {} warnings",
                report.error_count,
                ui.dot(),
                report.warning_count
            );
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn collect_web_files_excludes_sealed_deploy_and_key_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vs_collect_web_{nanos}"));
        fs::create_dir_all(dir.join("sealed-deploy")).unwrap();
        fs::write(dir.join("index.html"), "<!doctype html><title>ok</title>").unwrap();
        fs::write(dir.join("app.js"), "console.log(1);").unwrap();
        fs::write(dir.join("app.js.map"), "{\"version\":3}").unwrap();
        fs::write(dir.join("style.css.map"), "{\"version\":3}").unwrap();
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
        let files_with_maps = collect_web_files_with_progress(&dir, true, |_, _| {}).unwrap();
        fs::remove_dir_all(&dir).ok();

        let paths: Vec<&str> = files.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec!["app.js", "index.html"],
            "default bundle must exclude *.map sourcemaps & secrets: {paths:?}"
        );
        let map_paths: Vec<&str> = files_with_maps.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            map_paths,
            vec!["app.js", "app.js.map", "index.html", "style.css.map"],
            "--include-sourcemaps must include *.map while still excluding secrets"
        );
    }

    #[test]
    fn guess_content_type_covers_fonts_media_and_web_assets() {
        assert_eq!(guess_content_type(Path::new("font.woff2")), "font/woff2");
        assert_eq!(guess_content_type(Path::new("font.woff")), "font/woff");
        assert_eq!(guess_content_type(Path::new("font.ttf")), "font/ttf");
        assert_eq!(guess_content_type(Path::new("font.otf")), "font/otf");
        assert_eq!(guess_content_type(Path::new("hero.avif")), "image/avif");
        assert_eq!(guess_content_type(Path::new("anim.gif")), "image/gif");
        assert_eq!(guess_content_type(Path::new("favicon.ico")), "image/x-icon");
        assert_eq!(guess_content_type(Path::new("clip.mp4")), "video/mp4");
        assert_eq!(guess_content_type(Path::new("clip.webm")), "video/webm");
        assert_eq!(guess_content_type(Path::new("track.mp3")), "audio/mpeg");
        assert_eq!(guess_content_type(Path::new("track.ogg")), "audio/ogg");
        assert_eq!(guess_content_type(Path::new("track.wav")), "audio/wav");
        assert_eq!(
            guess_content_type(Path::new("site.webmanifest")),
            "application/manifest+json; charset=utf-8"
        );
        assert_eq!(guess_content_type(Path::new("doc.pdf")), "application/pdf");
        assert_eq!(
            guess_content_type(Path::new("mesh.glb")),
            "model/gltf-binary"
        );
        assert_eq!(
            guess_content_type(Path::new("captions.vtt")),
            "text/vtt; charset=utf-8"
        );
    }
}
