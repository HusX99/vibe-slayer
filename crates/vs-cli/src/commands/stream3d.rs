#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use image::{ImageReader, Limits};
use ipnet::IpNet;
use vs_3d::AssetCatalog;
use vs_crypto::{ct_eq, SecretKey32};
use vs_server::{build_3d_router, App3dState, Server3dConfig};
use vs_watermark::decode_frame_rgb_blind;

use super::{kv_row, read_key_file, write_key_file_0600, CmdResult, KeyArgs, RunCtx};

#[derive(Args)]
pub(crate) struct Serve3dArgs {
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
    /// Require valid X-VeilBreak-Verified (VB_VERIFIED_V1) HMAC header on protected 3D API routes (>= 32 UTF-8 bytes; env: VS_VEILBREAK_KEY)
    #[arg(long, env = "VS_VEILBREAK_KEY", hide_env_values = true)]
    pub(crate) require_veilbreak_key: Option<String>,
    /// JPEG frame quality (60..95)
    #[arg(long, default_value_t = 84)]
    jpeg_quality: u8,
}

#[derive(Args)]
pub(crate) struct Trace3dArgs {
    /// Path to leaked PNG/JPEG/WebP screenshot
    #[arg(
        long = "image",
        short = 'i',
        value_name = "IMAGE",
        conflicts_with = "image_pos"
    )]
    image_flag: Option<PathBuf>,
    /// Positional image path (if --image not passed)
    image_pos: Option<PathBuf>,
    #[command(flatten)]
    key_args: KeyArgs,
}

pub(crate) async fn run_serve_3d(args: Serve3dArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let Serve3dArgs {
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
        require_veilbreak_key,
        jpeg_quality,
    } = args;
    let ui = ctx.ui;
    let server_pretty = ui.is_server_pretty();
    ctx.show_banner("serve-3d", true, true);

    let sp_keys = ui.spinner("Keys", "Loading watermark & auth signing keys", true);
    if let Some(ref vb_key) = require_veilbreak_key {
        vs_server::validate_veilbreak_key(vb_key).map_err(|e| (1, e))?;
    }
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
        Some(ref p) => {
            Some(read_key_file(p, key_args.allow_insecure_key_file).map_err(|e| (1, e))?)
        }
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
        catalog
            .register_dir(&path)
            .map_err(|e| (1, e.to_string()))?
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
    let veilbreak_enforced = require_veilbreak_key.is_some();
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
    if let Some(vb_key) = require_veilbreak_key {
        cfg = cfg.with_require_veilbreak_key(vb_key).map_err(|e| (1, e))?;
    }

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
        let mut rows = vec![
            kv_row(ui, "URL", &url, Some(ui.cyan_bold(&url))),
            kv_row(ui, "Models", &models_s, Some(ui.bold(&models_s))),
            kv_row(ui, "API", "GET /v1/models", Some(ui.dim("GET /v1/models"))),
            kv_row(
                ui,
                "Viewer",
                "/v1/embed/vs-3d-viewer.js",
                Some(ui.dim("/v1/embed/vs-3d-viewer.js")),
            ),
            kv_row(ui, "Anti-3DGS", anti_s, None),
            kv_row(ui, "Auth", auth_mode, None),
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

pub(crate) fn run_trace_3d(args: Trace3dArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let Trace3dArgs {
        image_flag,
        image_pos,
        key_args,
    } = args;
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    let image = image_flag
        .or(image_pos)
        .ok_or_else(|| (1, "specify image path (positional or --image)".to_string()))?;
    let wm_key = key_args.resolve_required().map_err(|e| (1, e))?;
    ctx.show_banner("trace-3d", true, false);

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
    sp_img.finish_ok(&format!(
        "{w}x{h} RGB {}",
        ui.dim(&image.display().to_string())
    ));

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
                let mac_s = if wm.verified_mac {
                    "verified"
                } else {
                    "unverified"
                };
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
