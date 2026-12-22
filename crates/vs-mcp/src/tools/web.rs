//! Web bundling (`vs_seal_website`, write-gated) and 3D forensic watermark tracing (`vs_trace_3d`, RO).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use image::{ImageReader, Limits};
use serde::Deserialize;
use serde_json::{json, Value};
use vs_crypto::SecretKey32;
use vs_server::lookup_3d_audit_log;
use vs_server::web::{
    extract_public_meta_from_html, is_disallowed_public_content_type, validate_public_asset_path,
    WebBundle, MAX_PUBLIC_ASSET_BYTES, MAX_PUBLIC_ASSET_COUNT, MAX_TOTAL_PUBLIC_ASSETS_BYTES,
};
use vs_watermark::decode_frame_rgb_blind;

use crate::ops::fs::{create_unique_sibling_temp, write_key_file_0600};
use crate::ops::web::collect_web_files_with_cancel_and_progress;
use crate::protocol::CallToolResult;
use crate::sanitize::{is_disallowed_control_or_bidi, sanitize_untrusted_text};
use crate::tools::{resolve_mcp_key, resolve_mcp_key_with_path, ToolContext};

const MAX_TRACE_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace3dArgs {
    image: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    audit_log: Option<String>,
    #[serde(default = "default_max_matches")]
    max_matches: usize,
}

fn default_max_matches() -> usize {
    25
}

pub fn call_trace_3d(ctx: &ToolContext, raw: Value, cancel: &Arc<AtomicBool>) -> CallToolResult {
    let args: Trace3dArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_trace_3d parameters (expected image, optional key_file, audit_log, max_matches).",
                None,
            );
        }
    };
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_trace_3d was cancelled", None);
    }
    let wm_key = match resolve_mcp_key(ctx, args.key_file.as_deref()) {
        Ok(k) => k,
        Err(err) => return err,
    };
    let (img_canon, _) = match ctx.jail.resolve_existing_file(&args.image) {
        Ok(v) => v,
        Err(e) => return CallToolResult::tool_error(e.code(), e.message(), None),
    };
    let audit_log_canon = match args.audit_log.as_deref() {
        Some(lp) => match ctx.jail.resolve_existing_file(lp) {
            Ok((c, _)) => Some(c),
            Err(e) => return CallToolResult::tool_error(e.code(), e.message(), None),
        },
        None => None,
    };

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_trace_3d was cancelled", None);
    }
    // Read image via O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC bounded confined opener.
    let img_bytes = match ctx
        .jail
        .read_bounded_file_confined(&img_canon, MAX_TRACE_IMAGE_BYTES)
    {
        Ok(b) => b,
        Err(e) => {
            let code = if e.contains("cap") {
                "LIMIT_EXCEEDED"
            } else {
                "INVALID_PARAMS"
            };
            return CallToolResult::tool_error(code, e, None);
        }
    };
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_trace_3d was cancelled", None);
    }
    let mut reader = match ImageReader::new(Cursor::new(img_bytes)).with_guessed_format() {
        Ok(r) => r,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Failed to detect image format (expected PNG, JPEG, or WebP).",
                None,
            );
        }
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(MAX_TRACE_IMAGE_BYTES);
    reader.limits(limits);

    let img = match reader.decode() {
        Ok(d) => d.into_rgb8(),
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Failed to decode image (invalid image or exceeds 4096x4096 / 64 MiB limit).",
                None,
            );
        }
    };
    let w = img.width() as usize;
    let h = img.height() as usize;

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_trace_3d was cancelled", None);
    }

    match decode_frame_rgb_blind(img.as_raw(), w, h, &wm_key) {
        Ok(wm) => {
            let buyer_hex = format!("{:016x}", wm.buyer_id);
            let mut out = json!({
                "ok": true,
                "detected": true,
                "buyer_id_hex": buyer_hex,
                "verified_mac": wm.verified_mac,
                "sync_z_score": wm.sync_z_score,
                "bit_confidence": wm.bit_confidence,
                "detected_scale": wm.detected_scale,
                "detected_offset": [wm.detected_offset.0, wm.detected_offset.1],
            });
            if let Some(ref lp) = audit_log_canon {
                if cancel.load(Ordering::Acquire) {
                    return CallToolResult::tool_error(
                        "CANCELLED",
                        "vs_trace_3d was cancelled",
                        None,
                    );
                }
                if let Err(e) = ctx.jail.verify_post_open_confined(lp) {
                    return CallToolResult::tool_error(e.code(), e.message(), None);
                }
                let cap = args.max_matches.clamp(1, 100);
                match lookup_3d_audit_log(lp, &buyer_hex, cap) {
                    Ok(lookup) => {
                        if let Err(e) = ctx.jail.verify_post_open_confined(lp) {
                            return CallToolResult::tool_error(e.code(), e.message(), None);
                        }
                        let safe_matches: Vec<Value> = lookup
                            .matches
                            .into_iter()
                            .map(|m| {
                                json!({
                                    "ts": m.ts,
                                    "sub": sanitize_untrusted_text(&m.sub, 128),
                                    "asset_id": sanitize_untrusted_text(&m.asset_id, 128),
                                    "session_id": sanitize_untrusted_text(&m.session_id, 128),
                                    "buyer_id_hex": sanitize_untrusted_text(&m.buyer_id_hex, 32),
                                })
                            })
                            .collect();
                        out["attribution"] = Value::Array(safe_matches);
                        out["total_matches"] = json!(lookup.total_matches);
                        out["skipped_lines"] = json!(lookup.skipped_lines);
                    }
                    Err(_) => {
                        return CallToolResult::tool_error(
                            "INVALID_PARAMS",
                            "Failed to read 3D JSONL audit log.",
                            None,
                        );
                    }
                }
            }
            match CallToolResult::success(out) {
                Ok(ok) => ok,
                Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
            }
        }
        Err(_) => CallToolResult::tool_error(
            "NO_WATERMARK",
            "No verified 64-bit forensic watermark detected in image.",
            Some("Confirm the watermark key_file matches the serve-3d instance and the crop is not overly degraded."),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealWebsiteArgs {
    dir: String,
    out: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    key_out: Option<String>,
    #[serde(default = "default_site_id")]
    site_id: String,
    #[serde(default)]
    include_sourcemaps: bool,
    #[serde(default)]
    public_meta: bool,
    #[serde(default)]
    public_assets: Vec<String>,
    #[serde(default)]
    overwrite: bool,
}

fn default_site_id() -> String {
    "vibe-slayer-app".into()
}

pub fn call_seal_website(
    ctx: &ToolContext,
    raw: Value,
    cancel: &Arc<AtomicBool>,
) -> CallToolResult {
    let args: SealWebsiteArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_seal_website parameters (expected dir, out, optional key_file|key_out, site_id, include_sourcemaps, public_meta, public_assets, overwrite).",
                None,
            );
        }
    };
    if args.key_file.is_some() && args.key_out.is_some() {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "Specify either key_file (reuse existing key) or key_out (generate new 0600 key), not both.",
            None,
        );
    }
    let clean_site_id = sanitize_untrusted_text(&args.site_id, 128);
    if clean_site_id.is_empty() || clean_site_id != args.site_id.trim() || args.site_id.len() > 128
    {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "site_id must be 1..=128 printable characters with no control or bidi characters.",
            None,
        );
    }
    if args.public_assets.len() > MAX_PUBLIC_ASSET_COUNT {
        return CallToolResult::tool_error(
            "LIMIT_EXCEEDED",
            format!("public_assets exceeds max allowlist size ({MAX_PUBLIC_ASSET_COUNT})"),
            None,
        );
    }

    let mut normalized_public_assets = Vec::with_capacity(args.public_assets.len());
    for raw_p in &args.public_assets {
        if raw_p.is_empty() || raw_p.len() > 512 || raw_p.chars().any(is_disallowed_control_or_bidi)
        {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "public_assets entries must be printable relative paths without control or bidi characters.",
                None,
            );
        }
        match validate_public_asset_path(raw_p) {
            Ok(norm) => normalized_public_assets.push(norm),
            Err(_) => {
                return CallToolResult::tool_error(
                    "INVALID_PARAMS",
                    "public_assets contains an invalid or disallowed path.",
                    None,
                );
            }
        }
    }

    let (dir_canon, _) = match ctx.jail.resolve_existing_dir(&args.dir) {
        Ok(v) => v,
        Err(e) => return CallToolResult::tool_error(e.code(), e.message(), None),
    };
    let out_target = match ctx.jail.resolve_write_target(&args.out, args.overwrite) {
        Ok(v) => v,
        Err(e) => {
            let code = if e.message().contains("already exists") {
                "ALREADY_EXISTS"
            } else {
                e.code()
            };
            return CallToolResult::tool_error(code, e.message(), None);
        }
    };

    let (master, generated_key_target) = if let Some(ref ko) = args.key_out {
        let ko_target = match ctx.jail.resolve_write_target(ko, false) {
            Ok(v) => v,
            Err(e) => {
                let code = if e.message().contains("already exists") {
                    "ALREADY_EXISTS"
                } else {
                    e.code()
                };
                return CallToolResult::tool_error(
                    code,
                    e.message(),
                    Some("Pick a new key_out path or pass key_file to reuse an existing key."),
                );
            }
        };
        if out_target.path == ko_target.path {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "out and key_out must not refer to the same file",
                None,
            );
        }
        if ko_target.path.starts_with(&dir_canon) {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "key_out must be placed outside the source static site directory",
                Some("Store key files in a sibling directory (e.g. ./site.key) outside dir."),
            );
        }
        let gen = match SecretKey32::generate() {
            Ok(k) => k,
            Err(_) => {
                return CallToolResult::tool_error(
                    "INTERNAL",
                    "CSPRNG key generation failed",
                    None,
                );
            }
        };
        (gen, Some(ko_target))
    } else {
        match resolve_mcp_key_with_path(ctx, args.key_file.as_deref()) {
            Ok((_k, Some(kc))) if kc == out_target.path => {
                return CallToolResult::tool_error(
                    "INVALID_PARAMS",
                    "out must not overwrite the active key_file",
                    None,
                );
            }
            Ok((_k, Some(kc))) if kc.starts_with(&dir_canon) => {
                return CallToolResult::tool_error(
                    "INVALID_PARAMS",
                    "key_file must be placed outside the source static site directory",
                    Some(
                        "Move key files outside dir so credentials are never bundled into .vsweb.",
                    ),
                );
            }
            Ok((k, _)) => (k, None),
            Err(err) => return err,
        }
    };

    let files = match collect_web_files_with_cancel_and_progress(
        &dir_canon,
        args.include_sourcemaps,
        Some(cancel.as_ref()),
        |_, _| {},
    ) {
        Ok(f) => f,
        Err(e) => {
            if cancel.load(Ordering::Acquire) {
                return CallToolResult::tool_error(
                    "CANCELLED",
                    "vs_seal_website was cancelled",
                    None,
                );
            }
            let (code, safe_err) = if e.contains("cap") {
                (
                    "LIMIT_EXCEEDED",
                    "Web source directory exceeded per-file, count, depth, or 128 MiB total cap.",
                )
            } else {
                (
                    "INVALID_PARAMS",
                    "Failed to collect static web assets from source directory.",
                )
            };
            return CallToolResult::tool_error(code, safe_err, None);
        }
    };
    let count = files.len();

    if !normalized_public_assets.is_empty() {
        let mut seen = HashSet::new();
        let mut total_pub_bytes = 0usize;
        for norm in &normalized_public_assets {
            let Some((_, ct, bytes)) = files
                .iter()
                .find(|(p, _, _)| p.trim_start_matches('/') == norm.as_str())
            else {
                return CallToolResult::tool_error(
                    "INVALID_PARAMS",
                    format!("public_assets path '{norm}' was not found in the source directory"),
                    None,
                );
            };
            if is_disallowed_public_content_type(ct) {
                return CallToolResult::tool_error(
                    "INVALID_PARAMS",
                    format!(
                        "refusing to expose executable content-type '{ct}' for public_assets '{norm}'"
                    ),
                    None,
                );
            }
            if bytes.len() > MAX_PUBLIC_ASSET_BYTES {
                return CallToolResult::tool_error(
                    "LIMIT_EXCEEDED",
                    format!("public_assets '{norm}' exceeds {MAX_PUBLIC_ASSET_BYTES} byte cap"),
                    None,
                );
            }
            if seen.insert(norm.as_str()) {
                if seen.len() > MAX_PUBLIC_ASSET_COUNT {
                    return CallToolResult::tool_error(
                        "LIMIT_EXCEEDED",
                        format!(
                            "public_assets exceeds max allowlist size ({MAX_PUBLIC_ASSET_COUNT})"
                        ),
                        None,
                    );
                }
                total_pub_bytes = total_pub_bytes.saturating_add(bytes.len());
                if total_pub_bytes > MAX_TOTAL_PUBLIC_ASSETS_BYTES {
                    return CallToolResult::tool_error(
                        "LIMIT_EXCEEDED",
                        format!(
                            "total public_assets exceed {MAX_TOTAL_PUBLIC_ASSETS_BYTES} byte cap"
                        ),
                        None,
                    );
                }
            }
        }
    }

    let extracted_meta = if args.public_meta {
        let Some(html_bytes) = files
            .iter()
            .find(|(p, _, _)| p.trim_start_matches('/') == "index.html")
            .or_else(|| {
                files
                    .iter()
                    .find(|(p, _, _)| p.trim_start_matches('/') == "index.htm")
            })
            .map(|(_, _, b)| b.as_slice())
        else {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "public_meta requires index.html (or index.htm) in the source directory",
                None,
            );
        };
        let Ok(html_str) = std::str::from_utf8(html_bytes) else {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "index.html is not valid UTF-8 for public_meta",
                None,
            );
        };
        extract_public_meta_from_html(html_str)
    } else {
        None
    };

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_seal_website was cancelled", None);
    }

    let mut bundle = match WebBundle::seal_files_with_progress(
        &clean_site_id,
        master.clone(),
        files,
        |_, _, _| {},
    ) {
        Ok(b) => b,
        Err(_) => return CallToolResult::tool_error("INTERNAL", "seal web bundle failed", None),
    };
    if extracted_meta.is_some() {
        bundle = bundle.with_public_meta(extracted_meta);
    }
    if !normalized_public_assets.is_empty() {
        bundle = match bundle.with_public_assets(&normalized_public_assets) {
            Ok(b) => b,
            Err(e) => return CallToolResult::tool_error("INVALID_PARAMS", e, None),
        };
    }

    let bytes = match bundle.to_bytes() {
        Ok(b) => b,
        Err(_) => {
            return CallToolResult::tool_error("INTERNAL", "serialize .vsweb bundle failed", None);
        }
    };
    drop(bundle);

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_seal_website was cancelled", None);
    }
    if let Err(e) = ctx
        .jail
        .verify_write_target_confined(&out_target, args.overwrite)
    {
        let code = if e.message().contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            e.code()
        };
        return CallToolResult::tool_error(code, e.message(), None);
    }

    // Stage the .vsweb output temp file first so key_out is never persisted if bundle staging fails,
    // and unlink key_out if final atomic rename/link fails.
    let (tmp_guard, mut tmp_f) = match create_unique_sibling_temp(&out_target.path) {
        Ok(v) => v,
        Err(_) => {
            return CallToolResult::tool_error("INTERNAL", "failed to stage .vsweb output", None);
        }
    };
    if tmp_f
        .write_all(&bytes)
        .and_then(|()| tmp_f.sync_all())
        .is_err()
    {
        return CallToolResult::tool_error("INTERNAL", "failed to write .vsweb output", None);
    }
    drop(tmp_f);

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_seal_website was cancelled", None);
    }
    if let Some(ref ko_target) = generated_key_target {
        if let Err(e) = ctx.jail.verify_write_target_confined(ko_target, false) {
            let code = if e.message().contains("already exists") {
                "ALREADY_EXISTS"
            } else {
                e.code()
            };
            return CallToolResult::tool_error(code, e.message(), None);
        }
        if let Err(e) = write_key_file_0600(&ko_target.path, &master) {
            let code = if e.contains("already exists") {
                "ALREADY_EXISTS"
            } else {
                "INTERNAL"
            };
            let safe_msg = if code == "ALREADY_EXISTS" {
                "Key file already exists; refusing to overwrite."
            } else {
                "Failed to write 0600 key_out file."
            };
            return CallToolResult::tool_error(code, safe_msg, None);
        }
    }

    if let Err(e) = ctx
        .jail
        .verify_write_target_confined(&out_target, args.overwrite)
    {
        if let Some(ref ko_target) = generated_key_target {
            let _ = fs::remove_file(&ko_target.path);
        }
        let code = if e.message().contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            e.code()
        };
        return CallToolResult::tool_error(code, e.message(), None);
    }

    let persist_res = if args.overwrite {
        tmp_guard.persist(&out_target.path)
    } else {
        tmp_guard.persist_no_overwrite(&out_target.path)
    };
    if let Err(e) = persist_res {
        if let Some(ref ko_target) = generated_key_target {
            let _ = fs::remove_file(&ko_target.path);
        }
        let code = if e.contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            "INTERNAL"
        };
        let safe_msg = if code == "ALREADY_EXISTS" {
            "Destination .vsweb file already exists; pass overwrite=true to replace an existing regular file."
        } else {
            "Failed to persist .vsweb output."
        };
        return CallToolResult::tool_error(code, safe_msg, None);
    }

    let payload = json!({
        "ok": true,
        "format": "vsweb-v2",
        "site_id": clean_site_id,
        "files": count,
        "output_bytes": bytes.len(),
        "out": sanitize_untrusted_text(&out_target.rel_posix, 256),
        "key_out": generated_key_target.map(|t| sanitize_untrusted_text(&t.rel_posix, 256)),
    });
    match CallToolResult::success(payload) {
        Ok(ok) => ok,
        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
    }
}
