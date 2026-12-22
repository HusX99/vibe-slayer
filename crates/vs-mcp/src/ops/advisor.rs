//! Pure-Rust deterministic VibeSlayer Ecosystem Advisor.
//!
//! Covers `vibe-slayer`, `proxysnare`, `veilbreak`, and `crushgrid` in exact
//! parity with `skills/vibe-slayer/scripts/recommend.js` and the 4 live
//! ecosystem skills — zero Node.js shell-outs, bounded directory walking, and
//! strictly verified CLI flags.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

use crate::ops::fs::read_bounded_file_no_symlink;

const MAX_FILES: usize = 1500;
const MAX_DIRS: usize = 2000;
const MAX_ENTRIES: usize = 65_536;
const MAX_DEPTH: usize = 5;
const MAX_PACKAGE_JSON_BYTES: u64 = 512 * 1024;

pub const VALID_TARGETS: &[&str] = &["web", "api", "ai-model", "3d", "binary", "archive"];
pub const VALID_EXPOSURES: &[&str] = &["public", "authenticated", "internal"];
pub const VALID_UX_PRIORITIES: &[&str] = &["silent", "maximum-friction"];

fn is_skipped_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "target" | "dist" | "vendor")
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:@=-".contains(&b))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn shell_quote_path(arg: &str) -> String {
    let safe_arg = if arg.starts_with('-') {
        format!("./{arg}")
    } else {
        arg.to_string()
    };
    shell_quote(&safe_arg)
}

#[derive(Debug, Clone)]
pub struct DetectedDir {
    pub targets: Vec<String>,
    pub evidence: Vec<String>,
    pub scanned: usize,
    pub truncated: bool,
    pub truncation_reasons: Vec<String>,
}

/// Deterministically inspect a confined project directory for web, API,
/// AI model, 3D, native binary, and archive assets without following symlinks.
pub fn detect_targets_from_dir(root_dir: &Path) -> Result<DetectedDir, String> {
    detect_targets_from_dir_cancellable(root_dir, None)
}

/// Same as [`detect_targets_from_dir`] with cooperative cancellation support.
pub fn detect_targets_from_dir_cancellable(
    root_dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<DetectedDir, String> {
    let meta = fs::symlink_metadata(root_dir).map_err(|e| format!("stat directory failed: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("target must be a real non-symlink directory".into());
    }

    let mut found = BTreeSet::new();
    let mut evidence = Vec::new();
    let mut scanned = 0usize;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut truncated_by_depth = false;
    let mut truncated_by_cap = false;
    let mut truncated_by_dirs = false;
    let mut truncated_by_entries = false;
    let mut unreadable_dirs = 0usize;

    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root_dir.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("directory inspection cancelled".into());
        }
        if scanned >= MAX_FILES {
            truncated_by_cap = true;
            break;
        }
        if dirs_visited >= MAX_DIRS {
            truncated_by_dirs = true;
            break;
        }
        let Ok(dmeta) = fs::symlink_metadata(&dir) else {
            unreadable_dirs += 1;
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        dirs_visited += 1;
        let Ok(rd) = fs::read_dir(&dir) else {
            unreadable_dirs += 1;
            continue;
        };
        let mut entries = Vec::new();
        for ent in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("directory inspection cancelled".into());
            }
            if entries_visited >= MAX_ENTRIES {
                truncated_by_entries = true;
                break;
            }
            entries_visited += 1;
            entries.push(ent);
        }
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();

        for ent in entries {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("directory inspection cancelled".into());
            }
            if scanned >= MAX_FILES {
                truncated_by_cap = true;
                break;
            }
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = ent.path();
            if ft.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if !is_skipped_dir(name) {
                        if depth >= MAX_DEPTH {
                            truncated_by_depth = true;
                        } else if dirs_visited + stack.len() + subdirs.len() >= MAX_DIRS {
                            truncated_by_dirs = true;
                        } else {
                            subdirs.push((path, depth + 1));
                        }
                    }
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            scanned += 1;
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let rel = path
                .strip_prefix(root_dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| name.clone());

            match ext.as_str() {
                "html" | "htm" if found.insert("web".to_string()) => {
                    evidence.push(format!("web: {rel}"));
                }
                "glb" | "gltf" if found.insert("3d".to_string()) => {
                    evidence.push(format!("3d: {rel}"));
                }
                "onnx" | "safetensors" | "gguf" | "pt" | "pth" | "ckpt" | "tflite"
                    if found.insert("ai-model".to_string()) =>
                {
                    evidence.push(format!("ai-model: {rel}"));
                }
                "sqz" | "tar" | "zst" | "xz" | "gz" if found.insert("archive".to_string()) => {
                    evidence.push(format!("archive: {rel}"));
                }
                _ => {}
            }

            if name == "package.json" {
                if let Ok(raw) = read_bounded_file_no_symlink(&path, MAX_PACKAGE_JSON_BYTES) {
                    if let Ok(pkg) = serde_json::from_slice::<serde_json::Value>(&raw) {
                        let has_dep = |k: &str| {
                            pkg.get("dependencies").and_then(|d| d.get(k)).is_some()
                                || pkg.get("devDependencies").and_then(|d| d.get(k)).is_some()
                        };
                        if ["express", "fastify", "koa", "hono", "next", "@nestjs/core"]
                            .iter()
                            .any(|k| has_dep(k))
                            && found.insert("api".to_string())
                        {
                            evidence.push(format!("api: {rel}"));
                        }
                        if ["next", "vite", "react", "vue", "svelte", "astro"]
                            .iter()
                            .any(|k| has_dep(k))
                            && found.insert("web".to_string())
                        {
                            evidence.push(format!("web: {rel}"));
                        }
                    }
                }
            } else if matches!(name.as_str(), "cargo.toml" | "go.mod" | "cmakelists.txt")
                && found.insert("binary".to_string())
            {
                evidence.push(format!("binary: {rel}"));
            }
        }
        if truncated_by_entries {
            break;
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    let mut truncation_reasons = Vec::new();
    if truncated_by_depth {
        truncation_reasons.push(format!("max depth ({MAX_DEPTH}) reached"));
    }
    if truncated_by_cap {
        truncation_reasons.push(format!("max file cap ({MAX_FILES}) reached"));
    }
    if truncated_by_dirs {
        truncation_reasons.push(format!("max directory cap ({MAX_DIRS}) reached"));
    }
    if truncated_by_entries {
        truncation_reasons.push(format!("max entry cap ({MAX_ENTRIES}) reached"));
    }
    if unreadable_dirs > 0 {
        let noun = if unreadable_dirs == 1 {
            "directory"
        } else {
            "directories"
        };
        truncation_reasons.push(format!("{unreadable_dirs} unreadable {noun} skipped"));
    }

    Ok(DetectedDir {
        targets: found.into_iter().collect(),
        evidence,
        scanned,
        truncated: !truncation_reasons.is_empty(),
        truncation_reasons,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolRole {
    pub tool: &'static str,
    pub role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkippedTool {
    pub tool: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackPlan {
    pub primary: Vec<ToolRole>,
    pub companions: Vec<ToolRole>,
    pub skipped: Vec<SkippedTool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardnessPlan {
    pub preset: &'static str,
    pub require_human_kinematics: bool,
    pub cross_page_session_cookie: Option<&'static str>,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackRecommendation {
    pub ok: bool,
    pub detected_targets: Vec<String>,
    pub evidence: Vec<String>,
    pub scan_incomplete: bool,
    pub scan_warning: Option<String>,
    pub exposure: String,
    pub ux_priority: String,
    pub hardness: HardnessPlan,
    pub stack: StackPlan,
    pub commands: Vec<String>,
    pub checks: Vec<String>,
}

pub struct RecommendInput<'a> {
    pub targets: &'a [String],
    pub exposure: &'a str,
    pub ux_priority: &'a str,
    pub evidence: Vec<String>,
    pub target_dir_label: Option<&'a str>,
    pub target_dir_has_dist: bool,
    pub scan_incomplete: bool,
    pub truncation_reasons: Vec<String>,
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

/// Build a deterministic, verified ecosystem recommendation matching all 4 live
/// VibeSlayer skills (`vibe-slayer`, `proxysnare`, `veilbreak`, `crushgrid`).
pub fn build_recommendation(input: RecommendInput<'_>) -> Result<StackRecommendation, String> {
    let exposure = input.exposure.trim().to_ascii_lowercase();
    let ux_priority = input.ux_priority.trim().to_ascii_lowercase();
    if !VALID_EXPOSURES.contains(&exposure.as_str()) {
        return Err("invalid exposure (expected: public | authenticated | internal)".into());
    }
    if !VALID_UX_PRIORITIES.contains(&ux_priority.as_str()) {
        return Err("invalid ux_priority (expected: silent | maximum-friction)".into());
    }
    let mut tset = BTreeSet::new();
    for t in input.targets {
        let low = t.trim().to_ascii_lowercase();
        if !VALID_TARGETS.contains(&low.as_str()) {
            return Err(format!(
                "invalid target (expected one of: {})",
                VALID_TARGETS.join(", ")
            ));
        }
        tset.insert(low);
    }

    let mut primary = Vec::new();
    let mut companions = Vec::new();
    let mut skipped = Vec::new();
    let mut commands = Vec::new();

    let audit_dir = shell_quote_path(input.target_dir_label.unwrap_or("."));
    let web_bundle_input = match input.target_dir_label {
        Some(dir) if input.target_dir_has_dist => {
            let joined = if dir == "." {
                "./dist".to_string()
            } else {
                format!("{}/dist", dir.trim_end_matches('/'))
            };
            shell_quote_path(&joined)
        }
        Some(dir) => shell_quote_path(dir),
        None => "<web-build-dir,e.g../dist>".to_string(),
    };

    let preset = if ux_priority == "maximum-friction" {
        "fortress"
    } else if exposure == "internal" {
        "relaxed"
    } else if exposure == "authenticated" {
        "strict"
    } else {
        "hardened"
    };
    let require_human_kinematics = ux_priority == "maximum-friction";
    let has_web = tset.contains("web");
    let has_api = tset.contains("api");

    if has_web {
        primary.push(ToolRole {
            tool: "vibe-slayer",
            role: "Seal HTML/CSS/JS/fonts into an authenticated .vsweb v2 archive (WebCrypto SubtleCrypto AES-256-GCM + ECDH P-256)".into(),
        });
        if !has_api {
            companions.push(ToolRole {
                tool: "proxysnare",
                role: if require_human_kinematics {
                    "Front `vibe-slayer serve` (`127.0.0.1:8780`) with `proxysnare/polymorphic` + `proxysnare/rate-limit` using fortress interactive friction".into()
                } else {
                    "Front `vibe-slayer serve` (`127.0.0.1:8780`) with `proxysnare/polymorphic` + `proxysnare/rate-limit` using silent boot & domain-separated cross-route session cookie".into()
                },
            });
            if exposure == "public" {
                companions.push(ToolRole {
                    tool: "veilbreak",
                    role: "Anti-stealth browser integrity gate (`veilbreak protect --mode balanced --stealth --no-playground --no-debug-headers`) forwarding signed `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) via `VEILBREAK_UPSTREAM_SIGN_KEY` -> `VS_VEILBREAK_KEY`".into(),
                });
            }
        }
        let serve_auth = if exposure == "public" {
            "--allow-anonymous-public-site"
        } else {
            "--auth-key-file ./auth.key"
        };
        if exposure != "public" {
            push_unique(&mut commands, "vibe-slayer keygen -o ./auth.key".into());
        }
        push_unique(
            &mut commands,
            format!("vibe-slayer audit-ux {audit_dir} --strict --json"),
        );
        push_unique(
            &mut commands,
            format!(
                "vibe-slayer website {web_bundle_input} --out ./site.vsweb --key-out ./site.key --site-id my-site"
            ),
        );
        if exposure == "public" {
            push_unique(
                &mut commands,
                "# Generate VB_HANDOFF_KEY once and export that same value in both Terminal 1 (vibe-slayer serve) and Terminal 2 (veilbreak protect) — do NOT regenerate a second key".into(),
            );
            push_unique(
                &mut commands,
                "export VB_HANDOFF_KEY=\"$(openssl rand -hex 32)\"".into(),
            );
            push_unique(
                &mut commands,
                format!(
                    "# Terminal 1:\nVS_VEILBREAK_KEY=\"${{VB_HANDOFF_KEY:?Export VB_HANDOFF_KEY first}}\" vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8780 --key-file ./site.key {serve_auth}"
                ),
            );
            push_unique(
                &mut commands,
                format!(
                    "# Terminal 2 (first run `export VB_HANDOFF_KEY='<same-value-from-terminal-1>'`):\nVEILBREAK_UPSTREAM_SIGN_KEY=\"${{VB_HANDOFF_KEY:?Export the same VB_HANDOFF_KEY from Terminal 1}}\" veilbreak protect --target http://127.0.0.1:8780 --port 8081 --mode balanced --hardness {preset} --paths /__vibeslayer/lease,/assets --ban-file ./veilbreak-bans.json --stealth --no-playground --no-debug-headers"
                ),
            );
        } else {
            push_unique(
                &mut commands,
                format!(
                    "vibe-slayer serve ./site.vsweb --bind 127.0.0.1:8780 --key-file ./site.key {serve_auth}"
                ),
            );
            push_unique(
                &mut commands,
                "vibe-slayer token mint --key-file ./auth.key --subject viewer-1 --origin my-site --scope web:lease --ttl 300".into(),
            );
        }
    } else {
        skipped.push(SkippedTool {
            tool: "vibe-slayer website/serve",
            reason: "No static HTML/SPA web target requested or detected",
        });
    }

    if has_api {
        primary.push(ToolRole {
            tool: "proxysnare",
            role: if has_web {
                "Anti-Burp/Caido Repeater & MITM replay shield (`proxysnare protect` for API routes) plus `proxysnare/polymorphic` in front of `vibe-slayer serve` (`127.0.0.1:8780`)".into()
            } else {
                "Anti-Burp/Caido Repeater & MITM replay shield (PS_ECDH_V2 + rotating honey-canary)".into()
            },
        });
        if exposure == "public" {
            companions.push(ToolRole {
                tool: "veilbreak",
                role: "Anti-stealth browser & Firecrawl/Playwright integrity gate (pair via `proxysnare/unified` or `proxysnare bundle --unified`; separate `--ban-file` per daemon)".into(),
            });
        }
        let mode = if exposure == "authenticated" {
            "strict"
        } else {
            "balanced"
        };
        push_unique(
            &mut commands,
            format!(
                "PROXYSNARE_SECRET=\"$(openssl rand -hex 32)\" proxysnare protect --target <api-origin,e.g.http://127.0.0.1:3000> --port 8080 --paths <api-prefixes,e.g./api,/v1> --mode {mode} --hardness {preset} --stealth --no-debug-headers --ban-file ./proxysnare-bans.json"
            ),
        );
    } else {
        skipped.push(SkippedTool {
            tool: "proxysnare API middleware",
            reason: "No HTTP API server target requested or detected",
        });
    }

    if tset.contains("ai-model") || tset.contains("binary") {
        primary.push(ToolRole {
            tool: "vibe-slayer vault",
            role: "VSPK3 v2 64-bit STREAM chunked AEAD vault for AI model weights / binary payloads with authenticated streaming sealing/unsealing (use vs-vault in-memory/stream APIs to avoid plaintext files on disk)".into(),
        });
        push_unique(&mut commands, "vibe-slayer keygen -o ./vault.key".into());
        push_unique(
            &mut commands,
            "vibe-slayer vault seal <asset-file,e.g../weights.safetensors> --out ./asset.vsp3 --key-file ./vault.key --asset-id asset-v1".into(),
        );
        push_unique(
            &mut commands,
            "vibe-slayer vault inspect ./asset.vsp3 --key-file ./vault.key --asset-id asset-v1"
                .into(),
        );
    }

    if tset.contains("3d") {
        primary.push(ToolRole {
            tool: "vibe-slayer serve-3d + trace-3d",
            role: "Server-rendered 3D pixel streaming (zero raw .glb downloads), anti-3DGS perturbation & blind 64-bit forensic watermarking".into(),
        });
        push_unique(&mut commands, "vibe-slayer keygen -o ./auth.key".into());
        push_unique(
            &mut commands,
            "vibe-slayer serve-3d <models-dir,e.g../models> --bind 127.0.0.1:8090 --key-out ./wm.key --auth-key-file ./auth.key --allow-origin https://app.example --audit-log ./3d-audit.jsonl".into(),
        );
        push_unique(
            &mut commands,
            "vibe-slayer trace-3d --image ./leaked.png --key-file ./wm.key --audit-log ./3d-audit.jsonl".into(),
        );
    }

    if tset.contains("archive") {
        primary.push(ToolRole {
            tool: "crushgrid",
            role: "High-ratio BLAKE3-deduplicated multi-codec archival (.sqz v3) locally or across 2-100+ LAN/VPN hosts (pass CRUSHGRID_TOKEN via env, never argv)".into(),
        });
        push_unique(
            &mut commands,
            "crushgrid pack <dataset-dir,e.g../dataset> --local --preset small -o ./dataset.sqz"
                .into(),
        );
    }

    if primary.is_empty() {
        primary.push(ToolRole {
            tool: "vibe-slayer scan",
            role: "No specific asset targets detected; start with a read-only secret audit and pass explicit targets".into(),
        });
        push_unique(&mut commands, format!("vibe-slayer scan {audit_dir}"));
    }

    let mut checks = vec![format!("vibe-slayer scan {audit_dir}")];
    if has_web {
        checks.push(format!("vibe-slayer audit-ux {audit_dir} --strict --json"));
        checks.push(if require_human_kinematics {
            "Verify Desktop (1440x900), Tablet (768x1024), Mobile (390x844), and Social In-App Browser rendering with interactive kinematics gate tested end-to-end".into()
        } else {
            "Verify Desktop (1440x900), Tablet (768x1024), Mobile (390x844), and Social In-App Browser rendering with silent boot and zero blocking cursor/tap modals".into()
        });
    }
    checks.push("Run repository static checks and automated tests before deploying".into());

    let scan_warning = if input.scan_incomplete {
        Some(format!(
            "Directory scan stopped early ({}); narrow dir or supply explicit targets to avoid missing assets.",
            input.truncation_reasons.join(", ")
        ))
    } else {
        None
    };

    Ok(StackRecommendation {
        ok: true,
        detected_targets: tset.into_iter().collect(),
        evidence: input.evidence,
        scan_incomplete: input.scan_incomplete,
        scan_warning,
        exposure,
        ux_priority,
        hardness: HardnessPlan {
            preset,
            require_human_kinematics,
            cross_page_session_cookie: has_web.then_some(
                "Domain-separated HMAC session cookie (e.g. __Host-vs_s, Path=/, no Domain, sliding 300s, routeKey='*' claim, PoW=0 only when strike/tier=0)",
            ),
            note: if require_human_kinematics {
                "Interactive human kinematics explicitly requested; enable via runtime/CLI option rather than hardcoding source defaults to true so strict static audits stay clean."
            } else {
                "Silent cryptographic + Worker + hardware verification enabled; zero blocking cursor/tap modals."
            },
        },
        stack: StackPlan {
            primary,
            companions,
            skipped,
        },
        commands,
        checks,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn advisor_preserves_zero_duplication_and_verified_flags() {
        let targets = vec!["web".into(), "api".into()];
        let rec = build_recommendation(RecommendInput {
            targets: &targets,
            exposure: "public",
            ux_priority: "silent",
            evidence: vec![],
            target_dir_label: Some("./app"),
            target_dir_has_dist: true,
            scan_incomplete: false,
            truncation_reasons: vec![],
        })
        .unwrap();
        assert_eq!(rec.hardness.preset, "hardened");
        assert!(!rec.hardness.require_human_kinematics);
        assert!(rec.stack.primary.iter().any(|p| p.tool == "proxysnare"));
        assert!(!rec.stack.companions.iter().any(|c| c.tool == "proxysnare"));
        assert!(rec
            .commands
            .iter()
            .any(|c| c.contains("--no-debug-headers") && c.contains("PROXYSNARE_SECRET=")));
        assert!(rec
            .commands
            .iter()
            .any(|c| c.contains("--no-playground") && c.contains("VEILBREAK_UPSTREAM_SIGN_KEY=")));
    }

    #[test]
    fn advisor_maximum_friction_overrides_internal_and_avoids_contradictions() {
        let targets = vec!["web".into()];
        let rec = build_recommendation(RecommendInput {
            targets: &targets,
            exposure: "internal",
            ux_priority: "maximum-friction",
            evidence: vec![],
            target_dir_label: None,
            target_dir_has_dist: false,
            scan_incomplete: false,
            truncation_reasons: vec![],
        })
        .unwrap();
        assert_eq!(rec.hardness.preset, "fortress");
        assert!(rec.hardness.require_human_kinematics);
        assert!(!rec.checks.iter().any(|c| c.contains("zero blocking")));
    }

    #[test]
    fn advisor_ai_3d_archive_emit_valid_flags_without_key_out_on_vault_seal() {
        let targets = vec!["ai-model".into(), "3d".into(), "archive".into()];
        let rec = build_recommendation(RecommendInput {
            targets: &targets,
            exposure: "authenticated",
            ux_priority: "silent",
            evidence: vec![],
            target_dir_label: None,
            target_dir_has_dist: false,
            scan_incomplete: false,
            truncation_reasons: vec![],
        })
        .unwrap();
        assert!(rec
            .commands
            .iter()
            .any(|c| c == "vibe-slayer keygen -o ./vault.key"));
        assert!(!rec
            .commands
            .iter()
            .any(|c| c.contains("vault seal") && c.contains("--key-out")));
        assert!(rec
            .commands
            .iter()
            .any(|c| c.contains("crushgrid pack") && c.contains("--preset small")));
        assert!(rec
            .commands
            .iter()
            .any(|c| c.contains("--audit-log ./3d-audit.jsonl")));
    }
}
