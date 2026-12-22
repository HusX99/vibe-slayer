//! Static Draft 2020-12 MCP tool registry, schemas, annotations, and dispatch.
//!
//! - Read-only by default: 6 orthogonal inspection/advisory tools.
//! - Write-gated (`--allow-write`): 4 artifact tools omitted from `tools/list`
//!   and rejected with `WRITE_DISABLED` unless explicitly enabled.
//! - Zero raw cryptographic secrets accepted on the MCP wire (`key_file` 0600
//!   inside `--root`, or `VIBESLAYER_KEY` env ONLY with `--allow-env-key`).

#![forbid(unsafe_code)]

pub mod security;
pub mod vault;
pub mod web;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde_json::{json, Value};
use vs_crypto::SecretKey32;
use zeroize::Zeroizing;

use crate::ops::fs::{read_key_file_strict_no_symlink, WorkspaceJail};
use crate::protocol::{CallToolResult, ToolAnnotations, ToolDefinition};
use crate::sanitize::looks_like_raw_secret;

/// Runtime security policy pinned once at `vibe-slayer mcp` startup.
#[derive(Debug, Clone)]
pub struct ToolContext {
    pub jail: WorkspaceJail,
    pub allow_write: bool,
    pub allow_env_key: bool,
    pub allow_probe: Vec<SocketAddr>,
}

const SCHEMA_DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

pub const WRITE_TOOLS: &[&str] = &[
    "vs_keygen",
    "vs_vault_seal",
    "vs_vault_unseal",
    "vs_seal_website",
];

pub fn is_write_tool(name: &str) -> bool {
    WRITE_TOOLS.contains(&name)
}

pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "vs_recommend_stack"
            | "vs_scan_secrets"
            | "vs_audit_ux"
            | "vs_doctor"
            | "vs_vault_inspect"
            | "vs_trace_3d"
            | "vs_keygen"
            | "vs_vault_seal"
            | "vs_vault_unseal"
            | "vs_seal_website"
    )
}

/// Resolve a 256-bit key safely for MCP tools without ever accepting raw key hex
/// over JSON-RPC or silently reading ambient env vars without `--allow-env-key`.
/// Returns `(key, canonical_key_file_path)` so write tools can refuse overwriting the active key file.
pub fn resolve_mcp_key_with_path(
    ctx: &ToolContext,
    key_file: Option<&str>,
) -> Result<(SecretKey32, Option<PathBuf>), CallToolResult> {
    if let Some(raw_kf) = key_file {
        if looks_like_raw_secret(raw_kf) {
            return Err(CallToolResult::tool_error(
                "SECRET_IN_ARG",
                "Refusing raw cryptographic key or secret material in MCP arguments.",
                Some(
                    "Pass a workspace-relative 0600 key_file path (created via `vibe-slayer keygen -o ./vault.key`) or restart with `--allow-env-key` and set VIBESLAYER_KEY.",
                ),
            ));
        }
        let (canon, _) = ctx.jail.resolve_existing_file(raw_kf).map_err(|e| {
            CallToolResult::tool_error(
                e.code(),
                e.message(),
                Some("Pass a regular 0600 key_file inside the active --root workspace."),
            )
        })?;
        let key = read_key_file_strict_no_symlink(&canon).map_err(|_| {
            CallToolResult::tool_error(
                "KEY_MISSING_OR_INSECURE",
                "Key file could not be loaded (must be a non-symlink regular file with 0600 permissions containing 64 hex chars).",
                Some("Generate one via `vibe-slayer keygen -o ./vault.key` or fix permissions with `chmod 600`."),
            )
        })?;
        ctx.jail.verify_post_open_confined(&canon).map_err(|e| {
            CallToolResult::tool_error(
                e.code(),
                e.message(),
                Some("Ensure key_file stays strictly inside --root without symlinks."),
            )
        })?;
        return Ok((key, Some(canon)));
    }

    if ctx.allow_env_key {
        if let Ok(raw_env) = std::env::var("VIBESLAYER_KEY") {
            let zeroed = Zeroizing::new(raw_env);
            if !zeroed.trim().is_empty() {
                let key = SecretKey32::from_hex(zeroed.trim()).map_err(|_| {
                    CallToolResult::tool_error(
                        "KEY_MISSING_OR_INSECURE",
                        "VIBESLAYER_KEY environment variable is invalid (expected 64 hex chars).",
                        Some("Set VIBESLAYER_KEY to a valid 32-byte hex key or pass a 0600 key_file."),
                    )
                })?;
                return Ok((key, None));
            }
        }
        return Err(CallToolResult::tool_error(
            "KEY_MISSING_OR_INSECURE",
            "No key_file supplied and VIBESLAYER_KEY environment variable is unset.",
            Some("Pass key_file inside --root or set VIBESLAYER_KEY on the MCP server process."),
        ));
    }

    Err(CallToolResult::tool_error(
        "KEY_MISSING_OR_INSECURE",
        "Key required: pass a workspace 0600 key_file path (ambient VIBESLAYER_KEY is disabled by default).",
        Some("Pass key_file inside --root, or restart the server with `vibe-slayer mcp --allow-env-key`."),
    ))
}

pub fn resolve_mcp_key(
    ctx: &ToolContext,
    key_file: Option<&str>,
) -> Result<SecretKey32, CallToolResult> {
    resolve_mcp_key_with_path(ctx, key_file).map(|(k, _)| k)
}

/// Static tool catalog returned by `tools/list`.
/// Write tools are omitted completely when `allow_write == false` to save LLM context tokens.
pub fn list_tools(allow_write: bool) -> Vec<ToolDefinition> {
    let mut tools = vec![
        ToolDefinition {
            name: "vs_recommend_stack",
            title: "Recommend Protection Stack",
            description: "Deterministically inspect a workspace directory or target list and recommend the smallest VibeSlayer ecosystem stack (vibe-slayer, proxysnare, veilbreak, crushgrid), hardness preset, exact CLI commands, and silent-UX checks.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "dir": { "type": "string", "description": "Optional workspace-relative directory to inspect for web/API/AI/3D/binary/archive assets." },
                    "targets": {
                        "type": "array",
                        "maxItems": 6,
                        "items": { "type": "string", "enum": ["web", "api", "ai-model", "3d", "binary", "archive"] },
                        "description": "Explicit asset targets to protect."
                    },
                    "exposure": { "type": "string", "enum": ["public", "authenticated", "internal"], "default": "public" },
                    "ux_priority": { "type": "string", "enum": ["silent", "maximum-friction"], "default": "silent" }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "detected_targets", "exposure", "ux_priority", "hardness", "stack", "commands", "checks"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "detected_targets": { "type": "array", "items": { "type": "string" } },
                    "evidence": { "type": "array", "items": { "type": "string" } },
                    "scan_incomplete": { "type": "boolean" },
                    "scan_warning": { "type": ["string", "null"] },
                    "exposure": { "type": "string" },
                    "ux_priority": { "type": "string" },
                    "hardness": { "type": "object" },
                    "stack": { "type": "object" },
                    "commands": { "type": "array", "items": { "type": "string" } },
                    "checks": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Recommend Protection Stack",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "vs_scan_secrets",
            title: "Scan Workspace for Hardcoded Secrets",
            description: "Read-only static audit for hardcoded private keys and API credentials inside the workspace root. Never echoes secret values; supports bounded JSON pagination or SARIF 2.1.0.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "default": ".", "description": "Workspace-relative file or directory to scan." },
                    "format": { "type": "string", "enum": ["json", "sarif"], "default": "json" },
                    "max_findings": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "severity": { "type": "string", "enum": ["high", "medium"] },
                    "rule": { "type": "string" }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "scanned_files", "total_findings", "matched_findings", "returned_findings", "truncated"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "scanned_files": { "type": "integer" },
                    "total_findings": { "type": "integer" },
                    "matched_findings": { "type": "integer" },
                    "returned_findings": { "type": "integer" },
                    "omitted_findings": { "type": "integer" },
                    "truncated": { "type": "boolean" },
                    "truncation_reasons": { "type": "array", "items": { "type": "string" } },
                    "counts_by_severity": { "type": "object" },
                    "counts_by_rule": { "type": "object" },
                    "findings": { "type": "array", "items": { "type": "object" } },
                    "sarif": { "type": "object" }
                }
            }),
            annotations: ToolAnnotations {
                title: "Scan Workspace for Hardcoded Secrets",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "vs_audit_ux",
            title: "Audit Silent UX, Contrast & .vsweb CSP",
            description: "Run VibeSlayer's 17-rule deterministic auditor for blocking verify-human modals, session continuity, clean URLs, viewport meta, WCAG 2.1 AA hero contrast, webroot secrets, and .vsweb SHELL_CSP readiness.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "default": ".", "description": "Workspace-relative site directory or HTML file." },
                    "strict": { "type": "boolean", "default": false, "description": "Treat warnings as failures." },
                    "format": { "type": "string", "enum": ["json", "sarif"], "default": "json" },
                    "max_findings": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "severity": { "type": "string", "enum": ["error", "warning"] },
                    "rule": { "type": "string" }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "strict", "files_scanned", "error_count", "warning_count", "total_findings", "matched_findings", "returned_findings", "truncated"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "strict": { "type": "boolean" },
                    "files_scanned": { "type": "integer" },
                    "error_count": { "type": "integer" },
                    "warning_count": { "type": "integer" },
                    "total_findings": { "type": "integer" },
                    "matched_findings": { "type": "integer" },
                    "returned_findings": { "type": "integer" },
                    "omitted_findings": { "type": "integer" },
                    "truncated": { "type": "boolean" },
                    "counts_by_severity": { "type": "object" },
                    "counts_by_rule": { "type": "object" },
                    "findings": { "type": "array", "items": { "type": "object" } },
                    "sarif": { "type": "object" }
                }
            }),
            annotations: ToolAnnotations {
                title: "Audit Silent UX, Contrast & .vsweb CSP",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "vs_doctor",
            title: "Run Offline & Health Diagnostics",
            description: "Verify 0600 key files, authenticated .vsweb v2 bundles, ring CSPRNG health, VS_VEILBREAK_KEY validity, or startup-pinned loopback /healthz targets.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "key_file": { "type": "string", "description": "Workspace-relative 0600 key file to validate." },
                    "bundle": { "type": "string", "description": "Workspace-relative .vsweb v2 bundle to authenticate." },
                    "probe": { "type": "string", "description": "Loopback HOST:PORT (must match startup --allow-probe pin)." },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 2000, "default": 1500 },
                    "check_veilbreak_env": { "type": "boolean", "default": false }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "version", "checks"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "version": { "type": "string" },
                    "checks": { "type": "array", "items": { "type": "object" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Run Offline & Health Diagnostics",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "vs_vault_inspect",
            title: "Inspect & Verify VSPK3 Vault",
            description: "O(1) CMT-4 header and terminal-chunk authentication check of a VSPK3 v2 STREAM vault (or bounded <=64 MiB verification of a legacy v1 vault) inside the workspace. Uses uniform oracle-safe auth errors.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative .vsp3 vault path." },
                    "key_file": { "type": "string", "description": "Workspace-relative 0600 key file (never raw hex; optional when server started with --allow-env-key)." },
                    "domain": { "type": "string", "default": "default" },
                    "asset_id": { "type": "string", "default": "asset" },
                    "context": { "type": "string", "default": "prod" },
                    "cipher": { "type": "string", "enum": ["aes-gcm", "chacha20"] }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "format", "cipher", "chunk_size", "chunk_count"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "format": { "type": "string" },
                    "cipher": { "type": ["string", "null"] },
                    "chunk_size": { "type": ["integer", "null"] },
                    "chunk_count": { "type": ["integer", "null"] }
                }
            }),
            annotations: ToolAnnotations {
                title: "Inspect & Verify VSPK3 Vault",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "vs_trace_3d",
            title: "Trace 3D Forensic Watermark",
            description: "Blindly decode a 64-bit forensic buyer_id watermark from a PNG/JPEG/WebP screenshot inside the workspace and optionally correlate against a serve-3d JSONL audit log.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "required": ["image"],
                "properties": {
                    "image": { "type": "string", "description": "Workspace-relative PNG/JPEG/WebP image path (<=64 MiB, <=4096x4096)." },
                    "key_file": { "type": "string", "description": "Workspace-relative 0600 watermark key file (optional when server started with --allow-env-key)." },
                    "audit_log": { "type": "string", "description": "Optional workspace-relative JSONL audit log from serve-3d --audit-log." },
                    "max_matches": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "detected"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "detected": { "type": "boolean" },
                    "buyer_id_hex": { "type": "string" },
                    "verified_mac": { "type": "boolean" },
                    "sync_z_score": { "type": "number" },
                    "bit_confidence": { "type": "number" },
                    "detected_scale": { "type": "number" },
                    "detected_offset": { "type": "array", "items": { "type": "integer" } },
                    "attribution": { "type": "array", "items": { "type": "object" } },
                    "total_matches": { "type": "integer" },
                    "skipped_lines": { "type": "integer" }
                }
            }),
            annotations: ToolAnnotations {
                title: "Trace 3D Forensic Watermark",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
    ];

    if allow_write {
        tools.extend([
            ToolDefinition {
                name: "vs_keygen",
                title: "Generate 0600 CSPRNG Key File",
                description: "Generate a fresh 256-bit ring CSPRNG key file with 0600 permissions inside the workspace (fail-closed if file already exists; never returns key bytes).",
                input_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["out"],
                    "properties": {
                        "out": { "type": "string", "description": "New workspace-relative key file path (refuses overwrite or dotfiles)." }
                    }
                }),
                output_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "required": ["ok", "out", "bytes", "format", "mode"],
                    "properties": {
                        "ok": { "type": "boolean" },
                        "out": { "type": "string" },
                        "bytes": { "type": "integer" },
                        "format": { "type": "string" },
                        "mode": { "type": "string" }
                    }
                }),
                annotations: ToolAnnotations {
                    title: "Generate 0600 CSPRNG Key File",
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
            ToolDefinition {
                name: "vs_vault_seal",
                title: "Seal File into VSPK3 v2 Vault",
                description: "Encrypt a workspace file into a streaming VSPK3 v2 AEAD vault with atomic 0600 output staging (constant RAM).",
                input_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["in_path", "out_path"],
                    "properties": {
                        "in_path": { "type": "string", "description": "Workspace-relative source file to encrypt." },
                        "out_path": { "type": "string", "description": "Workspace-relative destination .vsp3 path (refuses dotfiles/overwrites unless overwrite=true)." },
                        "key_file": { "type": "string", "description": "Workspace-relative 0600 key file (optional when server started with --allow-env-key)." },
                        "domain": { "type": "string", "default": "default" },
                        "asset_id": { "type": "string", "default": "asset" },
                        "context": { "type": "string", "default": "prod" },
                        "cipher": { "type": "string", "enum": ["aes-gcm", "chacha20"], "default": "aes-gcm" },
                        "overwrite": { "type": "boolean", "default": false }
                    }
                }),
                output_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "required": ["ok", "format", "cipher", "chunk_size", "input_bytes", "plain_sha256", "output_bytes", "out"],
                    "properties": {
                        "ok": { "type": "boolean" },
                        "format": { "type": "string" },
                        "cipher": { "type": "string" },
                        "chunk_size": { "type": "integer" },
                        "input_bytes": { "type": "integer" },
                        "plain_sha256": { "type": "string" },
                        "output_bytes": { "type": "integer" },
                        "out": { "type": "string" }
                    }
                }),
                annotations: ToolAnnotations {
                    title: "Seal File into VSPK3 v2 Vault",
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
            ToolDefinition {
                name: "vs_vault_unseal",
                title: "Unseal VSPK3 Vault to File",
                description: "Authenticate and unseal a VSPK3 v2 STREAM (or bounded <=64 MiB legacy v1) vault file to a 0600 workspace output file. Never returns plaintext bytes over MCP.",
                input_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["in_path", "out_path"],
                    "properties": {
                        "in_path": { "type": "string", "description": "Workspace-relative .vsp3 vault path." },
                        "out_path": { "type": "string", "description": "Workspace-relative destination plaintext path (refuses dotfiles/overwrites unless overwrite=true)." },
                        "key_file": { "type": "string", "description": "Workspace-relative 0600 key file (optional when server started with --allow-env-key)." },
                        "domain": { "type": "string", "default": "default" },
                        "asset_id": { "type": "string", "default": "asset" },
                        "context": { "type": "string", "default": "prod" },
                        "cipher": { "type": "string", "enum": ["aes-gcm", "chacha20"] },
                        "overwrite": { "type": "boolean", "default": false }
                    }
                }),
                output_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "required": ["ok", "format", "plain_bytes", "out"],
                    "properties": {
                        "ok": { "type": "boolean" },
                        "format": { "type": "string" },
                        "cipher": { "type": ["string", "null"] },
                        "plain_bytes": { "type": "integer" },
                        "out": { "type": "string" }
                    }
                }),
                annotations: ToolAnnotations {
                    title: "Unseal VSPK3 Vault to File",
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            ToolDefinition {
                name: "vs_seal_website",
                title: "Seal Static Site into .vsweb v2",
                description: "Pack a static web/SPA directory inside the workspace into an authenticated .vsweb v2 archive (excludes *.map and dotfiles by default; never returns key bytes).",
                input_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["dir", "out"],
                    "properties": {
                        "dir": { "type": "string", "description": "Workspace-relative static web build directory." },
                        "out": { "type": "string", "description": "Workspace-relative output .vsweb path." },
                        "key_file": { "type": "string", "description": "Existing workspace-relative 0600 key file (optional when --allow-env-key is set; mutually exclusive with key_out)." },
                        "key_out": { "type": "string", "description": "New workspace-relative 0600 key file path outside dir (mutually exclusive with key_file)." },
                        "site_id": { "type": "string", "default": "vibe-slayer-app" },
                        "include_sourcemaps": { "type": "boolean", "default": false },
                        "public_meta": { "type": "boolean", "default": false },
                        "public_assets": {
                            "type": "array",
                            "maxItems": 64,
                            "items": { "type": "string" }
                        },
                        "overwrite": { "type": "boolean", "default": false }
                    }
                }),
                output_schema: json!({
                    "$schema": SCHEMA_DRAFT,
                    "type": "object",
                    "required": ["ok", "format", "site_id", "files", "output_bytes", "out"],
                    "properties": {
                        "ok": { "type": "boolean" },
                        "format": { "type": "string" },
                        "site_id": { "type": "string" },
                        "files": { "type": "integer" },
                        "output_bytes": { "type": "integer" },
                        "out": { "type": "string" },
                        "key_out": { "type": ["string", "null"] }
                    }
                }),
                annotations: ToolAnnotations {
                    title: "Seal Static Site into .vsweb v2",
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
        ]);
    }

    tools
}

/// Dispatch an MCP `tools/call` invocation with strict read-only gating and cooperative cancellation.
pub fn dispatch_tool(
    ctx: &ToolContext,
    name: &str,
    arguments: Value,
    cancel: &Arc<AtomicBool>,
) -> Result<CallToolResult, (i64, String)> {
    if !is_known_tool(name) {
        return Err((
            crate::protocol::ERR_INVALID_PARAMS,
            "unknown tool name".into(),
        ));
    }
    if is_write_tool(name) && !ctx.allow_write {
        return Ok(CallToolResult::tool_error(
            "WRITE_DISABLED",
            format!("Tool '{name}' mutates workspace files and is disabled in read-only mode."),
            Some(
                "Restart the MCP server with `vibe-slayer mcp --root <DIR> --allow-write` or run the equivalent `vibe-slayer` CLI command directly.",
            ),
        ));
    }

    let result = match name {
        "vs_recommend_stack" => security::call_recommend_stack(ctx, arguments, cancel),
        "vs_scan_secrets" => security::call_scan_secrets(ctx, arguments, cancel),
        "vs_audit_ux" => security::call_audit_ux(ctx, arguments, cancel),
        "vs_doctor" => security::call_doctor(ctx, arguments, cancel),
        "vs_vault_inspect" => vault::call_vault_inspect(ctx, arguments, cancel),
        "vs_trace_3d" => web::call_trace_3d(ctx, arguments, cancel),
        "vs_keygen" => vault::call_keygen(ctx, arguments, cancel),
        "vs_vault_seal" => vault::call_vault_seal(ctx, arguments, cancel),
        "vs_vault_unseal" => vault::call_vault_unseal(ctx, arguments, cancel),
        "vs_seal_website" => web::call_seal_website(ctx, arguments, cancel),
        _ => {
            return Err((
                crate::protocol::ERR_INVALID_PARAMS,
                "unknown tool name".into(),
            ));
        }
    };

    Ok(result)
}
