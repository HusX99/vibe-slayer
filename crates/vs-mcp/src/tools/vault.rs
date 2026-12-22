//! Vault & keygen MCP tool handlers (`vs_vault_inspect` RO; `vs_keygen`, `vs_vault_seal`, `vs_vault_unseal` write-gated).
//!
//! Security invariants:
//! - Zero raw keys or plaintext bytes ever returned over MCP.
//! - All crypto, header, CMT-4, cipher, truncation, and AAD errors collapse to
//!   the exact uniform oracle-safe message `"vault authentication failed"`.
//! - All file opens use `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` inside `WorkspaceJail`
//!   with post-open parent symlink containment verification.
//! - Cooperative cancellation returns `io::Error::other("cancelled")` (never `Interrupted`,
//!   which `read_up_to` retries).

#![forbid(unsafe_code)]

use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use vs_crypto::{AeadAlg, SecretKey32, Sha256Stream};
use vs_vault::{
    seal_vspk3_v2_stream, unseal_vspk3_v1, unseal_vspk3_v2_stream,
    verify_vspk3_v1_header_commitment, verify_vspk3_v2_header_commitment, Vspk3V2RandomAccess,
    VSPK3_V1_PAD_QUANTUM, VSPK3_V1_PREFIX_LEN, VSPK3_V2_CHUNK_PLAIN, VSPK3_V2_PREFIX_LEN,
};
use zeroize::Zeroizing;

use crate::ops::fs::{create_unique_sibling_temp, oracle_safe_error_hint, write_key_file_0600};
use crate::protocol::CallToolResult;
use crate::sanitize::sanitize_untrusted_text;
use crate::tools::{resolve_mcp_key, resolve_mcp_key_with_path, ToolContext};

/// Bounded legacy VSPK3 v1 fallback cap (64 MiB) so MCP worker RAM stays strictly bounded.
/// Streaming VSPK3 v2 uses constant RAM regardless of vault size.
const MAX_V1_FALLBACK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_V1_SEALED_BYTES: u64 = MAX_V1_FALLBACK_BYTES + 8192;

fn parse_cipher(raw: Option<&str>) -> Result<Option<AeadAlg>, CallToolResult> {
    match raw {
        None => Ok(None),
        Some("aes-gcm") => Ok(Some(AeadAlg::Aes256Gcm)),
        Some("chacha20") => Ok(Some(AeadAlg::ChaCha20Poly1305)),
        Some(_) => Err(CallToolResult::tool_error(
            "INVALID_PARAMS",
            "cipher must be 'aes-gcm' or 'chacha20'",
            None,
        )),
    }
}

fn oracle_safe_auth_failure() -> CallToolResult {
    let msg = "vault authentication failed";
    CallToolResult::tool_error("AUTH_FAILED", msg, oracle_safe_error_hint(msg))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultInspectArgs {
    path: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default = "default_domain")]
    domain: String,
    #[serde(default = "default_asset_id")]
    asset_id: String,
    #[serde(default = "default_context")]
    context: String,
    #[serde(default)]
    cipher: Option<String>,
}

fn default_domain() -> String {
    "default".into()
}
fn default_asset_id() -> String {
    "asset".into()
}
fn default_context() -> String {
    "prod".into()
}

pub fn call_vault_inspect(
    ctx: &ToolContext,
    raw: Value,
    cancel: &Arc<AtomicBool>,
) -> CallToolResult {
    let args: VaultInspectArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_vault_inspect parameters (expected path, optional key_file, domain, asset_id, context, cipher).",
                None,
            );
        }
    };
    let cipher_hint = match parse_cipher(args.cipher.as_deref()) {
        Ok(c) => c,
        Err(err) => return err,
    };
    let key = match resolve_mcp_key(ctx, args.key_file.as_deref()) {
        Ok(k) => k,
        Err(err) => return err,
    };
    let (canon, _rel) = match ctx.jail.resolve_existing_file(&args.path) {
        Ok(v) => v,
        Err(e) => {
            return CallToolResult::tool_error(
                e.code(),
                e.message(),
                Some("Pass a workspace-relative .vsp3 file inside --root."),
            );
        }
    };

    let candidates: &[AeadAlg] = match cipher_hint {
        Some(AeadAlg::Aes256Gcm) => &[AeadAlg::Aes256Gcm],
        Some(AeadAlg::ChaCha20Poly1305) => &[AeadAlg::ChaCha20Poly1305],
        None => &[AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305],
    };

    for &alg in candidates {
        if cancel.load(Ordering::Acquire) {
            return CallToolResult::tool_error("CANCELLED", "vs_vault_inspect was cancelled", None);
        }
        let Ok((file, _meta)) = ctx.jail.open_regular_file_confined(&canon, "vault") else {
            return oracle_safe_auth_failure();
        };
        if let Ok(ra) =
            Vspk3V2RandomAccess::open(&key, alg, &args.domain, &args.asset_id, &args.context, file)
        {
            let payload = json!({
                "ok": true,
                "format": "vspk3-v2-stream",
                "cipher": format!("{alg:?}"),
                "chunk_size": VSPK3_V2_CHUNK_PLAIN,
                "chunk_count": ra.chunk_count(),
            });
            return match CallToolResult::success(payload) {
                Ok(ok) => ok,
                Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
            };
        }
    }

    // Legacy VSPK3 v1 verification fallback when cipher is auto-detected.
    if cipher_hint.is_none() {
        if let Ok((mut f, meta)) = ctx.jail.open_regular_file_confined(&canon, "vault") {
            let len = meta.len();
            let min_v1 = (VSPK3_V1_PREFIX_LEN + VSPK3_V1_PAD_QUANTUM) as u64;
            if len >= min_v1
                && len <= MAX_V1_SEALED_BYTES
                && (len - VSPK3_V1_PREFIX_LEN as u64).is_multiple_of(VSPK3_V1_PAD_QUANTUM as u64)
            {
                let mut prefix92 = [0u8; VSPK3_V1_PREFIX_LEN];
                if f.read_exact(&mut prefix92).is_ok()
                    && verify_vspk3_v1_header_commitment(
                        &key,
                        &args.domain,
                        &args.asset_id,
                        &args.context,
                        &prefix92,
                    )
                    .is_ok()
                {
                    let mut blob = Vec::with_capacity((len as usize).min(16 * 1024 * 1024));
                    blob.extend_from_slice(&prefix92);
                    let remaining_cap = MAX_V1_SEALED_BYTES - (VSPK3_V1_PREFIX_LEN as u64);
                    let mut reader = CancellableReader {
                        inner: f,
                        cancel: Arc::clone(cancel),
                    };
                    let read_res = reader
                        .by_ref()
                        .take(remaining_cap + 1)
                        .read_to_end(&mut blob);
                    if cancel.load(Ordering::Acquire) {
                        return CallToolResult::tool_error(
                            "CANCELLED",
                            "vs_vault_inspect was cancelled",
                            None,
                        );
                    }
                    if read_res.is_ok() && (blob.len() as u64) <= MAX_V1_SEALED_BYTES {
                        let verified = unseal_vspk3_v1(
                            &key,
                            &args.domain,
                            &args.asset_id,
                            &args.context,
                            &blob,
                        )
                        .map(Zeroizing::new);
                        drop(blob);
                        if let Ok(plain) = verified {
                            drop(plain);
                            let payload = json!({
                                "ok": true,
                                "format": "vspk3-v1",
                                "cipher": Value::Null,
                                "chunk_size": Value::Null,
                                "chunk_count": Value::Null,
                            });
                            return match CallToolResult::success(payload) {
                                Ok(ok) => ok,
                                Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                            };
                        }
                    }
                }
            }
        }
    }

    oracle_safe_auth_failure()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeygenArgs {
    out: String,
}

pub fn call_keygen(ctx: &ToolContext, raw: Value, cancel: &Arc<AtomicBool>) -> CallToolResult {
    let args: KeygenArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_keygen parameters (expected workspace-relative 'out' path).",
                None,
            );
        }
    };
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_keygen was cancelled", None);
    }
    let out_target = match ctx.jail.resolve_write_target(&args.out, false) {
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
                Some("Choose a new non-hidden file path inside --root."),
            );
        }
    };
    let key = match SecretKey32::generate() {
        Ok(k) => k,
        Err(_) => {
            return CallToolResult::tool_error(
                "INTERNAL",
                "256-bit CSPRNG key generation failed",
                None,
            );
        }
    };
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_keygen was cancelled", None);
    }
    if let Err(e) = ctx.jail.verify_write_target_confined(&out_target, false) {
        let code = if e.message().contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            e.code()
        };
        return CallToolResult::tool_error(code, e.message(), None);
    }
    if let Err(e) = write_key_file_0600(&out_target.path, &key) {
        let code = if e.contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            "INTERNAL"
        };
        return CallToolResult::tool_error(
            code,
            if code == "ALREADY_EXISTS" {
                "Key file already exists; refusing to overwrite."
            } else {
                "Failed to write 0600 key file."
            },
            Some("Pick a new key file path."),
        );
    }
    drop(key);

    #[cfg(unix)]
    let mode = "0600";
    #[cfg(not(unix))]
    let mode = "owner-created";

    let payload = json!({
        "ok": true,
        "out": sanitize_untrusted_text(&out_target.rel_posix, 256),
        "bytes": 32,
        "format": "hex-256",
        "mode": mode,
    });
    match CallToolResult::success(payload) {
        Ok(ok) => ok,
        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
    }
}

struct CancellableShaReader<R> {
    inner: R,
    hasher: Sha256Stream,
    bytes: u64,
    cancel: Arc<AtomicBool>,
}

impl<R: Read> Read for CancellableShaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            // Must NOT use ErrorKind::Interrupted (vs-vault read_up_to retries Interrupted in a loop).
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

struct CancellableReader<R> {
    inner: R,
    cancel: Arc<AtomicBool>,
}

impl<R: Read> Read for CancellableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            // Must NOT use ErrorKind::Interrupted (vs-vault read_up_to retries Interrupted in a loop).
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.read(buf)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultSealArgs {
    in_path: String,
    out_path: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default = "default_domain")]
    domain: String,
    #[serde(default = "default_asset_id")]
    asset_id: String,
    #[serde(default = "default_context")]
    context: String,
    #[serde(default = "default_cipher")]
    cipher: String,
    #[serde(default)]
    overwrite: bool,
}

fn default_cipher() -> String {
    "aes-gcm".into()
}

pub fn call_vault_seal(ctx: &ToolContext, raw: Value, cancel: &Arc<AtomicBool>) -> CallToolResult {
    let args: VaultSealArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_vault_seal parameters (expected in_path, out_path, optional key_file, domain, asset_id, context, cipher, overwrite).",
                None,
            );
        }
    };
    let alg = match parse_cipher(Some(args.cipher.as_str())) {
        Ok(Some(a)) => a,
        Ok(None) => AeadAlg::Aes256Gcm,
        Err(err) => return err,
    };
    let (key, key_canon) = match resolve_mcp_key_with_path(ctx, args.key_file.as_deref()) {
        Ok(k) => k,
        Err(err) => return err,
    };
    let (in_canon, _) = match ctx.jail.resolve_existing_file(&args.in_path) {
        Ok(v) => v,
        Err(e) => return CallToolResult::tool_error(e.code(), e.message(), None),
    };
    let out_target = match ctx
        .jail
        .resolve_write_target(&args.out_path, args.overwrite)
    {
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
    if in_canon == out_target.path {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "in_path and out_path must not refer to the same file",
            None,
        );
    }
    if key_canon.as_ref().is_some_and(|kc| kc == &out_target.path) {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "out_path must not overwrite the active key_file",
            None,
        );
    }
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_vault_seal was cancelled", None);
    }

    let (input, _meta) = match ctx.jail.open_regular_file_confined(&in_canon, "input") {
        Ok(v) => v,
        Err(e) => return CallToolResult::tool_error("INVALID_PARAMS", e, None),
    };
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
    let (tmp_guard, output) = match create_unique_sibling_temp(&out_target.path) {
        Ok(v) => v,
        Err(_) => {
            return CallToolResult::tool_error("INTERNAL", "failed to stage temp output", None)
        }
    };
    let mut writer = BufWriter::new(output);
    let mut sha_reader = CancellableShaReader {
        inner: input,
        hasher: Sha256Stream::new(),
        bytes: 0,
        cancel: Arc::clone(cancel),
    };

    let written = {
        let reader = BufReader::new(&mut sha_reader);
        match seal_vspk3_v2_stream(
            &key,
            alg,
            &args.domain,
            &args.asset_id,
            &args.context,
            reader,
            &mut writer,
        ) {
            Ok(w) => w,
            Err(_) => {
                if cancel.load(Ordering::Acquire) {
                    return CallToolResult::tool_error(
                        "CANCELLED",
                        "vs_vault_seal was cancelled",
                        None,
                    );
                }
                return CallToolResult::tool_error("INTERNAL", "vault seal failed", None);
            }
        }
    };
    let plain_digest = sha_reader.hasher.finish();
    let plain_bytes = sha_reader.bytes;

    let inner = match writer.flush().and_then(|()| {
        writer
            .into_inner()
            .map_err(|e| std::io::Error::other(e.to_string()))
    }) {
        Ok(f) => f,
        Err(_) => {
            return CallToolResult::tool_error("INTERNAL", "failed to flush vault output", None)
        }
    };
    if inner.sync_all().is_err() {
        return CallToolResult::tool_error("INTERNAL", "failed to sync vault output", None);
    }
    drop(inner);

    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_vault_seal was cancelled", None);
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

    let persist_res = if args.overwrite {
        tmp_guard.persist(&out_target.path)
    } else {
        tmp_guard.persist_no_overwrite(&out_target.path)
    };
    if let Err(e) = persist_res {
        let code = if e.contains("already exists") {
            "ALREADY_EXISTS"
        } else {
            "INTERNAL"
        };
        let safe_msg = if code == "ALREADY_EXISTS" {
            "Destination file already exists; pass overwrite=true to replace an existing regular file."
        } else {
            "Failed to persist sealed vault output."
        };
        return CallToolResult::tool_error(code, safe_msg, None);
    }

    let payload = json!({
        "ok": true,
        "format": "vspk3-v2-stream",
        "cipher": format!("{alg:?}"),
        "chunk_size": VSPK3_V2_CHUNK_PLAIN,
        "input_bytes": plain_bytes,
        "plain_sha256": hex::encode(plain_digest),
        "output_bytes": written,
        "out": sanitize_untrusted_text(&out_target.rel_posix, 256),
    });
    match CallToolResult::success(payload) {
        Ok(ok) => ok,
        Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultUnsealArgs {
    in_path: String,
    out_path: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default = "default_domain")]
    domain: String,
    #[serde(default = "default_asset_id")]
    asset_id: String,
    #[serde(default = "default_context")]
    context: String,
    #[serde(default)]
    cipher: Option<String>,
    #[serde(default)]
    overwrite: bool,
}

pub fn call_vault_unseal(
    ctx: &ToolContext,
    raw: Value,
    cancel: &Arc<AtomicBool>,
) -> CallToolResult {
    let args: VaultUnsealArgs = match serde_json::from_value(raw) {
        Ok(a) => a,
        Err(_) => {
            return CallToolResult::tool_error(
                "INVALID_PARAMS",
                "Invalid vs_vault_unseal parameters (expected in_path, out_path, optional key_file, domain, asset_id, context, cipher, overwrite).",
                None,
            );
        }
    };
    let cipher_hint = match parse_cipher(args.cipher.as_deref()) {
        Ok(c) => c,
        Err(err) => return err,
    };
    let (key, key_canon) = match resolve_mcp_key_with_path(ctx, args.key_file.as_deref()) {
        Ok(k) => k,
        Err(err) => return err,
    };
    let (in_canon, _) = match ctx.jail.resolve_existing_file(&args.in_path) {
        Ok(v) => v,
        Err(e) => return CallToolResult::tool_error(e.code(), e.message(), None),
    };
    let out_target = match ctx
        .jail
        .resolve_write_target(&args.out_path, args.overwrite)
    {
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
    if in_canon == out_target.path {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "in_path and out_path must not refer to the same file",
            None,
        );
    }
    if key_canon.as_ref().is_some_and(|kc| kc == &out_target.path) {
        return CallToolResult::tool_error(
            "INVALID_PARAMS",
            "out_path must not overwrite the active key_file",
            None,
        );
    }
    if cancel.load(Ordering::Acquire) {
        return CallToolResult::tool_error("CANCELLED", "vs_vault_unseal was cancelled", None);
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

    // Stage temp output BEFORE checking crypto candidates so output directory errors
    // cannot serve as a ciphertext/header validity oracle.
    let (tmp_guard, mut output) = match create_unique_sibling_temp(&out_target.path) {
        Ok(v) => v,
        Err(_) => {
            return CallToolResult::tool_error("INTERNAL", "failed to stage temp output", None);
        }
    };

    let candidates: &[AeadAlg] = match cipher_hint {
        Some(AeadAlg::Aes256Gcm) => &[AeadAlg::Aes256Gcm],
        Some(AeadAlg::ChaCha20Poly1305) => &[AeadAlg::ChaCha20Poly1305],
        None => &[AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305],
    };

    for &alg in candidates {
        if cancel.load(Ordering::Acquire) {
            return CallToolResult::tool_error("CANCELLED", "vs_vault_unseal was cancelled", None);
        }
        let Ok((mut input, _meta)) = ctx.jail.open_regular_file_confined(&in_canon, "vault") else {
            return oracle_safe_auth_failure();
        };
        let mut prefix = [0u8; VSPK3_V2_PREFIX_LEN];
        if input.read_exact(&mut prefix).is_err() {
            continue;
        }
        if verify_vspk3_v2_header_commitment(
            &key,
            alg,
            &args.domain,
            &args.asset_id,
            &args.context,
            &prefix,
        )
        .is_err()
        {
            continue;
        }
        if input.rewind().is_err() {
            return oracle_safe_auth_failure();
        }
        let mut writer = BufWriter::new(output);
        let reader = BufReader::new(CancellableReader {
            inner: input,
            cancel: Arc::clone(cancel),
        });
        let plain_bytes = match unseal_vspk3_v2_stream(
            &key,
            alg,
            &args.domain,
            &args.asset_id,
            &args.context,
            reader,
            &mut writer,
        ) {
            Ok(n) => n,
            Err(_) => {
                if cancel.load(Ordering::Acquire) {
                    return CallToolResult::tool_error(
                        "CANCELLED",
                        "vs_vault_unseal was cancelled",
                        None,
                    );
                }
                return oracle_safe_auth_failure();
            }
        };
        let inner = match writer.flush().and_then(|()| {
            writer
                .into_inner()
                .map_err(|e| std::io::Error::other(e.to_string()))
        }) {
            Ok(f) => f,
            Err(_) => {
                return CallToolResult::tool_error("INTERNAL", "failed to flush output", None)
            }
        };
        if inner.sync_all().is_err() {
            return CallToolResult::tool_error("INTERNAL", "failed to sync output", None);
        }
        drop(inner);

        if cancel.load(Ordering::Acquire) {
            return CallToolResult::tool_error("CANCELLED", "vs_vault_unseal was cancelled", None);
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

        let persist_res = if args.overwrite {
            tmp_guard.persist(&out_target.path)
        } else {
            tmp_guard.persist_no_overwrite(&out_target.path)
        };
        if let Err(e) = persist_res {
            let code = if e.contains("already exists") {
                "ALREADY_EXISTS"
            } else {
                "INTERNAL"
            };
            let safe_msg = if code == "ALREADY_EXISTS" {
                "Destination file already exists; pass overwrite=true to replace an existing regular file."
            } else {
                "Failed to persist unsealed output."
            };
            return CallToolResult::tool_error(code, safe_msg, None);
        }

        let payload = json!({
            "ok": true,
            "format": "vspk3-v2-stream",
            "cipher": format!("{alg:?}"),
            "plain_bytes": plain_bytes,
            "out": sanitize_untrusted_text(&out_target.rel_posix, 256),
        });
        return match CallToolResult::success(payload) {
            Ok(ok) => ok,
            Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
        };
    }

    // Single-fd bounded legacy VSPK3 v1 fallback when cipher is auto-detected.
    if cipher_hint.is_none() {
        if let Ok((mut f, meta)) = ctx.jail.open_regular_file_confined(&in_canon, "vault") {
            let len = meta.len();
            let min_v1 = (VSPK3_V1_PREFIX_LEN + VSPK3_V1_PAD_QUANTUM) as u64;
            if len >= min_v1
                && len <= MAX_V1_SEALED_BYTES
                && (len - VSPK3_V1_PREFIX_LEN as u64).is_multiple_of(VSPK3_V1_PAD_QUANTUM as u64)
            {
                let mut prefix92 = [0u8; VSPK3_V1_PREFIX_LEN];
                if f.read_exact(&mut prefix92).is_ok()
                    && verify_vspk3_v1_header_commitment(
                        &key,
                        &args.domain,
                        &args.asset_id,
                        &args.context,
                        &prefix92,
                    )
                    .is_ok()
                {
                    let mut blob = Vec::with_capacity((len as usize).min(16 * 1024 * 1024));
                    blob.extend_from_slice(&prefix92);
                    let remaining_cap = MAX_V1_SEALED_BYTES - (VSPK3_V1_PREFIX_LEN as u64);
                    let mut reader = CancellableReader {
                        inner: f,
                        cancel: Arc::clone(cancel),
                    };
                    let read_res = reader
                        .by_ref()
                        .take(remaining_cap + 1)
                        .read_to_end(&mut blob);
                    if cancel.load(Ordering::Acquire) {
                        return CallToolResult::tool_error(
                            "CANCELLED",
                            "vs_vault_unseal was cancelled",
                            None,
                        );
                    }
                    if read_res.is_ok() && (blob.len() as u64) <= MAX_V1_SEALED_BYTES {
                        let unsealed = unseal_vspk3_v1(
                            &key,
                            &args.domain,
                            &args.asset_id,
                            &args.context,
                            &blob,
                        )
                        .map(Zeroizing::new);
                        drop(blob);
                        if let Ok(plain) = unsealed {
                            let plain_len = plain.len();
                            if output
                                .write_all(&plain)
                                .and_then(|()| output.sync_all())
                                .is_err()
                            {
                                return CallToolResult::tool_error(
                                    "INTERNAL",
                                    "failed to write unsealed output",
                                    None,
                                );
                            }
                            drop(plain);
                            drop(output);
                            if cancel.load(Ordering::Acquire) {
                                return CallToolResult::tool_error(
                                    "CANCELLED",
                                    "vs_vault_unseal was cancelled",
                                    None,
                                );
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
                            let persist_res = if args.overwrite {
                                tmp_guard.persist(&out_target.path)
                            } else {
                                tmp_guard.persist_no_overwrite(&out_target.path)
                            };
                            if let Err(e) = persist_res {
                                let code = if e.contains("already exists") {
                                    "ALREADY_EXISTS"
                                } else {
                                    "INTERNAL"
                                };
                                let safe_msg = if code == "ALREADY_EXISTS" {
                                    "Destination file already exists; pass overwrite=true to replace an existing regular file."
                                } else {
                                    "Failed to persist unsealed output."
                                };
                                return CallToolResult::tool_error(code, safe_msg, None);
                            }
                            let payload = json!({
                                "ok": true,
                                "format": "vspk3-v1",
                                "cipher": Value::Null,
                                "plain_bytes": plain_len,
                                "out": sanitize_untrusted_text(&out_target.rel_posix, 256),
                            });
                            return match CallToolResult::success(payload) {
                                Ok(ok) => ok,
                                Err(e) => CallToolResult::tool_error("LIMIT_EXCEEDED", e, None),
                            };
                        }
                    }
                }
            }
        }
    }

    oracle_safe_auth_failure()
}
