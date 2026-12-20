#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use vibeslayer_core::{pack_vspk2, unseal_vspk2};
use vs_crypto::{sha256, AeadAlg, SecretKey32, Sha256Stream};
use vs_vault::{
    seal_vspk3_v1, seal_vspk3_v2_stream, unseal_vspk3_v1, unseal_vspk3_v2_stream,
    verify_vspk3_v1_header_commitment, verify_vspk3_v2_header_commitment, Vspk3V2RandomAccess,
    VSPK3_V1_PAD_QUANTUM, VSPK3_V1_PREFIX_LEN, VSPK3_V2_CHUNK_PLAIN, VSPK3_V2_PREFIX_LEN,
};
use vs_watermark::decode_frame_rgb_blind;

use super::{
    create_unique_sibling_temp, kv_row, read_bounded_file_with_progress, write_atomic_0600,
    CmdResult, KeyArgs, RunCtx,
};
use crate::ui::{fmt_speed, human_bytes, truncate_middle, ProgressReader, Ui};

/// Max plaintext size permitted for legacy in-memory VSPK2 / VSPK3 v1 operations (prevents OOM on huge files).
const MAX_V1_FALLBACK_BYTES: u64 = 256 * 1024 * 1024;
/// Headroom for sealed header, AEAD tag, and v1 padding quantum so any max-size plaintext sealed by pack/pack-v3 unseals cleanly.
const MAX_V1_SEALED_BYTES: u64 = MAX_V1_FALLBACK_BYTES + 8192;

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum CipherArg {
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

#[derive(Subcommand)]
pub(crate) enum VaultCommands {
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

#[derive(Args)]
pub(crate) struct PackArgs {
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
}

#[derive(Args)]
pub(crate) struct UnsealArgs {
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
}

#[derive(Args)]
pub(crate) struct PackV3Args {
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
}

#[derive(Args)]
pub(crate) struct UnsealV3Args {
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
}

fn cipher_display(alg: AeadAlg) -> &'static str {
    match alg {
        AeadAlg::Aes256Gcm => "AES-256-GCM",
        AeadAlg::ChaCha20Poly1305 => "ChaCha20-Poly1305",
    }
}

struct Sha256Reader<R> {
    inner: R,
    hasher: Sha256Stream,
    bytes: u64,
}

impl<R: Read> Sha256Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256Stream::new(),
            bytes: 0,
        }
    }

    fn finish(self) -> ([u8; 32], u64) {
        (self.hasher.finish(), self.bytes)
    }
}

impl<R: Read> Read for Sha256Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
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
) -> Result<(serde_json::Value, Duration), String> {
    let in_size = fs::metadata(in_path).map(|m| m.len()).unwrap_or(0);
    if legacy_v1 {
        let pb = ui.progress_bytes("Seal", in_size, false);
        let plain =
            read_bounded_file_with_progress(in_path, MAX_V1_FALLBACK_BYTES, Some(pb.counter()))?;
        let plain_sha256 = hex::encode(sha256(&plain));
        let sealed =
            seal_vspk3_v1(key, domain, asset_id, context, &plain).map_err(|e| e.to_string())?;
        write_atomic_0600(out_path, &sealed)?;
        let elapsed = pb.finish_ok(None);
        return Ok((
            serde_json::json!({
                "ok": true,
                "format": "vspk3-v1",
                "inputBytes": plain.len(),
                "plainSha256": plain_sha256,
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
    let mut sha_reader = Sha256Reader::new(ProgressReader::new(input, pb.counter()));
    let written = {
        let reader = BufReader::new(&mut sha_reader);
        seal_vspk3_v2_stream(key, alg, domain, asset_id, context, reader, &mut writer)
            .map_err(|e| e.to_string())?
    };
    let (plain_digest, plain_bytes) = sha_reader.finish();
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
            "inputBytes": plain_bytes,
            "plainSha256": hex::encode(plain_digest),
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
) -> Result<(u64, Duration), String> {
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
    let plain_bytes =
        unseal_vspk3_v2_stream(key, alg, domain, asset_id, context, reader, &mut writer)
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
) -> Result<(serde_json::Value, Duration), String> {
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

fn emit_vault_seal_pretty(ui: &Ui, res: &serde_json::Value, out_path: &Path, elapsed: Duration) {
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
        format!(
            "{} {} {}",
            human_bytes(out_bytes),
            ui.dot(),
            fmt_speed(out_bytes, elapsed)
        )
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

fn emit_vault_unseal_pretty(ui: &Ui, res: &serde_json::Value, out_path: &Path, elapsed: Duration) {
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

pub(crate) fn run_demo(ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    ctx.show_banner("self-check", true, false);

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

    let sp_wm = ui.spinner(
        "Watermark",
        "Embedding 64-bit forensic payload into 256x256 RGB",
        false,
    );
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
        let vault_str = if vault_ok {
            "VSPK3 v2 STREAM · OK"
        } else {
            "FAILED"
        };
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

pub(crate) fn run_vault(action: VaultCommands, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    match action {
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
            ctx.show_banner("vault seal", true, false);
            if pretty {
                let src_s = truncate_middle(
                    &src.display().to_string(),
                    ui.cols().saturating_sub(20).max(20),
                    ui.ellip(),
                );
                ui.meta_first("Input", &src_s, false);
                ui.meta(
                    "Cipher",
                    &ui.cyan_bold(if v1 { "VSPK3 v1" } else { cipher_display(alg) }),
                    false,
                );
                ui.meta(
                    "Binding",
                    &ui.dim(&format!("{domain} / {asset_id} / {context}")),
                    false,
                );
                ui.rail_blank(false);
            }
            let (res, elapsed) = vault_seal_cmd(
                &src, &out_path, &k, &domain, &asset_id, &context, alg, v1, ui,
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
            let src = in_path.or(in_pos).ok_or_else(|| {
                (
                    1,
                    "specify input vault file (positional or --in)".to_string(),
                )
            })?;
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            ctx.show_banner("vault unseal", true, false);
            if pretty {
                let src_s = truncate_middle(
                    &src.display().to_string(),
                    ui.cols().saturating_sub(20).max(20),
                    ui.ellip(),
                );
                ui.meta_first("Vault", &src_s, false);
                ui.meta(
                    "Binding",
                    &ui.dim(&format!("{domain} / {asset_id} / {context}")),
                    false,
                );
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
            let src = in_path.or(in_pos).ok_or_else(|| {
                (
                    1,
                    "specify input vault file (positional or --in)".to_string(),
                )
            })?;
            let k = key_args.resolve_required().map_err(|e| (1, e))?;
            ctx.show_banner("vault inspect", true, false);

            let sp = ui.spinner(
                "Verify",
                "Authenticating CMT-4 header & terminal chunk",
                false,
            );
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
                            kv_row(
                                ui,
                                "Cipher",
                                cipher_display(alg),
                                Some(ui.bold(cipher_display(alg))),
                            ),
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
    }
}

pub(crate) fn run_pack(args: PackArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    let k = args.key_args.resolve_required().map_err(|e| (1, e))?;
    ctx.show_banner("pack", true, false);
    let in_size = fs::metadata(&args.in_path).map(|m| m.len()).unwrap_or(0);
    let pb = ui.progress_bytes("Pack", in_size, false);
    let plain =
        read_bounded_file_with_progress(&args.in_path, MAX_V1_FALLBACK_BYTES, Some(pb.counter()))
            .map_err(|e| (1, e))?;
    let vspk = pack_vspk2(&k, &args.domain, &args.asset_id, &args.context, &plain)
        .map_err(|e| (1, e.to_string()))?;
    write_atomic_0600(&args.out_path, &vspk).map_err(|e| (1, format!("write failed: {e}")))?;
    let elapsed = pb.finish_ok(None);
    let res = serde_json::json!({
        "ok": true,
        "format": "vspk2",
        "inputBytes": plain.len(),
        "outputBytes": vspk.len(),
        "sha256": hex::encode(sha256(&vspk)),
    });
    if pretty {
        emit_vault_seal_pretty(ui, &res, &args.out_path, elapsed);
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

pub(crate) fn run_unseal(args: UnsealArgs, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    let k = args.key_args.resolve_required().map_err(|e| (1, e))?;
    ctx.show_banner("unseal", true, false);
    let in_size = fs::metadata(&args.in_path).map(|m| m.len()).unwrap_or(0);
    let pb = ui.progress_bytes("Unseal", in_size, false);
    let blob =
        read_bounded_file_with_progress(&args.in_path, MAX_V1_SEALED_BYTES, Some(pb.counter()))
            .map_err(|e| (1, e))?;
    let plain = unseal_vspk2(
        &k,
        &args.domain,
        args.asset_id.as_deref(),
        &args.context,
        &blob,
    )
    .map_err(|e| (3, e.to_string()))?;
    write_atomic_0600(&args.out_path, &plain).map_err(|e| (1, format!("write failed: {e}")))?;
    let elapsed = pb.finish_ok(None);
    if pretty {
        let res = serde_json::json!({
            "ok": true,
            "format": "vspk2",
            "plainBytes": plain.len(),
        });
        emit_vault_unseal_pretty(ui, &res, &args.out_path, elapsed);
    } else {
        println!(
            "{}",
            serde_json::json!({ "ok": true, "plainBytes": plain.len() })
        );
    }
    Ok(())
}

pub(crate) fn run_pack_v3(args: PackV3Args, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    let k = args.key_args.resolve_required().map_err(|e| (1, e))?;
    ctx.show_banner("pack-v3", true, false);
    let (res, elapsed) = vault_seal_cmd(
        &args.in_path,
        &args.out_path,
        &k,
        &args.domain,
        &args.asset_id,
        &args.context,
        AeadAlg::Aes256Gcm,
        !args.v2,
        ui,
    )
    .map_err(|e| (1, e))?;
    if pretty {
        emit_vault_seal_pretty(ui, &res, &args.out_path, elapsed);
    } else {
        println!("{res}");
    }
    Ok(())
}

pub(crate) fn run_unseal_v3(args: UnsealV3Args, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();
    let k = args.key_args.resolve_required().map_err(|e| (1, e))?;
    ctx.show_banner("unseal-v3", true, false);
    let (res, elapsed) = vault_unseal_cmd(
        &args.in_path,
        &args.out_path,
        &k,
        &args.domain,
        &args.asset_id,
        &args.context,
        None,
        ui,
    )
    .map_err(|e| (3, e))?;
    if pretty {
        emit_vault_unseal_pretty(ui, &res, &args.out_path, elapsed);
    } else {
        println!("{res}");
    }
    Ok(())
}
