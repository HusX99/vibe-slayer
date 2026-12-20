#![forbid(unsafe_code)]

mod commands;
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use commands::security::{self, TokenCommands};
use commands::stream3d::{self, Serve3dArgs, Trace3dArgs};
use commands::vault::{self, PackArgs, PackV3Args, UnsealArgs, UnsealV3Args, VaultCommands};
use commands::web::{self, ServeArgs, WebsiteArgs};
use commands::{CmdResult, RunCtx};
use ui::Ui;
use vibeslayer_core::VERSION;

#[derive(Parser)]
#[command(
    name = "vibe-slayer",
    version = VERSION,
    about = "Anti-vibe-RE CLI: AEAD vaults, sealed web/3D servers, and blind leak tracing"
)]
pub(crate) struct Cli {
    /// Emit machine-readable JSON output (disables interactive terminal animations)
    #[arg(long, global = true, default_value_t = false)]
    json: bool,
    /// Disable terminal spinners and progress animations
    #[arg(long, global = true, default_value_t = false)]
    no_anim: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print version metadata as JSON
    Version,

    /// Run built-in cryptographic & watermark self-verification demo
    Demo,

    /// Serve a single .glb model or a directory of .glb models via server-side pixel streaming
    #[command(name = "serve-3d", alias = "serve3d")]
    Serve3d(Serve3dArgs),

    /// Blindly extract and verify the 64-bit forensic buyer_id from a leaked screenshot (survives crop, scale, JPEG)
    #[command(name = "trace-3d", alias = "trace3d")]
    Trace3d(Trace3dArgs),

    /// Streaming VSPK3 v2 / legacy v1 authenticated encryption vault
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },

    /// Bundle a static web / SPA directory into an authenticated `.vsweb` v2 archive
    Website(WebsiteArgs),

    /// Serve an authenticated `.vsweb` v2 bundle over async HTTP/1.1+HTTP/2 with ephemeral lease handshakes
    Serve(ServeArgs),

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
    Pack(PackArgs),

    /// [Compat] Unseal a legacy VSPK2 container
    Unseal(UnsealArgs),

    /// [Compat] Seal a file into VSPK3 (defaults to v1 for C/Go interop; pass --v2 for 64-bit STREAM)
    PackV3(PackV3Args),

    /// [Compat] Unseal VSPK3 v1 or VSPK3 v2 STREAM (auto-detected)
    UnsealV3(UnsealV3Args),
}

pub(crate) async fn run_async(
    cli: Cli,
    ui: &Ui,
    nested: bool,
    banner_shown: &mut bool,
) -> CmdResult {
    let mut ctx = RunCtx {
        ui,
        json: cli.json,
        no_anim: cli.no_anim,
        nested,
        banner_shown,
    };

    match cli.command {
        Commands::Version => security::run_version(&mut ctx),
        Commands::Demo => vault::run_demo(&mut ctx),
        Commands::Serve3d(args) => stream3d::run_serve_3d(args, &mut ctx).await,
        Commands::Trace3d(args) => stream3d::run_trace_3d(args, &mut ctx),
        Commands::Vault { action } => vault::run_vault(action, &mut ctx),
        Commands::Website(args) => web::run_website(args, &mut ctx),
        Commands::Serve(args) => web::run_serve(args, &mut ctx).await,
        Commands::Token { action } => security::run_token(action, &mut ctx),
        Commands::Scan { path } => security::run_scan(path, &mut ctx),
        Commands::AuditUx { path, strict } => web::run_audit_ux(path, strict, &mut ctx),
        Commands::Explain { sentence } => security::run_explain(sentence, &mut ctx),
        Commands::Ask { sentence, dry_run } => security::run_ask(sentence, dry_run, &mut ctx).await,
        Commands::Pack(args) => vault::run_pack(args, &mut ctx),
        Commands::Unseal(args) => vault::run_unseal(args, &mut ctx),
        Commands::PackV3(args) => vault::run_pack_v3(args, &mut ctx),
        Commands::UnsealV3(args) => vault::run_unseal_v3(args, &mut ctx),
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
    use vs_nl::translate as translate_nl;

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
    fn serve_and_serve3d_accept_require_veilbreak_key_flag() {
        let key = "0".repeat(32);
        let serve_cli = Cli::try_parse_from([
            "vibe-slayer",
            "serve",
            "./site.vsweb",
            "--allow-anonymous-public-site",
            "--require-veilbreak-key",
            &key,
        ])
        .unwrap();
        match serve_cli.command {
            Commands::Serve(args) => {
                assert_eq!(args.require_veilbreak_key.as_deref(), Some(key.as_str()));
            }
            _ => panic!("expected Serve"),
        }

        let serve3d_cli = Cli::try_parse_from([
            "vibe-slayer",
            "serve-3d",
            "./models",
            "--require-veilbreak-key",
            &key,
        ])
        .unwrap();
        match serve3d_cli.command {
            Commands::Serve3d(args) => {
                assert_eq!(args.require_veilbreak_key.as_deref(), Some(key.as_str()));
            }
            _ => panic!("expected Serve3d"),
        }
    }

    #[test]
    fn all_subcommands_and_aliases_parse_cleanly() {
        let cases: &[&[&str]] = &[
            &["vibe-slayer", "version"],
            &["vibe-slayer", "demo"],
            &["vibe-slayer", "serve3d", "./hero.glb"],
            &["vibe-slayer", "trace3d", "-i", "./leak.png"],
            &["vibe-slayer", "audit_ux", "./site", "--strict"],
            &["vibe-slayer", "token", "verify", "--token", "tok"],
            &[
                "vibe-slayer",
                "pack",
                "--asset-id",
                "a1",
                "--in",
                "./in.bin",
                "--out",
                "./out.vsp2",
            ],
            &[
                "vibe-slayer",
                "unseal",
                "--in",
                "./out.vsp2",
                "--out",
                "./restored.bin",
            ],
            &[
                "vibe-slayer",
                "pack-v3",
                "--asset-id",
                "a1",
                "--in",
                "./in.bin",
                "--out",
                "./out.vsp3",
                "--v2",
            ],
            &[
                "vibe-slayer",
                "unseal-v3",
                "--asset-id",
                "a1",
                "--in",
                "./out.vsp3",
                "--out",
                "./restored.bin",
            ],
            &["vibe-slayer", "ask", "run", "demo", "--dry-run"],
        ];
        for argv in cases {
            assert!(
                Cli::try_parse_from(*argv).is_ok(),
                "failed to parse CLI invocation: {argv:?}"
            );
        }
    }
}
