#![forbid(unsafe_code)]

mod commands;
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(feature = "mcp")]
use clap::Args;
use clap::{Parser, Subcommand};
use commands::security::{self, DoctorArgs, TokenCommands};
use commands::stream3d::{self, Serve3dArgs, Trace3dArgs};
use commands::vault::{self, PackArgs, PackV3Args, UnsealArgs, UnsealV3Args, VaultCommands};
use commands::web::{self, ServeArgs, WebsiteArgs};
use commands::{oracle_safe_error_hint, CmdResult, OutputFormat, RunCtx};
use ui::Ui;
use vibeslayer_core::VERSION;

#[cfg(feature = "mcp")]
const CLI_AFTER_HELP: &str = "\
Command Groups:
  Web & .vsweb         website, serve, audit-ux
  Vaults & AI Models   vault (seal, inspect, unseal)
  3D & Forensics       serve-3d, trace-3d
  Security & Ops       keygen, doctor, token, scan, demo, version
  MCP Server           mcp
  Natural Language     explain, ask

Tip: Pass --json for machine-readable output (and structured JSON errors on stderr),
or --no-anim / VIBESLAYER_NO_ANIM=1 to disable interactive terminal animations.";

#[cfg(not(feature = "mcp"))]
const CLI_AFTER_HELP: &str = "\
Command Groups:
  Web & .vsweb         website, serve, audit-ux
  Vaults & AI Models   vault (seal, inspect, unseal)
  3D & Forensics       serve-3d, trace-3d
  Security & Ops       keygen, doctor, token, scan, demo, version
  Natural Language     explain, ask

Tip: Pass --json for machine-readable output (and structured JSON errors on stderr),
or --no-anim / VIBESLAYER_NO_ANIM=1 to disable interactive terminal animations.";

#[cfg(feature = "mcp")]
#[derive(Args, Debug, Clone)]
pub(crate) struct McpArgs {
    /// Workspace root directory jail (every file path must resolve strictly inside this directory)
    #[arg(long, default_value = ".", env = "VS_MCP_ROOT")]
    pub(crate) root: PathBuf,
    /// Explicitly opt in to workspace-mutating tools (vs_keygen, vs_vault_seal, vs_vault_unseal, vs_seal_website)
    #[arg(long, default_value_t = false)]
    pub(crate) allow_write: bool,
    /// Explicitly opt in to reading VIBESLAYER_KEY from the MCP server process environment
    #[arg(long, default_value_t = false)]
    pub(crate) allow_env_key: bool,
    /// Startup-pinned loopback address permitted for vs_doctor /healthz probes (repeatable, e.g. 127.0.0.1:8080, [::1]:8080, or localhost:8080)
    #[arg(long = "allow-probe", value_name = "HOST:PORT")]
    pub(crate) allow_probe: Vec<String>,
    /// Maximum concurrent tool workers (clamped 1..=8)
    #[arg(long, default_value_t = 4)]
    pub(crate) max_concurrent: usize,
    /// Per-tool execution timeout in milliseconds (clamped 1000..=300000)
    #[arg(long, default_value_t = 30_000)]
    pub(crate) timeout_ms: u64,
}

#[derive(Parser)]
#[command(
    name = "vibe-slayer",
    version = VERSION,
    about = "Anti-vibe-RE CLI: AEAD vaults, sealed web/3D servers, and blind leak tracing",
    after_help = CLI_AFTER_HELP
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

    /// Generate a fresh CSPRNG 256-bit key file with 0600 permissions (never prints secret to stdout)
    Keygen {
        /// Output key file path (fails closed if the file already exists)
        #[arg(short = 'o', long = "out")]
        out: PathBuf,
    },

    /// Run offline key/bundle/env diagnostics or distroless loopback `/healthz` probes
    Doctor(DoctorArgs),

    /// Scan a file or directory for accidental hardcoded secrets and private keys
    Scan {
        /// File or directory to audit
        path: PathBuf,
        /// Output format (text, json, sarif)
        #[arg(long, value_enum)]
        format: Option<OutputFormat>,
    },

    /// Audit a web/shield directory for blocking cursor prompts, session continuity, clean URLs, WCAG contrast & .vsweb CSP readiness
    #[command(name = "audit-ux", alias = "audit_ux")]
    AuditUx {
        /// Site or sealed-deployment directory to audit
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Treat warnings (e.g. missing cross-route session cookie or .vsweb CSP readiness notes) as non-zero failures
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Output format (text, json, sarif)
        #[arg(long, value_enum)]
        format: Option<OutputFormat>,
    },

    /// Run the high-performance stdio Model Context Protocol (MCP) server (read-only by default)
    #[cfg(feature = "mcp")]
    Mcp(McpArgs),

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

    /// [Compat, deprecated in v3.0 — use `vault seal`] Seal a file into legacy VSPK2 container
    Pack(PackArgs),

    /// [Compat, deprecated in v3.0 — use `vault unseal`] Unseal a legacy VSPK2 container
    Unseal(UnsealArgs),

    /// [Compat, deprecated in v3.0 — use `vault seal`] Seal a file into VSPK3 (defaults to v1; pass --v2 for 64-bit STREAM)
    PackV3(PackV3Args),

    /// [Compat, deprecated in v3.0 — use `vault unseal`] Unseal VSPK3 v1 or VSPK3 v2 STREAM (auto-detected)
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
        Commands::Keygen { out } => security::run_keygen(out, &mut ctx),
        Commands::Doctor(args) => security::run_doctor(args, &mut ctx),
        Commands::Scan { path, format } => security::run_scan(path, format, &mut ctx),
        Commands::AuditUx {
            path,
            strict,
            format,
        } => web::run_audit_ux(path, strict, format, &mut ctx),
        #[cfg(feature = "mcp")]
        Commands::Mcp(_) => Err((1, "mcp server cannot be invoked via nested ask".into())),
        Commands::Explain { sentence } => security::run_explain(sentence, &mut ctx),
        Commands::Ask { sentence, dry_run } => security::run_ask(sentence, dry_run, &mut ctx).await,
        Commands::Pack(args) => vault::run_pack(args, &mut ctx),
        Commands::Unseal(args) => vault::run_unseal(args, &mut ctx),
        Commands::PackV3(args) => vault::run_pack_v3(args, &mut ctx),
        Commands::UnsealV3(args) => vault::run_unseal_v3(args, &mut ctx),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    #[cfg(feature = "mcp")]
    if let Commands::Mcp(args) = cli.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();

        use std::io::Write as _;
        let mut pinned_probes = Vec::new();
        for raw_probe in &args.allow_probe {
            match vs_mcp::ops::doctor::parse_loopback_probe_target(raw_probe, false) {
                Ok((_, addrs)) => {
                    for addr in addrs {
                        if !pinned_probes.contains(&addr) {
                            pinned_probes.push(addr);
                        }
                    }
                }
                Err(msg) => {
                    let _ = writeln!(std::io::stderr(), "vibe-slayer mcp: --allow-probe: {msg}");
                    return ExitCode::from(1);
                }
            }
        }
        let cfg = vs_mcp::McpConfig {
            root: args.root,
            allow_write: args.allow_write,
            allow_env_key: args.allow_env_key,
            allow_probe: pinned_probes,
            max_concurrent: args.max_concurrent,
            timeout_ms: args.timeout_ms,
        };
        return match vs_mcp::serve_stdio(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                let _ = writeln!(std::io::stderr(), "vibe-slayer mcp: {msg}");
                ExitCode::from(1)
            }
        };
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("warn,vs_server::audit=info")
            }),
        )
        .with_writer(std::io::stderr)
        .init();

    let emit_json_error = cli.json
        || matches!(
            cli.command,
            Commands::Scan {
                format: Some(OutputFormat::Json),
                ..
            } | Commands::AuditUx {
                format: Some(OutputFormat::Json),
                ..
            }
        );
    let machine_output = emit_json_error
        || matches!(
            cli.command,
            Commands::Scan {
                format: Some(OutputFormat::Sarif),
                ..
            } | Commands::AuditUx {
                format: Some(OutputFormat::Sarif),
                ..
            }
        );
    let ui = Ui::detect(machine_output, cli.no_anim);
    let mut banner_shown = false;
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vibe-slayer: failed to start async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run_async(cli, &ui, false, &mut banner_shown)) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            let hint = oracle_safe_error_hint(&msg);
            ui.finish_error_detail(code, &msg, hint, banner_shown, emit_json_error);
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
            "generate key ./vault.key",
            "generate key for ./weights.safetensors",
            "keygen .",
            "doctor probe 127.0.0.1:8080",
            "healthz localhost:8780",
            "doctor ./site.key ./site.vsweb",
            "doctor health check on port 8080",
            "doctor check",
            "check health of ./site",
            "audit website health and contrast ./site",
            "scan for new key leaks ./repo",
            "create a new bundle website ./dist with key",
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
            &["vibe-slayer", "keygen", "-o", "./site.key"],
            &["vibe-slayer", "doctor"],
            &["vibe-slayer", "doctor", "--probe", "127.0.0.1:8080"],
            &["vibe-slayer", "scan", ".", "--format", "sarif"],
            &["vibe-slayer", "audit-ux", "./site", "--format", "sarif"],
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
            #[cfg(feature = "mcp")]
            &["vibe-slayer", "mcp", "--root", "."],
            #[cfg(feature = "mcp")]
            &[
                "vibe-slayer",
                "mcp",
                "--root",
                ".",
                "--allow-write",
                "--allow-env-key",
                "--allow-probe",
                "127.0.0.1:8080",
                "--max-concurrent",
                "2",
                "--timeout-ms",
                "15000",
            ],
        ];
        for argv in cases {
            assert!(
                Cli::try_parse_from(*argv).is_ok(),
                "failed to parse CLI invocation: {argv:?}"
            );
        }
    }
}
