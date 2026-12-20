#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vibeslayer_core::{scan, VERSION};
use vs_crypto::{
    mint_session_grant, now_unix_secs, random_bytes, verify_session_grant, SessionGrantClaims,
};
use vs_nl::{translate as translate_nl, NaturalPlan};

use super::{kv_row, CmdResult, KeyArgs, RunCtx};
use crate::ui::{wrap_words, Ui};

#[derive(Subcommand)]
pub(crate) enum TokenCommands {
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
    push_wrapped_kv(&mut rows, ui, "Goal", &plan.goal, val_w, |_, s| {
        s.to_string()
    });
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

pub(crate) fn run_version(ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    if ctx.is_pretty() {
        ctx.show_banner("version", false, false);
        let ver_tag = format!("v{VERSION}");
        let crates = "vs-crypto, vs-vault, vs-watermark, vs-3d, vs-server, vs-nl";
        let rows = vec![
            kv_row(ui, "Version", &ver_tag, Some(ui.cyan_bold(&ver_tag))),
            kv_row(
                ui,
                "Safety",
                "unsafe_code = forbid",
                Some(ui.green_bold("unsafe_code = forbid")),
            ),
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

pub(crate) fn run_token(action: TokenCommands, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    match action {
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
            ctx.show_banner("token mint", true, false);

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
                eprintln!(
                    "  {}\n{}\n",
                    ui.dim("Token (triple-click to copy):"),
                    ui.cyan(&tok)
                );
            } else {
                println!(
                    "{}",
                    serde_json::json!({ "ok": true, "token": tok, "ttlSecs": ttl })
                );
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
            ctx.show_banner("token verify", true, false);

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
    }
}

pub(crate) fn run_scan(path: PathBuf, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let pretty = ctx.is_pretty();

    ctx.show_banner("scan", true, false);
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
                kv_row(
                    ui,
                    "Status",
                    "PASS (no hardcoded secrets)",
                    Some(ui.green_bold("PASS (no hardcoded secrets)")),
                ),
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

pub(crate) fn run_explain(sentence: Vec<String>, ctx: &mut RunCtx<'_>) -> CmdResult {
    let ui = ctx.ui;
    let json_flag = ctx.json;
    let pretty = ctx.is_pretty();

    ctx.show_banner("explain", true, false);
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

pub(crate) async fn run_ask(
    sentence: Vec<String>,
    dry_run: bool,
    ctx: &mut RunCtx<'_>,
) -> CmdResult {
    let ui = ctx.ui;
    let json_flag = ctx.json;
    let pretty = ctx.is_pretty();

    ctx.show_banner("ask", true, false);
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
    if ctx.no_anim {
        argv.push("--no-anim".to_string());
    }
    argv.extend(plan.argv.iter().cloned());
    let parsed = crate::Cli::try_parse_from(argv).map_err(|e| (1, e.to_string()))?;
    Box::pin(crate::run_async(parsed, ui, true, ctx.banner_shown)).await
}
