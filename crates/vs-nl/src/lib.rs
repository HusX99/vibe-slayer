//! `vs-nl`: Compact, modular, offline deterministic natural-language command builder.
//!
//! Design (`#![forbid(unsafe_code)]`):
//! - Tokenizes quoted paths (`"./my model.glb"`) without letting mid-word apostrophes (`let's`)
//!   break quoting, rejects hyphen-prefixed flag injection tokens (`--in=...`), and POSIX-quotes
//!   display/next commands safely against shell metacharacters.
//! - Strips extracted path tokens BEFORE whole-word verb classification, trims trailing sentence
//!   punctuation (`"run demo."`), and avoids CWD-filename hijacking.
//! - Emits canonical v2 CLI invocations (`serve-3d --bind`, `trace-3d`, `vault seal/unseal/inspect`,
//!   `website`, `serve`, `token mint`, `keygen`, `doctor`, `scan`, `audit-ux`, `demo`) guaranteed
//!   to parse cleanly in `vibe-slayer`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NaturalPlan {
    pub input: String,
    pub intent: String,
    pub goal: String,
    pub argv: Vec<String>,
    pub reasons: Vec<String>,
    pub next_command: Option<String>,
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

impl NaturalPlan {
    pub fn display_command(&self) -> String {
        let mut out = String::from("vibe-slayer");
        for arg in &self.argv {
            out.push(' ');
            out.push_str(&shell_quote(arg));
        }
        out
    }
}

fn tokenize_shell_like(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            // Only enter quote mode at start of token so contractions ("let's", "bob's") stay intact (Loop 3 MED-14)
            None if (ch == '"' || ch == '\'') && cur.is_empty() => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_path_token(w: &str) -> bool {
    let clean = w.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')'));
    // Reject hyphen-prefixed flag injection tokens (e.g. `--in=/etc/passwd.vsp3`, `-h.bin` — Loop 3 MED-13)
    if clean.is_empty() || clean.starts_with('-') {
        return false;
    }
    clean == "."
        || clean == ".."
        || clean.starts_with("./")
        || clean.starts_with("../")
        || clean.starts_with('/')
        || [
            ".glb",
            ".vspk3",
            ".vsp3",
            ".vsweb",
            ".safetensors",
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
            ".bin",
            ".key",
        ]
        .iter()
        .any(|ext| clean.to_ascii_lowercase().ends_with(ext))
}

fn has_word(words: &[String], candidates: &[&str]) -> bool {
    words
        .iter()
        .any(|w| candidates.iter().any(|c| w.eq_ignore_ascii_case(c)))
}

fn has_unnegated_public_anon(words: &[String]) -> bool {
    const NEGATIONS: &[&str] = &[
        "no",
        "not",
        "never",
        "without",
        "disable",
        "disabled",
        "disabling",
        "forbid",
        "forbidden",
        "forbidding",
        "disallow",
        "disallowed",
        "disallowing",
        "deny",
        "denied",
        "denying",
        "block",
        "blocked",
        "blocking",
        "reject",
        "rejected",
        "rejecting",
        "prevent",
        "prevented",
        "preventing",
        "off",
        "false",
        "don't",
        "dont",
        "cannot",
        "can't",
        "cant",
    ];
    if words.iter().any(|w| {
        matches!(
            w.as_str(),
            "non-anonymous" | "non-public" | "nonanonymous" | "nonpublic"
        )
    }) {
        return false;
    }
    let mut saw_positive = false;
    for (idx, w) in words.iter().enumerate() {
        if !matches!(w.as_str(), "public" | "anonymous" | "anon") {
            continue;
        }
        // Check negation scoped around this public/anonymous clause (up to 6 words before or 3 words after)
        let pre_start = idx.saturating_sub(6);
        let post_end = (idx + 4).min(words.len());
        let pre_neg = words[pre_start..idx]
            .iter()
            .any(|p| NEGATIONS.contains(&p.as_str()));
        let post_neg = words[idx + 1..post_end].iter().any(|p| {
            matches!(
                p.as_str(),
                "off" | "false" | "disabled" | "forbidden" | "disallowed" | "denied" | "blocked"
            )
        });
        if pre_neg || post_neg {
            return false;
        }
        saw_positive = true;
    }
    saw_positive
}

enum ProbeParse {
    Loopback(String),
    Rejected(String),
    None,
}

fn extract_loopback_probe(tokens: &[String]) -> ProbeParse {
    for raw in tokens {
        let trimmed =
            raw.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '.' | '!' | '?'));
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(scheme_pos) = lower.find("://") {
            if &lower[..scheme_pos] != "http" {
                return ProbeParse::Rejected(trimmed.to_string());
            }
            let rest = &trimmed[scheme_pos + 3..];
            if rest.bytes().any(|b| {
                b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'@' | b'?' | b'#')
            }) {
                return ProbeParse::Rejected(trimmed.to_string());
            }
            let authority = rest
                .strip_suffix("/healthz")
                .or_else(|| rest.strip_suffix('/'))
                .unwrap_or(rest);
            if authority.is_empty() || authority.contains('/') {
                return ProbeParse::Rejected(trimmed.to_string());
            }
            if let Some((host, port_str)) = authority.rsplit_once(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    if port >= 1
                        && (host.eq_ignore_ascii_case("localhost")
                            || host == "127.0.0.1"
                            || host == "[::1]")
                    {
                        let normalized_host = if host.eq_ignore_ascii_case("localhost") {
                            "localhost"
                        } else {
                            host
                        };
                        return ProbeParse::Loopback(format!("{normalized_host}:{port}"));
                    }
                }
            }
            return ProbeParse::Rejected(trimmed.to_string());
        }

        let candidate = trimmed
            .strip_suffix("/healthz")
            .or_else(|| trimmed.strip_suffix('/'))
            .unwrap_or(trimmed);
        if candidate.contains('/') || candidate.contains('\\') {
            continue;
        }
        if let Some((host, port_str)) = candidate.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if !host.is_empty() && !host.chars().any(char::is_whitespace) {
                    let valid_host = host.eq_ignore_ascii_case("localhost")
                        || host == "127.0.0.1"
                        || host == "[::1]";
                    if port >= 1 && valid_host {
                        let normalized_host = if host.eq_ignore_ascii_case("localhost") {
                            "localhost"
                        } else {
                            host
                        };
                        return ProbeParse::Loopback(format!("{normalized_host}:{port}"));
                    }
                    return ProbeParse::Rejected(trimmed.to_string());
                }
            }
        }
    }
    ProbeParse::None
}

fn is_non_key_asset_path(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    p == "."
        || p == ".."
        || p.ends_with('/')
        || [
            ".glb",
            ".vspk3",
            ".vsp3",
            ".vsweb",
            ".safetensors",
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
            ".bin",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn pick_keygen_out_path(raw_tokens: &[String], paths: &[String]) -> String {
    if let Some(key_path) = paths
        .iter()
        .find(|p| p.to_ascii_lowercase().ends_with(".key"))
    {
        return key_path.clone();
    }
    for p in paths {
        if is_non_key_asset_path(p) {
            continue;
        }
        // Reject paths preceded by "for", "of", "in", or "website" (e.g. "generate key for website ./dist")
        let idx = raw_tokens.iter().position(|t| {
            t.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')')) == p.as_str()
        });
        let preceded_by_target_prep = idx.is_some_and(|i| {
            let start = i.saturating_sub(2);
            raw_tokens[start..i].iter().any(|prev| {
                let w = prev
                    .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '.'))
                    .to_ascii_lowercase();
                matches!(w.as_str(), "for" | "of" | "in" | "website" | "site" | "dir")
            })
        });
        if !preceded_by_target_prep {
            return p.clone();
        }
    }
    "./vault.key".to_string()
}

fn extract_port(words: &[String], default_port: u16) -> u16 {
    for w in words.windows(2) {
        if w[0].eq_ignore_ascii_case("port") || w[0].eq_ignore_ascii_case("on") {
            if let Ok(p) = w[1]
                .trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u16>()
            {
                if p >= 80 {
                    return p;
                }
            }
        }
    }
    default_port
}

/// Translate plain English into an auditable Vibe-Slayer v2 CLI plan (offline and deterministic).
pub fn translate(input: &str) -> Result<NaturalPlan, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "Provide a plain-English request, e.g.: explain \"stream ./hero.glb on port 8790\""
                .into(),
        );
    }

    let raw_tokens = tokenize_shell_like(trimmed);
    let mut paths = Vec::new();
    let mut prose_words = Vec::new();
    for tok in &raw_tokens {
        let path_clean = tok
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')'))
            .to_string();
        if is_path_token(&path_clean) {
            paths.push(path_clean);
        } else {
            let word_clean = tok
                .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '.' | '!' | '?'))
                .to_ascii_lowercase();
            if !word_clean.is_empty() {
                prose_words.push(word_clean);
            }
        }
    }

    // 1. Explicit `audit-ux`, `keygen`, or `doctor` command names take priority
    let explicit_audit_ux = has_word(&prose_words, &["audit-ux", "audit_ux"]);
    if explicit_audit_ux {
        let target = paths.first().cloned().unwrap_or_else(|| ".".to_string());
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "audit-ux".into(),
            goal: format!(
                "Audit {target} for silent-UX shield hygiene, cross-page session continuity, clean routes, and WCAG hero contrast"
            ),
            argv: vec!["audit-ux".into(), target],
            reasons: vec![
                "Catches blocking cursor/tap prompts, missing session cookies, `.html` link leaks, and tablet contrast regressions".into(),
            ],
            next_command: None,
        });
    }

    let build_keygen_plan = |out: String| {
        NaturalPlan {
        input: trimmed.into(),
        intent: "keygen".into(),
        goal: format!("Generate a fresh CSPRNG 256-bit key file with 0600 permissions -> {out}"),
        argv: vec!["keygen".into(), "-o".into(), out],
        reasons: vec![
            "Creates key file with O_EXCL/create_new + 0600 permissions without printing secret bytes to stdout".into(),
        ],
        next_command: None,
    }
    };

    if has_word(&prose_words, &["keygen"]) {
        return Ok(build_keygen_plan(pick_keygen_out_path(&raw_tokens, &paths)));
    }

    let build_doctor_plan = || -> Result<NaturalPlan, String> {
        let probe = match extract_loopback_probe(&raw_tokens) {
            ProbeParse::Loopback(addr) => Some(addr),
            ProbeParse::Rejected(bad) => {
                return Err(format!(
                    "doctor --probe only supports loopback targets (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>); refusing '{bad}'"
                ));
            }
            ProbeParse::None => prose_words.windows(2).find_map(|w| {
                if w[0].eq_ignore_ascii_case("port") || w[0].eq_ignore_ascii_case("on") {
                    w[1].trim_matches(|c: char| !c.is_ascii_digit())
                        .parse::<u16>()
                        .ok()
                        .filter(|&p| p >= 80)
                        .map(|p| format!("127.0.0.1:{p}"))
                } else {
                    None
                }
            }),
        };
        let key_path = paths
            .iter()
            .find(|p| p.to_ascii_lowercase().ends_with(".key"))
            .cloned();
        let bundle_path = paths
            .iter()
            .find(|p| p.to_ascii_lowercase().ends_with(".vsweb"))
            .cloned();
        let mut argv = vec!["doctor".into()];
        let mut parts = Vec::new();
        if let Some(ref kp) = key_path {
            argv.push("--key-file".into());
            argv.push(kp.clone());
            parts.push(format!("key {kp}"));
        }
        if let Some(ref bp) = bundle_path {
            argv.push("--bundle".into());
            argv.push(bp.clone());
            parts.push(format!("bundle {bp}"));
        }
        if let Some(ref addr) = probe {
            argv.push("--probe".into());
            argv.push(addr.clone());
            parts.push(format!("/healthz probe at {addr}"));
        }
        let goal = if parts.is_empty() {
            "Run local VibeSlayer key, bundle, and environment diagnostics".to_string()
        } else {
            format!("Run VibeSlayer doctor checks ({})", parts.join(", "))
        };
        Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "doctor".into(),
            goal,
            argv,
            reasons: vec![
                "Runs zero-dependency loopback-only /healthz probe and strict 0600 key/bundle checks".into(),
            ],
            next_command: None,
        })
    };

    if has_word(&prose_words, &["doctor"]) {
        return build_doctor_plan();
    }

    // 2. Token minting before generic verbs so "mint token for ./hero.glb" routes to `token mint` (Loop 3 MED-15)
    if has_word(&prose_words, &["token", "grant", "mint"]) {
        let asset_id = paths
            .first()
            .and_then(|p| {
                std::path::Path::new(p)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .map(String::from)
            })
            .unwrap_or_else(|| "model".to_string());
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "token-mint".into(),
            goal: format!("Mint an IP-agnostic HMAC-SHA256 session grant token for {asset_id}"),
            argv: vec![
                "token".into(),
                "mint".into(),
                "--subject".into(),
                "viewer-1".into(),
                "--asset-id".into(),
                asset_id,
            ],
            reasons: vec![
                "Binds subject, origin audience, asset_id, scope, and jti with expiry".into(),
            ],
            next_command: None,
        });
    }

    // 3. Explicit scan/audit verbs ONLY (never bare nouns "secrets"/"leaks" — Loop 3 MED-15)
    if has_word(&prose_words, &["scan", "audit"]) {
        let target = paths.first().cloned().unwrap_or_else(|| ".".to_string());
        let explicit_scan =
            has_word(&prose_words, &["scan"]) && !has_word(&prose_words, &["audit"]);
        let asks_secret_scan = explicit_scan
            || has_word(
                &prose_words,
                &[
                    "secret",
                    "secrets",
                    "key",
                    "keys",
                    "leak",
                    "leaks",
                    "credential",
                    "credentials",
                ],
            );
        let asks_ux_audit = !asks_secret_scan
            && has_word(
                &prose_words,
                &[
                    "ux",
                    "ui",
                    "contrast",
                    "cursor",
                    "interstitial",
                    "silent",
                    "viewport",
                    "tablet",
                    "mobile",
                ],
            );
        if asks_ux_audit {
            return Ok(NaturalPlan {
                input: trimmed.into(),
                intent: "audit-ux".into(),
                goal: format!(
                    "Audit {target} for silent-UX shield hygiene, cross-page session continuity, clean routes, and WCAG hero contrast"
                ),
                argv: vec!["audit-ux".into(), target],
                reasons: vec![
                    "Catches blocking cursor/tap prompts, missing session cookies, `.html` link leaks, and tablet contrast regressions".into(),
                ],
                next_command: None,
            });
        }
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "scan".into(),
            goal: format!("Scan {target} for hardcoded secrets and private keys"),
            argv: vec!["scan".into(), target],
            reasons: vec!["Read-only static secret & key audit across source files".into()],
            next_command: None,
        });
    }

    // 3b. Heuristic `keygen` (only when no other primary action verb like bundle/seal/serve/stream/trace is present)
    let has_other_primary_action = has_word(
        &prose_words,
        &[
            "seal",
            "encrypt",
            "unseal",
            "decrypt",
            "restore",
            "inspect",
            "bundle",
            "website",
            "pack-site",
            "serve",
            "stream",
            "trace",
            "attribute",
        ],
    );
    if !has_other_primary_action
        && has_word(&prose_words, &["generate", "create", "new"])
        && has_word(&prose_words, &["key", "keyfile"])
    {
        return Ok(build_keygen_plan(pick_keygen_out_path(&raw_tokens, &paths)));
    }

    // 3c. Heuristic `doctor` / loopback `/healthz` probe (route plain site-dir "check health of ./site" to `audit-ux`)
    if has_word(&prose_words, &["health", "healthz", "probe"]) {
        let has_doctor_target = !matches!(extract_loopback_probe(&raw_tokens), ProbeParse::None)
            || prose_words.windows(2).any(|w| {
                (w[0].eq_ignore_ascii_case("port") || w[0].eq_ignore_ascii_case("on"))
                    && w[1]
                        .trim_matches(|c: char| !c.is_ascii_digit())
                        .parse::<u16>()
                        .ok()
                        .is_some_and(|p| p >= 80)
            })
            || paths.iter().any(|p| {
                let l = p.to_ascii_lowercase();
                l.ends_with(".key") || l.ends_with(".vsweb")
            });
        if !has_doctor_target && !paths.is_empty() && !has_word(&prose_words, &["healthz", "probe"])
        {
            let target = paths[0].clone();
            return Ok(NaturalPlan {
                input: trimmed.into(),
                intent: "audit-ux".into(),
                goal: format!(
                    "Audit {target} for silent-UX shield hygiene, cross-page session continuity, clean routes, and WCAG hero contrast"
                ),
                argv: vec!["audit-ux".into(), target],
                reasons: vec![
                    "Catches blocking cursor/tap prompts, missing session cookies, `.html` link leaks, and tablet contrast regressions".into(),
                ],
                next_command: None,
            });
        }
        return build_doctor_plan();
    }

    // 3. Blind forensic watermark tracing (only trigger on bare "watermark" if NOT streaming/serving 3D)
    let is_streaming_3d = has_word(&prose_words, &["stream", "serve", "3d", "mesh", "cad"]);
    if has_word(&prose_words, &["trace", "attribute"])
        || (has_word(&prose_words, &["watermark"]) && !is_streaming_3d)
    {
        let img = paths
            .first()
            .cloned()
            .ok_or_else(|| "Specify the leaked image path (e.g. ./leaked.png)".to_string())?;
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "trace-3d".into(),
            goal: format!("Extract blind crop/scale-resilient 64-bit forensic watermark from {img}"),
            argv: vec!["trace-3d".into(), "--image".into(), img],
            reasons: vec![
                "Runs 128x128 2D-FFT phase-correlation sync + mid-band DCT blind decoder with 32-bit MAC".into(),
                "Reads key from VIBESLAYER_KEY env or pass --key-file <path>".into(),
            ],
            next_command: None,
        });
    }

    // 4. Vault inspect
    if has_word(&prose_words, &["inspect"]) {
        let target = paths
            .first()
            .cloned()
            .ok_or_else(|| "Specify the VSPK3 v2 vault path (e.g. ./asset.vsp3)".to_string())?;
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "vault-inspect".into(),
            goal: format!("Verify header commitment and chunk layout of {target}"),
            argv: vec!["vault".into(), "inspect".into(), target],
            reasons: vec![
                "Authenticates 64-byte header commitment and terminal chunk in O(1)".into(),
            ],
            next_command: None,
        });
    }

    // 5. Vault unseal
    if has_word(&prose_words, &["unseal", "decrypt", "restore"]) {
        let target = paths
            .first()
            .cloned()
            .ok_or_else(|| "Specify the sealed vault file (e.g. ./asset.vsp3)".to_string())?;
        let out = target
            .strip_suffix(".vsp3")
            .or_else(|| target.strip_suffix(".vspk3"))
            .map(|s| format!("{s}.restored"))
            .unwrap_or_else(|| format!("{target}.restored"));
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "vault-unseal".into(),
            goal: format!("Stream-unseal VSPK3 v2 vault {target} -> {out}"),
            argv: vec!["vault".into(), "unseal".into(), target, "-o".into(), out],
            reasons: vec![
                "64-bit STREAM chunked AEAD + atomic 0600 temp staging + constant-time CMT-4"
                    .into(),
                "Reads key from VIBESLAYER_KEY env or pass --key-file <path>".into(),
            ],
            next_command: None,
        });
    }

    let is_public_anon = has_unnegated_public_anon(&prose_words);

    // 6. Serve .vsweb BEFORE `website` bundling so "serve website ./app.vsweb" routes to `serve`!
    if has_word(&prose_words, &["serve"])
        && paths
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with(".vsweb"))
    {
        let bundle = paths
            .iter()
            .find(|p| p.to_ascii_lowercase().ends_with(".vsweb"))
            .cloned()
            .unwrap_or_default();
        let port = extract_port(&prose_words, 8080);
        let mut argv = vec![
            "serve".into(),
            bundle.clone(),
            "--bind".into(),
            format!("127.0.0.1:{port}"),
        ];
        if is_public_anon {
            argv.push("--allow-anonymous-public-site".into());
        } else {
            argv.push("--auth-key-file".into());
            argv.push("./auth.key".into());
        }
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "serve".into(),
            goal: format!("Serve authenticated .vsweb v2 bundle {bundle} on port {port}"),
            argv,
            reasons: vec![
                "Async Tokio/Axum server with ephemeral ECDH lease handshakes & immutable /assets/*".into(),
            ],
            next_command: None,
        });
    }

    // 7. Website bundling BEFORE generic `seal`/`protect` so "protect website ./dist" routes to `website`!
    if has_word(&prose_words, &["bundle", "website", "pack-site"]) {
        let dir = paths
            .first()
            .cloned()
            .ok_or_else(|| "Specify the web build directory (e.g. ./dist)".to_string())?;
        let trimmed_dir = dir.trim_end_matches('/');
        let out = if trimmed_dir.is_empty() || trimmed_dir == "." || trimmed_dir == ".." {
            "site.vsweb".to_string()
        } else {
            format!("{trimmed_dir}.vsweb")
        };
        let key_out = if trimmed_dir.is_empty() || trimmed_dir == "." || trimmed_dir == ".." {
            "site.key".to_string()
        } else {
            format!("{trimmed_dir}.key")
        };
        let auth_suffix = if is_public_anon {
            "--allow-anonymous-public-site"
        } else {
            "--auth-key-file ./auth.key"
        };
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "website".into(),
            goal: format!(
                "Bundle web directory {dir} into authenticated .vsweb v2 archive -> {out}"
            ),
            argv: vec![
                "website".into(),
                dir,
                "--out".into(),
                out.clone(),
                "--key-out".into(),
                key_out.clone(),
            ],
            reasons: vec![
                "Per-asset HKDF AES-256-GCM sealing + HMAC-SHA256 manifest authenticator + 0600 key file".into(),
            ],
            next_command: Some(format!(
                "vibe-slayer serve {} --bind 127.0.0.1:8080 --key-file {} {auth_suffix}",
                shell_quote(&out),
                shell_quote(&key_out)
            )),
        });
    }

    // 8. Generic file sealing into VSPK3 v2 STREAM
    if has_word(&prose_words, &["seal", "encrypt", "vault", "protect"])
        && !paths
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with(".glb"))
    {
        let target = paths
            .first()
            .cloned()
            .ok_or_else(|| "Specify a file to seal (e.g. ./weights.safetensors)".to_string())?;
        let out = format!("{target}.vsp3");
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "vault-seal".into(),
            goal: format!("Seal {target} into 64-bit VSPK3 v2 streaming AEAD vault -> {out}"),
            argv: vec![
                "vault".into(),
                "seal".into(),
                target,
                "-o".into(),
                out.clone(),
            ],
            reasons: vec![
                "Headerless 64-bit Rogaway-Zhang STREAM + proved Bellare-Hoang CMT-4 (supports >4 GiB)".into(),
                "Reads key from VIBESLAYER_KEY env or pass --key-file <path>".into(),
            ],
            next_command: Some(format!(
                "vibe-slayer vault unseal {} -o {}",
                shell_quote(&out),
                shell_quote(&format!("{out}.verified"))
            )),
        });
    }

    // 9. Server-side 3D pixel streaming
    if is_streaming_3d
        || has_word(&prose_words, &["model"])
        || paths
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with(".glb"))
    {
        let target = paths.first().cloned().ok_or_else(|| {
            "Specify a .glb file or directory of .glb models (e.g. ./hero.glb)".to_string()
        })?;
        let port = extract_port(&prose_words, 8790);
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "serve-3d".into(),
            goal: format!("Stream server-rendered encrypted 3D frames for {target} on port {port}"),
            argv: vec![
                "serve-3d".into(),
                target,
                "--bind".into(),
                format!("127.0.0.1:{port}"),
                "--key-out".into(),
                "./wm.key".into(),
            ],
            reasons: vec![
                "Async Tokio/Axum multi-SKU PBR stream server (geometry, UVs, and shaders stay on the server)".into(),
                "Includes crop/scale-resilient 32-bit-MAC watermark + spherical anti-3DGS view budget + 0600 watermark key".into(),
                format!("Inspect active models at http://127.0.0.1:{port}/v1/models"),
            ],
            next_command: Some(
                "vibe-slayer trace-3d --image ./leaked.png --key-file ./wm.key".to_string(),
            ),
        });
    }

    // 10. Built-in demo
    if has_word(&prose_words, &["demo", "example", "sandbox", "self-check"]) {
        return Ok(NaturalPlan {
            input: trimmed.into(),
            intent: "demo".into(),
            goal: "Run built-in cryptographic & watermark self-verification demo".into(),
            argv: vec!["demo".into()],
            reasons: vec![
                "Runs VSPK3 v2 STREAM, blind watermark 32-bit MAC, and sanity checks".into(),
            ],
            next_command: None,
        });
    }

    Err(format!(
        "Could not classify request '{trimmed}'. Try:\n  \
         - explain \"generate key ./vault.key\"\n  \
         - explain \"doctor probe 127.0.0.1:8080\"\n  \
         - explain \"stream ./hero.glb on port 8790\"\n  \
         - explain \"trace watermark in ./leaked.png\"\n  \
         - explain \"seal ./weights.safetensors\"\n  \
         - explain \"audit website ux and contrast ./site\"\n  \
         - explain \"scan ./my-repo\"\n  \
         - explain \"run demo\""
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn translates_core_intents_without_filename_hijacking() {
        let p1 = translate("stream ./hero.glb on port 9090").unwrap();
        assert_eq!(p1.intent, "serve-3d");
        assert_eq!(
            p1.argv,
            vec![
                "serve-3d",
                "./hero.glb",
                "--bind",
                "127.0.0.1:9090",
                "--key-out",
                "./wm.key"
            ]
        );
        assert!(p1.display_command().starts_with("vibe-slayer serve-3d "));

        let p_key = translate("generate key ./site.key").unwrap();
        assert_eq!(p_key.intent, "keygen");
        assert_eq!(p_key.argv, vec!["keygen", "-o", "./site.key"]);

        let p_key_for_asset = translate("generate key for ./weights.safetensors").unwrap();
        assert_eq!(p_key_for_asset.intent, "keygen");
        assert_eq!(p_key_for_asset.argv, vec!["keygen", "-o", "./vault.key"]);

        let p_key_dir = translate("keygen .").unwrap();
        assert_eq!(p_key_dir.intent, "keygen");
        assert_eq!(p_key_dir.argv, vec!["keygen", "-o", "./vault.key"]);

        let p_scan_new_key = translate("scan for new key leaks ./repo").unwrap();
        assert_eq!(p_scan_new_key.intent, "scan");
        assert_eq!(p_scan_new_key.argv, vec!["scan", "./repo"]);

        let p_web_with_key = translate("create a new bundle website ./dist with key").unwrap();
        assert_eq!(p_web_with_key.intent, "website");
        assert_eq!(
            p_web_with_key.argv,
            vec![
                "website",
                "./dist",
                "--out",
                "./dist.vsweb",
                "--key-out",
                "./dist.key"
            ]
        );

        let p_doc = translate("doctor probe on port 8080").unwrap();
        assert_eq!(p_doc.intent, "doctor");
        assert_eq!(p_doc.argv, vec!["doctor", "--probe", "127.0.0.1:8080"]);

        let p_doc_host = translate("doctor probe 127.0.0.1:8080").unwrap();
        assert_eq!(p_doc_host.intent, "doctor");
        assert_eq!(p_doc_host.argv, vec!["doctor", "--probe", "127.0.0.1:8080"]);

        assert!(translate("doctor probe 169.254.169.254:80").is_err());
        assert!(translate("probe example.com:443").is_err());

        let p_doc_local = translate("healthz localhost:8780").unwrap();
        assert_eq!(p_doc_local.intent, "doctor");
        assert_eq!(
            p_doc_local.argv,
            vec!["doctor", "--probe", "localhost:8780"]
        );

        let p_doc_files = translate("doctor ./site.key ./site.vsweb").unwrap();
        assert_eq!(p_doc_files.intent, "doctor");
        assert_eq!(
            p_doc_files.argv,
            vec![
                "doctor",
                "--key-file",
                "./site.key",
                "--bundle",
                "./site.vsweb"
            ]
        );

        let p_audit_health = translate("audit website health and contrast ./site").unwrap();
        assert_eq!(p_audit_health.intent, "audit-ux");
        assert_eq!(p_audit_health.argv, vec!["audit-ux", "./site"]);

        let p_check_health_site = translate("check health of ./site").unwrap();
        assert_eq!(p_check_health_site.intent, "audit-ux");
        assert_eq!(p_check_health_site.argv, vec!["audit-ux", "./site"]);

        let p2 = translate("seal ./model.safetensors").unwrap();
        assert_eq!(p2.intent, "vault-seal");
        assert_eq!(p2.argv[0], "vault");
        assert_eq!(p2.argv[1], "seal");

        let p3 = translate("scan ./demo-repo").unwrap();
        assert_eq!(p3.intent, "scan");
        assert_eq!(p3.argv, vec!["scan", "./demo-repo"]);

        let p4 = translate("trace watermark in ./leaked.webp").unwrap();
        assert_eq!(p4.intent, "trace-3d");
        assert_eq!(p4.argv, vec!["trace-3d", "--image", "./leaked.webp"]);

        let p5 = translate("run demo.").unwrap();
        assert_eq!(p5.intent, "demo");

        // Loop 3 regressions: contractions, precedence, flag injection, POSIX shell escaping
        assert_eq!(
            translate("let's stream ./hero.glb with watermark")
                .unwrap()
                .intent,
            "serve-3d"
        );
        assert_eq!(
            translate("encrypt secrets in ./keys.bin").unwrap().intent,
            "vault-seal"
        );
        assert_eq!(
            translate("trace leaks in ./leaked.png").unwrap().intent,
            "trace-3d"
        );
        let p_serve_auth = translate("serve website ./app.vsweb on port 8080").unwrap();
        assert_eq!(p_serve_auth.intent, "serve");
        assert_eq!(
            p_serve_auth.argv,
            vec![
                "serve",
                "./app.vsweb",
                "--bind",
                "127.0.0.1:8080",
                "--auth-key-file",
                "./auth.key"
            ]
        );

        let p_serve_pub = translate("serve public website ./app.vsweb on port 8080").unwrap();
        assert_eq!(
            p_serve_pub.argv,
            vec![
                "serve",
                "./app.vsweb",
                "--bind",
                "127.0.0.1:8080",
                "--allow-anonymous-public-site"
            ]
        );

        let p_web = translate("protect website ./dist").unwrap();
        assert_eq!(p_web.intent, "website");
        assert!(p_web
            .next_command
            .as_deref()
            .unwrap()
            .contains("--auth-key-file ./auth.key"));

        let p_web_pub = translate("protect anonymous website ./dist").unwrap();
        assert!(p_web_pub
            .next_command
            .as_deref()
            .unwrap()
            .contains("--allow-anonymous-public-site"));

        // Negated public/anonymous phrases MUST fail closed to --auth-key-file ./auth.key
        for negated in [
            "serve ./app.vsweb without anonymous access",
            "serve ./app.vsweb no anonymous",
            "serve ./app.vsweb not public",
            "serve ./app.vsweb disable anonymous",
            "serve ./app.vsweb forbid anonymous",
            "serve non-public ./app.vsweb",
            "serve ./app.vsweb public access is disabled",
            "serve ./app.vsweb and never allow any kind of public access",
        ] {
            let p_neg = translate(negated).unwrap();
            assert_eq!(p_neg.intent, "serve", "failed intent for: {negated}");
            assert!(
                p_neg.argv.contains(&"--auth-key-file".to_string())
                    && !p_neg
                        .argv
                        .contains(&"--allow-anonymous-public-site".to_string()),
                "negated prompt leaked anonymous flag: {negated} -> {:?}",
                p_neg.argv
            );
        }
        let p_root_dir = translate("bundle website ./").unwrap();
        assert_eq!(p_root_dir.argv[3], "site.vsweb");
        assert_eq!(p_root_dir.argv[5], "site.key");
        let p_dot_dir = translate("bundle website .").unwrap();
        assert_eq!(
            p_dot_dir.argv,
            vec![
                "website",
                ".",
                "--out",
                "site.vsweb",
                "--key-out",
                "site.key"
            ]
        );
        let p_dotdot_dir = translate("bundle website ..").unwrap();
        assert_eq!(
            p_dotdot_dir.argv,
            vec![
                "website",
                "..",
                "--out",
                "site.vsweb",
                "--key-out",
                "site.key"
            ]
        );
        let p_pub_unrelated_neg =
            translate("serve public website ./app.vsweb without logging").unwrap();
        assert!(p_pub_unrelated_neg
            .argv
            .contains(&"--allow-anonymous-public-site".to_string()));
        for negated_web in [
            "protect website ./dist without anonymous",
            "bundle website ./dist not public",
            "protect website ./dist forbid anonymous",
        ] {
            let p_nw = translate(negated_web).unwrap();
            let next = p_nw.next_command.as_deref().unwrap();
            assert!(
                next.contains("--auth-key-file ./auth.key")
                    && !next.contains("--allow-anonymous-public-site"),
                "negated website next_command leaked anonymous flag: {negated_web} -> {next}"
            );
        }

        assert_eq!(
            translate("mint token for ./hero.glb").unwrap().intent,
            "token-mint"
        );
        assert!(translate("inspect --in=/etc/passwd.vsp3").is_err());
        let p_shell = translate("seal \"./a.bin; id\"").unwrap();
        assert!(p_shell.display_command().contains("'./a.bin; id'"));

        // audit-ux routing & secret-scan precedence
        let p_ux1 = translate("audit website ux and contrast ./site").unwrap();
        assert_eq!(p_ux1.intent, "audit-ux");
        assert_eq!(p_ux1.argv, vec!["audit-ux", "./site"]);

        let p_ux2 = translate("audit-ux ./site").unwrap();
        assert_eq!(p_ux2.intent, "audit-ux");
        assert_eq!(p_ux2.argv, vec!["audit-ux", "./site"]);

        let p_scan_mob = translate("scan mobile app for secrets ./mobile-app").unwrap();
        assert_eq!(p_scan_mob.intent, "scan");
        assert_eq!(p_scan_mob.argv, vec!["scan", "./mobile-app"]);

        // Unsupported explicit probe targets (single-label, userinfo, non-HTTP schemes, bad paths/ports) MUST be rejected rather than silently downgraded to bare doctor
        assert!(translate("doctor probe intranet:8080").is_err());
        assert!(translate("doctor probe 169.254.169.254:80").is_err());
        assert!(translate("doctor probe http://user@example.com:8080").is_err());
        assert!(translate("doctor probe user@127.0.0.1:8080").is_err());
        assert!(translate("doctor probe https://127.0.0.1:8080").is_err());
        assert!(translate("doctor probe http://example.com").is_err());
        assert!(translate("doctor probe http://127.0.0.1:8080/admin").is_err());
        assert!(translate("doctor probe 127.0.0.1:0").is_err());
        assert_eq!(
            translate("doctor probe localhost:8080").unwrap().argv,
            vec!["doctor", "--probe", "localhost:8080"]
        );
        assert_eq!(
            translate("doctor probe http://127.0.0.1:8080/healthz")
                .unwrap()
                .argv,
            vec!["doctor", "--probe", "127.0.0.1:8080"]
        );
        assert_eq!(
            translate("doctor probe [::1]:8780").unwrap().argv,
            vec!["doctor", "--probe", "[::1]:8780"]
        );
    }
}
