//! Untrusted text sanitization and raw-secret-in-argument detection.
//!
//! Defends AI clients against indirect prompt injection, terminal escape
//! injection, Unicode bidirectional/tag/variation-selector spoofing, and
//! accidental raw secret leakage over the MCP JSON-RPC wire.

#![forbid(unsafe_code)]

/// Strip ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C0/C1 control characters,
/// zero-width/invisible formatters, Unicode variation selectors, Unicode tags, and
/// bidirectional override characters, then truncate cleanly to at most `max_chars`
/// Unicode scalar values.
pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut chars = raw.chars().peekable();
    let mut written = 0usize;

    while let Some(ch) = chars.next() {
        if written >= max_chars {
            break;
        }
        // Strip ANSI escape sequences:
        // - CSI: ESC [ ... final byte (`@`..=`~`) or 8-bit CSI (`\u{009B}`)
        // - OSC: ESC ] or 8-bit OSC (`\u{009D}`) ... BEL (`\x07`) | ST (`ESC \`) | 8-bit ST (`\u{009C}`)
        // - DCS / SOS / PM / APC: ESC P/X/^/_ or 8-bit `\u{0090}`/`\u{0098}`/`\u{009E}`/`\u{009F}` ... ST
        // - nF sequences: ESC (0x20..=0x2F)+ final byte (0x30..=0x7E)
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\u{009C}' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(c) if (' '..='/').contains(&c) => {
                    let _ = chars.next();
                    for c2 in chars.by_ref() {
                        if ('0'..='~').contains(&c2) {
                            break;
                        }
                        if !(' '..='/').contains(&c2) {
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if ch == '\u{009D}' {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
            continue;
        }
        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\u{009C}' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
            continue;
        }
        if is_disallowed_control_or_bidi(ch) {
            // Normalize embedded line/tab separators to a single space so single-line
            // framing and human readability stay intact without merging words.
            if matches!(ch, '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}')
                && !out.ends_with(' ')
                && !out.is_empty()
            {
                out.push(' ');
                written += 1;
            }
            continue;
        }
        out.push(ch);
        written += 1;
    }

    out.trim().to_string()
}

/// Returns true if `ch` is a C0/C1 control char, DEL, line/paragraph separator,
/// zero-width/invisible formatter, variation selector, Unicode bidi override, or Unicode tag char.
pub fn is_disallowed_control_or_bidi(ch: char) -> bool {
    let cp = ch as u32;
    ch.is_control()
        || matches!(cp, 0x00AD | 0x034F | 0x061C | 0x180E | 0x2028 | 0x2029 | 0xFEFF)
        || (0x115F..=0x1160).contains(&cp) // Hangul fillers
        || (0x17B4..=0x17B5).contains(&cp) // Khmer inherent vowels (invisible)
        || (0x200B..=0x200F).contains(&cp) // ZWSP / ZWNJ / ZWJ / LRM / RLM
        || (0x202A..=0x202E).contains(&cp) // LRE / RLE / PDF / LRO / RLO
        || (0x2060..=0x2064).contains(&cp) // Word joiner / invisible math ops
        || (0x2066..=0x206F).contains(&cp) // LRI / RLI / FSI / PDI + deprecated format chars
        || (0xFE00..=0xFE0F).contains(&cp) // Unicode Variation Selectors
        || (0xFFF9..=0xFFFB).contains(&cp) // Interlinear annotation anchors
        || (0xE0000..=0xE007F).contains(&cp) // Unicode tag chars
        || (0xE0100..=0xE01EF).contains(&cp) // Unicode Variation Selectors Supplement
}

fn has_common_file_extension(s: &str) -> bool {
    let Some((_, ext)) = s.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "json"
            | "jsonl"
            | "key"
            | "vsp3"
            | "vsp2"
            | "vsweb"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "vue"
            | "svelte"
            | "astro"
            | "txt"
            | "md"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "svg"
            | "glb"
            | "gltf"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "sql"
            | "sqlite"
            | "sqlite3"
            | "db"
            | "log"
            | "pem"
            | "p12"
            | "pfx"
            | "onnx"
            | "gguf"
            | "safetensors"
            | "sqz"
            | "tar"
            | "gz"
            | "zst"
            | "xz"
            | "bin"
            | "rs"
            | "go"
            | "py"
            | "sh"
            | "conf"
            | "env"
    )
}

fn contains_aws_key_id(s: &str) -> bool {
    for prefix in ["AKIA", "ASIA"] {
        for (pos, _) in s.match_indices(prefix) {
            let tail = &s[pos + 4..];
            if tail.len() >= 16
                && tail
                    .bytes()
                    .take(16)
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_jwt(s: &str) -> bool {
    if !s.starts_with("eyJ") || s.len() < 40 {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !h.is_empty()
        && !p.is_empty()
        && !sig.is_empty()
        && [h, p, sig].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn looks_like_inline_secret_assignment(s: &str) -> bool {
    if let Some((lhs, rhs)) = s.split_once('=') {
        let lhs_u = lhs.trim().to_ascii_uppercase();
        let rhs_t = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
        if rhs_t.len() >= 16
            && (lhs_u.ends_with("_KEY")
                || lhs_u.ends_with("_SECRET")
                || lhs_u.ends_with("_TOKEN")
                || lhs_u == "KEY"
                || lhs_u == "SECRET"
                || lhs_u == "TOKEN")
        {
            return true;
        }
    }
    s.contains("\"d\":") || s.contains("\"d\" :")
}

/// Returns true when a user/LLM-supplied string looks like raw cryptographic key
/// material, token, JWT, JWK, or PEM block rather than a file path or identifier.
/// Never echo the rejected value!
pub fn looks_like_raw_secret(raw: &str) -> bool {
    // Strip optional HTTP Authorization scheme prefix ("Bearer " / "Basic ") safely on byte boundaries.
    let mut trimmed = raw.trim();
    let mut had_auth_scheme = false;
    if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ") {
        trimmed = trimmed[7..].trim_start();
        had_auth_scheme = true;
    } else if trimmed.len() >= 6 && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"basic ") {
        trimmed = trimmed[6..].trim_start();
        had_auth_scheme = true;
    }
    if trimmed.is_empty() {
        return false;
    }
    if had_auth_scheme && trimmed.len() >= 8 && !trimmed.contains(char::is_whitespace) {
        return true;
    }

    // 1. Explicit key/token prefixes & PEM/JWK/env-assignment markers
    if trimmed.contains("-----BEGIN ")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("ghs_")
        || trimmed.starts_with("ghu_")
        || trimmed.starts_with("ghr_")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("rk_live_")
        || trimmed.starts_with("sk-proj-")
        || trimmed.starts_with("sk-ant-")
        || contains_aws_key_id(trimmed)
        || looks_like_jwt(trimmed)
        || looks_like_inline_secret_assignment(trimmed)
    {
        return true;
    }

    // 2. Raw hex secret (>= 32 even hex chars, optional 0x prefix)
    let hex_cand = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_cand.len() >= 32
        && hex_cand.len().is_multiple_of(2)
        && hex_cand.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }

    // 3. Base64 / Base64url secret (>= 40 chars, allowing internal `/` when not path-shaped)
    if trimmed.len() >= 40
        && !trimmed.starts_with('/')
        && !trimmed.starts_with("./")
        && !trimmed.starts_with("../")
        && !trimmed.starts_with('~')
        && !trimmed.contains('\\')
        && !trimmed.contains(':')
        && !has_common_file_extension(trimmed)
    {
        let has_slash = trimmed.contains('/');
        let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        let has_b64_sym = trimmed.bytes().any(|b| matches!(b, b'+' | b'='));
        if has_slash {
            let valid_b64 = trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
            let slash_count = trimmed.bytes().filter(|&b| b == b'/').count();
            let mut total_upper = 0usize;
            let mut total_lower = 0usize;
            let mut total_digit = 0usize;
            let mut non_slash_len = 0usize;
            for b in trimmed.bytes() {
                if b == b'/' {
                    continue;
                }
                non_slash_len += 1;
                if b.is_ascii_uppercase() {
                    total_upper += 1;
                } else if b.is_ascii_lowercase() {
                    total_lower += 1;
                } else if b.is_ascii_digit() {
                    total_digit += 1;
                }
            }
            let has_dense_b64_seg = trimmed.split('/').any(|seg| {
                seg.len() >= 20
                    && seg.bytes().any(|b| b.is_ascii_uppercase())
                    && seg.bytes().any(|b| b.is_ascii_lowercase())
                    && seg.bytes().any(|b| b.is_ascii_digit())
            });
            let high_b64_density = has_dense_b64_seg
                && total_upper >= 4
                && total_lower >= 4
                && total_digit >= 4
                && (total_upper + total_digit) * 3 >= non_slash_len;
            if valid_b64
                && slash_count <= 6
                && (trimmed.ends_with('=') || has_b64_sym || high_b64_density)
            {
                return true;
            }
        } else {
            let valid_b64url = trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b'-' | b'_'));
            let has_b64url_sym = trimmed.bytes().any(|b| matches!(b, b'-' | b'_'));
            let mut digit_runs = 0usize;
            let mut in_digit = false;
            for b in trimmed.bytes() {
                if b.is_ascii_digit() {
                    if !in_digit {
                        digit_runs += 1;
                        in_digit = true;
                    }
                } else {
                    in_digit = false;
                }
            }
            if valid_b64url
                && has_upper
                && has_lower
                && (has_b64_sym || (has_digit && (has_b64url_sym || digit_runs >= 2)))
            {
                return true;
            }
        }
    }

    false
}

/// Detect unexpanded IDE/shell template placeholders (`${workspaceFolder}`, `$PWD`, `$HOME`, `~/`).
pub fn contains_unexpanded_template(raw: &str) -> bool {
    if raw.contains("${") && raw.contains('}') {
        return true;
    }
    matches!(raw, "$PWD" | "$HOME" | "$WORKSPACE" | "~")
        || raw.starts_with("$PWD/")
        || raw.starts_with("$PWD\\")
        || raw.starts_with("$HOME/")
        || raw.starts_with("$HOME\\")
        || raw.starts_with("$WORKSPACE/")
        || raw.starts_with("$WORKSPACE\\")
        || raw.starts_with("~/")
        || raw.starts_with("~\\")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_dcs_control_variation_and_bidi_overrides() {
        let hostile = "hello\x1b[31mRED\x1b[0m\u{009B}32mGREEN\u{009D}0;title\u{009C}\u{0090}dcs\u{009C}\x1b(B\x1bPignored\x1b\\\u{200B}\u{FE0F}\u{E0041}\u{E0100}\u{202E}evil\u{2066}x\u{2028}\r\n{\"jsonrpc\":\"2.0\"}";
        let clean = sanitize_untrusted_text(hostile, 128);
        assert_eq!(clean, "helloREDGREENevilx {\"jsonrpc\":\"2.0\"}");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{009B}'));
        assert!(!clean.contains('\u{009D}'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{FE0F}'));
        assert!(!clean.contains('\u{E0041}'));
        assert!(!clean.contains('\u{E0100}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(!clean.contains('\u{2028}'));
    }

    #[test]
    fn enforces_max_chars_on_multibyte_unicode() {
        let s = "héllo 🌍 world";
        let clean = sanitize_untrusted_text(s, 7);
        assert_eq!(clean.chars().count(), 7);
        assert_eq!(clean, "héllo 🌍");
    }

    #[test]
    fn detects_raw_hex_base64_jwt_and_tokens_without_false_positives_on_paths() {
        assert!(looks_like_raw_secret(&"a".repeat(32)));
        assert!(looks_like_raw_secret(&"a".repeat(64)));
        assert!(looks_like_raw_secret(&format!("0x{}", "0f".repeat(32))));
        // Standard Base64 with internal `/`
        assert!(looks_like_raw_secret(
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/abc+/=="
        ));
        assert!(looks_like_raw_secret(
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/ab1234"
        ));
        assert!(looks_like_raw_secret(
            "AbCdEfGhIjklmnopqrstuvwxyz0123456789/ab1234"
        ));
        assert!(looks_like_raw_secret(
            "Bearer abcdefghijklmnop0123456789/xyz"
        ));
        // Base64url 32-byte key
        assert!(looks_like_raw_secret(
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ab12"
        ));
        // JWT, AWS, GitHub, Anthropic, PEM, inline env, JWK, Bearer/Basic (assembled programmatically so secret scanners never flag test fixtures)
        let synthetic_jwt = [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "abc123def456",
        ]
        .join(".");
        let synthetic_gh = format!("{}{}", "github_pat_", "11ABCDEF0123456789");
        let synthetic_ant = format!("{}{}", "sk-ant-", "api03-1234567890abcdef");
        let synthetic_env = format!("VIBESLAYER_{}={}", "KEY", "aaaa1111bbbb2222".repeat(2));
        assert!(looks_like_raw_secret(&synthetic_jwt));
        assert!(looks_like_raw_secret(&format!("Bearer {synthetic_jwt}")));
        assert!(looks_like_raw_secret(&format!(
            "Basic {}",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/abc+/=="
        )));
        assert!(looks_like_raw_secret(&format!(
            "{}{}",
            "AKIA", "IOSFODNN7EXAMPLE"
        )));
        assert!(looks_like_raw_secret(&synthetic_gh));
        assert!(looks_like_raw_secret(&synthetic_ant));
        let synthetic_pem = format!("-----{} PRIVATE KEY-----\nabc", "BEGIN");
        assert!(looks_like_raw_secret(&synthetic_pem));
        assert!(looks_like_raw_secret(&synthetic_env));
        assert!(looks_like_raw_secret(r#"{"kty":"EC","d":"abcdef123456"}"#));
        // Safe paths must NOT false-positive
        assert!(!looks_like_raw_secret("./vault.key"));
        assert!(!looks_like_raw_secret("keys/prod-site.key"));
        assert!(!looks_like_raw_secret("/tmp/my_64char_key_file.key"));
        assert!(!looks_like_raw_secret(
            "packages/frontend/src/components/dashboard/metrics/index.html"
        ));
        assert!(!looks_like_raw_secret(
            "packages/frontend/src/components/very-long-module-name/sub"
        ));
        assert!(!looks_like_raw_secret(
            "apps/web2/src/features/UserProfile/components"
        ));
        assert!(!looks_like_raw_secret(
            "services/PaymentGateway/v2/src/controllers"
        ));
        assert!(!looks_like_raw_secret(
            "MyCompanyInternalDashboard2024ReleaseBuild"
        ));
        assert!(!looks_like_raw_secret(
            "services/MyCompanyInternalDashboard2024ReleaseBuild/src"
        ));
        assert!(!looks_like_raw_secret(
            "services/Release2024Candidate2/src/controllers"
        ));
        assert!(!looks_like_raw_secret(
            "services/PaymentGateway2024Release2026/bans"
        ));
        assert!(!looks_like_raw_secret(
            "services/PaymentGateway2024Release2Build/bans"
        ));
        // Non-ASCII UTF-8 char-boundary inputs must never panic
        assert!(!looks_like_raw_secret("aaaaaaéx"));
        assert!(!looks_like_raw_secret("./données/vault.key"));
    }

    #[test]
    fn detects_unexpanded_ide_and_shell_templates() {
        assert!(contains_unexpanded_template("${workspaceFolder}"));
        assert!(contains_unexpanded_template("${workspaceFolder}/dist"));
        assert!(contains_unexpanded_template("$PWD"));
        assert!(contains_unexpanded_template("$HOME/project"));
        assert!(contains_unexpanded_template("~/project"));
        assert!(contains_unexpanded_template("~"));
        assert!(!contains_unexpanded_template("./dist"));
        assert!(!contains_unexpanded_template("/home/user/project"));
    }
}
