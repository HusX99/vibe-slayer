//! OASIS SARIF v2.1.0 builder and canonical UX rule descriptions shared by `vs-cli` and `vs-mcp`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::VERSION;

pub struct SarifItem {
    pub rule_id: String,
    pub short_description: String,
    pub level: &'static str,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

fn has_unsafe_path_component(p: &Path) -> bool {
    p.components().any(|c| {
        matches!(
            c,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        )
    })
}

pub fn normalize_sarif_uri(root: &Path, file: &str) -> String {
    let raw_path = Path::new(file);
    let cwd = std::env::current_dir().ok();
    let rebase_against = |base: &Path, target: &Path| -> Option<PathBuf> {
        if let Ok(stripped) = target.strip_prefix(base) {
            if !stripped.as_os_str().is_empty() && !has_unsafe_path_component(stripped) {
                return Some(stripped.to_path_buf());
            }
        }
        if let (Ok(c_base), Ok(c_target)) = (fs::canonicalize(base), fs::canonicalize(target)) {
            if let Ok(stripped) = c_target.strip_prefix(&c_base) {
                if !stripped.as_os_str().is_empty() && !has_unsafe_path_component(stripped) {
                    return Some(stripped.to_path_buf());
                }
            }
        }
        None
    };

    let candidate_path = if raw_path.is_absolute() || has_unsafe_path_component(raw_path) {
        raw_path.to_path_buf()
    } else if let Some(ref c) = cwd {
        c.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    let rel_buf: PathBuf = cwd
        .as_deref()
        .and_then(|c| rebase_against(c, &candidate_path))
        .or_else(|| {
            if !root.is_file() {
                rebase_against(root, &candidate_path)
            } else {
                None
            }
        })
        .or_else(|| {
            if !raw_path.is_absolute() && !has_unsafe_path_component(raw_path) {
                Some(raw_path.to_path_buf())
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            raw_path
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("file"))
        });

    let safe_rel: PathBuf = if has_unsafe_path_component(&rel_buf) {
        rel_buf
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("file"))
    } else {
        rel_buf
    };
    let posix = safe_rel.to_string_lossy().replace('\\', "/");
    let trimmed = posix.trim_start_matches("./").trim_start_matches('/');
    let mut encoded = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    if encoded.is_empty() {
        "file".to_string()
    } else {
        encoded
    }
}

/// Build an OASIS SARIF v2.1.0 JSON document compatible with GitHub Code Scanning.
pub fn build_sarif_210(root: &Path, items: &[SarifItem]) -> serde_json::Value {
    let mut rules_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut sorted: Vec<(String, &SarifItem)> = items
        .iter()
        .map(|item| (normalize_sarif_uri(root, &item.file), item))
        .collect();
    sorted.sort_by(|(ua, ia), (ub, ib)| {
        ua.cmp(ub)
            .then_with(|| ia.line.unwrap_or(0).cmp(&ib.line.unwrap_or(0)))
            .then_with(|| ia.rule_id.cmp(&ib.rule_id))
            .then_with(|| ia.message.cmp(&ib.message))
    });

    let mut results = Vec::with_capacity(sorted.len());
    for (uri, item) in sorted {
        rules_map
            .entry(item.rule_id.as_str())
            .or_insert((item.short_description.as_str(), item.level));

        let mut phys = serde_json::json!({
            "artifactLocation": { "uri": uri }
        });
        if let Some(ln) = item.line.filter(|&n| n >= 1) {
            phys["region"] = serde_json::json!({ "startLine": ln });
        }
        results.push(serde_json::json!({
            "ruleId": item.rule_id,
            "level": item.level,
            "message": { "text": item.message },
            "locations": [{ "physicalLocation": phys }]
        }));
    }

    let rules: Vec<serde_json::Value> = rules_map
        .into_iter()
        .map(|(id, (desc, level))| {
            serde_json::json!({
                "id": id,
                "shortDescription": { "text": desc },
                "defaultConfiguration": { "level": level }
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "vibe-slayer",
                    "version": VERSION,
                    "informationUri": "https://github.com/HusX99/vibe-slayer",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Canonical short description for each of the 17 `vs_server::ux_audit` rules.
pub fn ux_rule_short_description(rule_id: &str) -> &'static str {
    match rule_id {
        "UX_BLOCKING_INTERSTITIAL" => {
            "Blocking interstitial or human-verification gate disrupts normal visitors"
        }
        "UX_BOOT_CARD_FLASH" => "Visible boot-card flash during silent human shield startup",
        "UX_DEFAULT_KINEMATICS_GATE" => {
            "Default kinematics gate blocks visitors before pointer interaction"
        }
        "UX_MISSING_SESSION_CONTINUITY" => {
            "Shield config lacks cross-page session continuity for returning visitors"
        }
        "UX_MISSING_VIEWPORT" => "HTML page is missing a responsive viewport meta tag",
        "UX_CLEAN_ROUTES" => "HTML links reference non-canonical or unsafe route targets",
        "UX_BROKEN_LOCAL_ASSET" => "Referenced local HTML/CSS asset path does not exist",
        "UX_HERO_CONTRAST" => "Hero text contrast falls below WCAG 2.1 AA minimum ratio",
        "UX_TABLET_HERO_CONTRAST" => {
            "Tablet hero text contrast falls below WCAG 2.1 AA minimum ratio"
        }
        "SEC_SYMLINK_ESCAPE" => "Symlink in webroot escapes the audited site root directory",
        "SEC_EXPOSED_SECRETS_IN_WEBROOT" => {
            "Sensitive file or secret material is exposed inside the webroot"
        }
        "SEC_DEV_BYPASS_IN_SHIELD" => {
            "Development bypass flag or hook is enabled in production shield code"
        }
        "AUDIT_UNINSPECTED_FILE" => "File exceeded audit size or decoding limits and was skipped",
        "VSWEB_CSP_INLINE_EVENT_HANDLER" => {
            "Inline HTML event handler or javascript: URI conflicts with .vsweb SHELL_CSP"
        }
        "VSWEB_CSP_EXTERNAL_SUBRESOURCE" => {
            "External subresource or plugin element conflicts with .vsweb SHELL_CSP"
        }
        "VSWEB_CSP_EXTERNAL_CONNECT" => {
            "External fetch/WebSocket/EventSource origin is blocked by .vsweb SHELL_CSP connect-src 'self'"
        }
        "VSWEB_CSP_DYNAMIC_EVAL" => {
            "Dynamic eval, new Function, or WebAssembly compilation is blocked by .vsweb SHELL_CSP"
        }
        _ => "VibeSlayer UX and .vsweb CSP readiness check",
    }
}
