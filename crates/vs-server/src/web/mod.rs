//! Hardened async web asset delivery (`vs-server::web`):
//!
//! Security and concurrency design:
//! - **Fail-closed `/__vibeslayer/lease` authentication:** requires `auth_signing_key`
//!   with `expected_aud = site_id`, `"web:lease"` scope, optional `asset_id` filtering, and `jti`
//!   replay rejection unless explicit `allow_anonymous_public_site: true` opt-in is set.
//! - **Closure-scoped key handling:** `loader.js` keeps non-extractable
//!   `CryptoKey` handles closure-scoped inside an IIFE with full ECDH `clientPub || serverPub`
//!   HKDF transcript binding (never exposes key material on `window`).
//! - **Authenticated `.vsweb` v2 bundle:** HMAC-SHA256 over serialized manifest verified
//!   in constant time in `WebBundle::from_bytes`, plus length-prefixed AAD binding `site_id`,
//!   `path`, and `content_type` (defeats MIME spoofing & `|` delimiter injection).
//! - **O(1) `HashSet` lease filtering, `16 KiB` body cap, `TimeoutLayer`, and ref-counted `Bytes`
//!   asset storage.**

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore};
use tower_http::timeout::TimeoutLayer;
use vs_crypto::{
    aead_open, aead_seal, ct_eq, hkdf_sha256_32, hmac_sha256_parts, random_bytes, sha256, AeadAlg,
    SecretKey32,
};
use zeroize::Zeroizing;

mod handlers;
mod loader;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardMode {
    Off,
    Observe,
}

/// Serialize sealed asset blobs compactly as Base64 strings (3.6x smaller than JSON byte arrays)
/// while transparently deserializing BOTH Base64 strings and legacy `[u8]` arrays.
mod blob_serde {
    use super::B64;
    use base64::Engine;
    use serde::{de, Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BlobVisitor;
        impl<'de> de::Visitor<'de> for BlobVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or byte array")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                B64.decode(v).map_err(E::custom)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16 * 1024 * 1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(BlobVisitor)
    }
}

pub const MAX_PUBLIC_ASSET_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_PUBLIC_ASSETS_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_PUBLIC_ASSET_COUNT: usize = 64;

const MAX_PUBLIC_META_SCAN_BYTES: usize = 64 * 1024;
const MAX_PUBLIC_META_TAGS: usize = 24;
const MAX_PUBLIC_LINK_TAGS: usize = 12;

/// Single strictly allowlisted `<meta>` tag baked into the public shell `<head>` when `--public-meta` is opted in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMetaTag {
    pub attr_kind: String,
    pub key: String,
    pub content: String,
}

/// Single strictly allowlisted `<link>` tag baked into the public shell `<head>` when `--public-meta` is opted in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicLinkTag {
    pub rel: String,
    pub href: String,
}

/// Strictly allowlisted, sanitized Open Graph / Twitter / SEO head metadata for the public `.vsweb` shell.
/// Omitted (`None`) by default (fail-closed) unless `--public-meta` is explicitly requested.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meta_tags: Vec<PublicMetaTag>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_tags: Vec<PublicLinkTag>,
}

fn strip_controls_and_trim(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .filter(|c| !c.is_control())
        .collect();
    cleaned.trim().chars().take(max_chars).collect()
}

fn unescape_basic_html_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#X27;", "'")
        .replace("&amp;", "&")
}

fn is_safe_public_url(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 1024 {
        return false;
    }
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if s.starts_with('/') {
        return !s.starts_with("//") && !s.contains('\\');
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        return !rest.is_empty() && !rest.starts_with('/') && !rest.contains('\\');
    }
    false
}

fn is_safe_theme_color(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'#' | b'(' | b')' | b',' | b'.' | b'%' | b' ' | b'/' | b'-'
                )
        })
}

fn is_allowed_meta_key(attr_kind: &str, key_lower: &str) -> bool {
    match attr_kind {
        "name" => matches!(
            key_lower,
            "description"
                | "theme-color"
                | "robots"
                | "twitter:card"
                | "twitter:title"
                | "twitter:description"
                | "twitter:image"
                | "twitter:image:alt"
                | "twitter:site"
                | "twitter:creator"
        ),
        "property" => matches!(
            key_lower,
            "og:title"
                | "og:description"
                | "og:image"
                | "og:image:alt"
                | "og:image:width"
                | "og:image:height"
                | "og:type"
                | "og:url"
                | "og:site_name"
                | "og:locale"
        ),
        _ => false,
    }
}

fn is_allowed_link_rel(rel_lower: &str) -> bool {
    matches!(
        rel_lower,
        "canonical" | "icon" | "shortcut icon" | "apple-touch-icon" | "manifest"
    )
}

impl PublicMeta {
    pub fn is_empty(&self) -> bool {
        self.title.is_none() && self.meta_tags.is_empty() && self.link_tags.is_empty()
    }

    /// Enforce strict allowlists, URL validation, and bounds on every field (defense-in-depth).
    pub fn sanitized(&self) -> Option<Self> {
        let title = self
            .title
            .as_deref()
            .map(|t| strip_controls_and_trim(t, 256))
            .filter(|t| !t.is_empty());

        let mut meta_tags = Vec::new();
        for tag in &self.meta_tags {
            if meta_tags.len() >= MAX_PUBLIC_META_TAGS {
                break;
            }
            let kind = tag.attr_kind.trim().to_ascii_lowercase();
            let key = tag.key.trim().to_ascii_lowercase();
            if !is_allowed_meta_key(&kind, &key) {
                continue;
            }
            let content = strip_controls_and_trim(&tag.content, 512);
            if content.is_empty() {
                continue;
            }
            if matches!(key.as_str(), "og:image" | "og:url" | "twitter:image")
                && !is_safe_public_url(&content)
            {
                continue;
            }
            if key == "theme-color" && !is_safe_theme_color(&content) {
                continue;
            }
            meta_tags.push(PublicMetaTag {
                attr_kind: kind,
                key,
                content,
            });
        }

        let mut link_tags = Vec::new();
        for link in &self.link_tags {
            if link_tags.len() >= MAX_PUBLIC_LINK_TAGS {
                break;
            }
            let rel = strip_controls_and_trim(&link.rel, 32).to_ascii_lowercase();
            if !is_allowed_link_rel(&rel) {
                continue;
            }
            let href = strip_controls_and_trim(&link.href, 1024);
            if !is_safe_public_url(&href) {
                continue;
            }
            link_tags.push(PublicLinkTag { rel, href });
        }

        let out = Self {
            title,
            meta_tags,
            link_tags,
        };
        (!out.is_empty()).then_some(out)
    }
}

fn parse_html_tag_attrs(tag_inner: &str) -> Vec<(String, String)> {
    let bytes = tag_inner.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut attrs = Vec::new();
    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        if i == name_start {
            // Malformed attribute delimiter (e.g. stray `>` or `=`): always advance to avoid infinite loops.
            i += 1;
            continue;
        }
        let name = tag_inner[name_start..i].to_ascii_lowercase();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                let raw = &tag_inner[v_start..i];
                if i < len {
                    i += 1;
                }
                raw.to_string()
            } else {
                let v_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                tag_inner[v_start..i].to_string()
            }
        } else {
            String::new()
        };
        if !name.is_empty() {
            attrs.push((name, unescape_basic_html_entities(&val)));
        }
    }
    attrs
}

/// Extract strictly allowlisted `<title>`, Open Graph / Twitter / description `<meta>`, and
/// canonical / icon / manifest `<link>` tags from an HTML document's `<head>` (bounded to 64 KiB).
/// Skips HTML comments (including abrupt HTML5 `<!-->` / `<!--->`), `<script>`, `<style>`, and
/// `<template>` raw-text blocks, and stops cleanly at `</head>` or `<body>`.
pub fn extract_public_meta_from_html(html: &str) -> Option<PublicMeta> {
    let mut end = html.len().min(MAX_PUBLIC_META_SCAN_BYTES);
    while end > 0 && !html.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &html[..end];
    let lower = slice.to_ascii_lowercase();
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut raw = PublicMeta::default();

    while i < len {
        let Some(rel_lt) = slice[i..].find('<') else {
            break;
        };
        i += rel_lt;
        if slice[i..].starts_with("<!--") {
            // Search from `i + 2` so HTML5 abrupt-closing comments (`<!-->`, `<!--->`) terminate cleanly.
            if let Some(close) = slice[i + 2..].find("-->") {
                i = i + 2 + close + 3;
                continue;
            } else {
                break;
            }
        }
        // Locate closing '>' outside single/double quotes
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < len {
            let b = bytes[j];
            match quote {
                Some(q) if b == q => quote = None,
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => break,
                _ => {}
            }
            j += 1;
        }
        if j >= len {
            break;
        }
        let tag_body = slice[i + 1..j].trim();
        let next_pos = j + 1;
        if let Some(after_slash) = tag_body.strip_prefix('/') {
            let end_name = after_slash
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if end_name == "head" {
                break;
            }
            i = next_pos;
            continue;
        }
        let mut split_it = tag_body.splitn(2, |c: char| c.is_ascii_whitespace() || c == '/');
        let tag_name = split_it.next().unwrap_or("").to_ascii_lowercase();
        let rest = split_it.next().unwrap_or("");

        // Skip DOCTYPE / XML processing instructions (`<!doctype html>`, `<?xml ...?>`).
        if tag_name.starts_with('!') || tag_name.starts_with('?') {
            i = next_pos;
            continue;
        }
        // In HTML5, any start tag outside the head-permitted set implicitly closes <head> and begins <body>.
        // Stop immediately so body content (e.g. `<main><svg><title>PRIVATE</title></svg></main>`) never leaks.
        if !matches!(
            tag_name.as_str(),
            "html"
                | "head"
                | "title"
                | "base"
                | "basefont"
                | "bgsound"
                | "link"
                | "meta"
                | "noframes"
                | "style"
                | "script"
                | "noscript"
                | "template"
        ) {
            break;
        }
        let skip_raw_text = |from: usize, close_pat: &str| -> Option<usize> {
            let mut cur = from;
            while let Some(close_rel) = lower[cur..].find(close_pat) {
                let after_name = cur + close_rel + close_pat.len();
                let valid_delim = matches!(
                    bytes.get(after_name),
                    Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
                );
                if valid_delim {
                    return slice[after_name..].find('>').map(|gt| after_name + gt + 1);
                }
                cur = after_name;
            }
            None
        };
        let skip_tag_with_quotes = |from: usize| -> Option<usize> {
            let mut k = from;
            let mut quote: u8 = 0;
            while k < len {
                let b = bytes[k];
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    return Some(k + 1);
                }
                k += 1;
            }
            None
        };
        // In HTML5 text/html, <script>, <style>, and <noframes> are raw-text elements (non-nested),
        // while <template> can nest arbitrarily and may contain raw-text elements, foreign CDATA, or quoted attrs.
        if tag_name == "template" {
            let mut search_from = next_pos;
            let mut scope = crate::ux_audit::HtmlScopeStack::default();
            scope.push_template();
            while search_from < len && scope.in_template() {
                let Some(rel) = slice[search_from..].find('<') else {
                    search_from = len;
                    break;
                };
                let pos = search_from + rel;
                if slice[pos..].starts_with("<!--") {
                    if let Some(close) = slice[pos + 2..].find("-->") {
                        search_from = pos + 2 + close + 3;
                        continue;
                    } else {
                        search_from = len;
                        break;
                    }
                }
                // HTML5 §13.2.5.42: in foreign content (SVG/MathML), `<![CDATA[...]]>` ends at `]]>`.
                if scope.in_foreign() && slice[pos..].starts_with("<![CDATA[") {
                    if let Some(close) = slice[pos + 9..].find("]]>") {
                        search_from = pos + 9 + close + 3;
                        continue;
                    } else {
                        search_from = len;
                        break;
                    }
                }
                // HTML5 tag-open state: only `<ASCII-alpha` or `</ASCII-alpha` opens a tag.
                // `<!...`, `<?...`, and `</<non-alpha>...` enter markup-declaration/bogus-comment
                // state and consume through the next `>` (so `<! </template> >` cannot end `<template>`).
                // Literal `<` text (e.g. `< /template>` or `1 < 2`) advances past `<` only.
                let next_b = bytes.get(pos + 1).copied();
                let is_open_tag = next_b.is_some_and(|b| b.is_ascii_alphabetic());
                let is_close_tag = next_b == Some(b'/')
                    && bytes.get(pos + 2).is_some_and(|b| b.is_ascii_alphabetic());
                if !is_open_tag && !is_close_tag {
                    if matches!(next_b, Some(b'!') | Some(b'?') | Some(b'/')) {
                        match slice[pos + 2..].find('>') {
                            Some(gt) => search_from = pos + 2 + gt + 1,
                            None => {
                                search_from = len;
                                break;
                            }
                        }
                    } else {
                        search_from = pos + 1;
                    }
                    continue;
                }
                let Some(tag_end) = skip_tag_with_quotes(pos + 1) else {
                    search_from = len;
                    break;
                };
                let inner = &lower[pos + 1..tag_end - 1];
                if is_close_tag {
                    let close_name = inner[1..]
                        .split(|c: char| c.is_ascii_whitespace() || c == '/')
                        .next()
                        .unwrap_or("");
                    scope.on_close_tag(close_name);
                    search_from = tag_end;
                    continue;
                }
                let open_name = inner
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                let tag_src = &slice[pos..tag_end];
                let was_in_foreign = scope.in_foreign();
                let is_self_closing = crate::ux_audit::is_html_tag_self_closing(tag_src);
                // Parse original raw attributes (single-pass entity decode; never double-decode).
                let is_font_breakout = open_name == "font"
                    && crate::ux_audit::parse_tag_attrs(tag_src, 1)
                        .iter()
                        .any(|(_, n, _)| matches!(n.as_str(), "color" | "face" | "size"));
                let annotation_xml_is_html = open_name == "annotation-xml"
                    && crate::ux_audit::parse_tag_attrs(tag_src, 1)
                        .iter()
                        .find(|(_, n, _)| n == "encoding")
                        .is_some_and(|(_, _, raw_v)| {
                            crate::ux_audit::is_html_annotation_xml_encoding(raw_v)
                        });
                scope.on_open_tag(
                    open_name,
                    is_self_closing,
                    is_font_breakout,
                    annotation_xml_is_html,
                );
                if matches!(open_name, "script" | "style") && !(was_in_foreign && is_self_closing) {
                    let close_pat = if open_name == "script" {
                        "</script"
                    } else {
                        "</style"
                    };
                    match skip_raw_text(tag_end, close_pat) {
                        Some(end) => search_from = end,
                        None => {
                            search_from = len;
                            break;
                        }
                    }
                } else if !was_in_foreign
                    && matches!(
                        open_name,
                        "textarea"
                            | "title"
                            | "xmp"
                            | "iframe"
                            | "noembed"
                            | "noframes"
                            | "noscript"
                    )
                {
                    let close_pat = format!("</{open_name}");
                    match skip_raw_text(tag_end, &close_pat) {
                        Some(end) => search_from = end,
                        None => {
                            search_from = len;
                            break;
                        }
                    }
                } else {
                    search_from = tag_end;
                }
            }
            if !scope.in_template() {
                i = search_from;
                continue;
            } else {
                break;
            }
        }
        if matches!(tag_name.as_str(), "script" | "style" | "noframes") {
            let close_pat = match tag_name.as_str() {
                "script" => "</script",
                "style" => "</style",
                _ => "</noframes",
            };
            if let Some(after_close) = skip_raw_text(next_pos, close_pat) {
                i = after_close;
                continue;
            } else {
                break;
            }
        }

        if tag_name == "title" && raw.title.is_none() {
            if let Some(close_rel) = lower[next_pos..].find("</title>") {
                let title_raw =
                    unescape_basic_html_entities(&slice[next_pos..next_pos + close_rel]);
                let cleaned = strip_controls_and_trim(&title_raw, 256);
                if !cleaned.is_empty() {
                    raw.title = Some(cleaned);
                }
                i = next_pos + close_rel + "</title>".len();
                continue;
            } else {
                break;
            }
        } else if tag_name == "meta" {
            let attrs = parse_html_tag_attrs(rest);
            let content = attrs
                .iter()
                .find(|(k, _)| k == "content")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if !content.is_empty() {
                if let Some((_, prop)) = attrs.iter().find(|(k, _)| k == "property") {
                    raw.meta_tags.push(PublicMetaTag {
                        attr_kind: "property".into(),
                        key: prop.clone(),
                        content: content.to_string(),
                    });
                } else if let Some((_, name)) = attrs.iter().find(|(k, _)| k == "name") {
                    raw.meta_tags.push(PublicMetaTag {
                        attr_kind: "name".into(),
                        key: name.clone(),
                        content: content.to_string(),
                    });
                }
            }
        } else if tag_name == "link" {
            let attrs = parse_html_tag_attrs(rest);
            let rel = attrs
                .iter()
                .find(|(k, _)| k == "rel")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            let href = attrs
                .iter()
                .find(|(k, _)| k == "href")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if !rel.is_empty() && !href.is_empty() {
                raw.link_tags.push(PublicLinkTag {
                    rel: rel.to_string(),
                    href: href.to_string(),
                });
            }
        }
        i = next_pos;
    }

    raw.sanitized()
}

/// Returns `true` for executable HTML/JS/WASM MIME types that must never be served via `--public-assets`.
pub fn is_disallowed_public_content_type(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        essence.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "application/wasm"
    )
}

/// Normalize and validate an opt-in `--public-assets` bundle-relative path fail-closed.
/// Rejects path traversal, control characters, reserved routes, and executable HTML/JS/WASM/map files.
pub fn validate_public_asset_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err("public asset path must not be empty".into());
    }
    if trimmed.len() > 512
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(format!("invalid public asset path '{raw}'"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "invalid public asset path '{raw}': path traversal or empty segment rejected"
            ));
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "healthz"
        || lower == "assets"
        || lower.starts_with("assets/")
        || lower == "__vibeslayer"
        || lower.starts_with("__vibeslayer/")
        || lower == "__veilbreak"
        || lower.starts_with("__veilbreak/")
    {
        return Err(format!(
            "public asset path '{trimmed}' conflicts with reserved server route"
        ));
    }
    if lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".xhtml")
        || lower.ends_with(".xht")
        || lower.ends_with(".shtml")
        || lower.ends_with(".mhtml")
        || lower.ends_with(".mht")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".wasm")
        || lower.ends_with(".map")
    {
        return Err(format!(
            "refusing to expose executable/code asset '{trimmed}' via --public-assets"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_public_assets_in_bundle(
    assets: &HashMap<String, SealedAsset>,
    paths: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut total_plain = 0usize;
    for raw in paths {
        let norm = validate_public_asset_path(raw)?;
        if out.contains(&norm) {
            continue;
        }
        if out.len() >= MAX_PUBLIC_ASSET_COUNT {
            return Err(format!(
                "public assets allowlist exceeds max count ({MAX_PUBLIC_ASSET_COUNT})"
            ));
        }
        let sealed = assets
            .get(&norm)
            .ok_or_else(|| format!("public asset '{norm}' not found in bundle"))?;
        if is_disallowed_public_content_type(&sealed.content_type) {
            return Err(format!(
                "refusing to expose executable MIME '{}' for public asset '{norm}'",
                sealed.content_type
            ));
        }
        if sealed.blob.len() < 28 {
            return Err(format!("public asset '{norm}' blob is truncated"));
        }
        let plain_len = sealed.blob.len() - 28;
        if plain_len > MAX_PUBLIC_ASSET_BYTES {
            return Err(format!(
                "public asset '{norm}' exceeds {} byte cap ({plain_len} bytes)",
                MAX_PUBLIC_ASSET_BYTES
            ));
        }
        total_plain = total_plain.saturating_add(plain_len);
        if total_plain > MAX_TOTAL_PUBLIC_ASSETS_BYTES {
            return Err(format!(
                "total public assets exceed {} byte cap",
                MAX_TOTAL_PUBLIC_ASSETS_BYTES
            ));
        }
        out.push(norm);
    }
    out.sort();
    Ok(out)
}

/// Plaintext allowlisted public asset decrypted once at startup (e.g. `og-card.png`, `favicon.ico`, `robots.txt`).
#[derive(Debug, Clone)]
pub struct PublicAsset {
    pub content_type: String,
    pub etag: String,
    pub body: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedAssetDisk {
    path: String,
    content_type: String,
    etag: String,
    #[serde(with = "blob_serde")]
    blob: Vec<u8>,
    asset_salt: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct SealedAsset {
    pub path: String,
    pub content_type: String,
    pub etag: String,
    /// `nonce12 || ciphertext || tag16` encrypted under per-asset key.
    pub blob: Bytes,
    pub asset_salt: [u8; 32],
    /// Pre-derived per-asset AES-256-GCM key (`HKDF-SHA256(master_key, asset_salt, aad_info)`).
    pub(crate) asset_key: SecretKey32,
    /// Pre-encoded length-prefixed AAD bytes (`VSWEB_V2_ASSET || ...`).
    pub(crate) aad_info: Vec<u8>,
    /// Pre-encoded Base64 AAD string for zero-HKDF lease issuance.
    pub(crate) aad_b64: String,
}

#[derive(Serialize, Deserialize)]
struct WebBundleDisk {
    version: u32,
    site_id: String,
    assets: Vec<SealedAssetDisk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_meta: Option<PublicMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    public_assets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct WebBundle {
    pub site_id: String,
    pub master_key: SecretKey32,
    pub assets: HashMap<String, SealedAsset>,
    pub public_meta: Option<PublicMeta>,
    pub public_assets: Vec<String>,
}

const VSWEB_V2_MAGIC: &[u8; 8] = b"VSWEBV02";

/// Unambiguous length-prefixed AAD/HKDF info binding `site_id`, `path`, and `content_type`.
fn encode_asset_info(site_id: &str, path: &str, content_type: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 12 + site_id.len() + path.len() + content_type.len());
    out.extend_from_slice(b"VSWEB_V2_ASSET");
    out.extend_from_slice(&(site_id.len() as u32).to_le_bytes());
    out.extend_from_slice(site_id.as_bytes());
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(content_type.len() as u32).to_le_bytes());
    out.extend_from_slice(content_type.as_bytes());
    out
}

fn bundle_mac(master_key: &SecretKey32, json_bytes: &[u8]) -> Result<[u8; 32], String> {
    let mac_key = hkdf_sha256_32(
        master_key.as_bytes(),
        b"VSWEB_V2_BUNDLE_MAC_SALT",
        b"VSWEB_V2_BUNDLE_MAC_V2",
    )
    .map_err(|_| "bundle mac key derivation failed".to_string())?;
    Ok(hmac_sha256_parts(
        mac_key.as_bytes(),
        &[b"VSWEB_V2_MAC|", json_bytes],
    ))
}

impl WebBundle {
    /// Serialize the sealed `.vsweb` v2 bundle with a 32-byte keyed HMAC-SHA256 authenticator:
    /// `VSWEBV02 (8B) || mac32 (32B) || json_bytes`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut assets: Vec<SealedAssetDisk> = self
            .assets
            .values()
            .map(|a| SealedAssetDisk {
                path: a.path.clone(),
                content_type: a.content_type.clone(),
                etag: a.etag.clone(),
                blob: a.blob.to_vec(),
                asset_salt: a.asset_salt,
            })
            .collect();
        assets.sort_by(|a, b| a.path.cmp(&b.path));
        let mut public_assets = self.public_assets.clone();
        public_assets.sort();
        public_assets.dedup();
        let disk = WebBundleDisk {
            version: 2,
            site_id: self.site_id.clone(),
            assets,
            public_meta: self.public_meta.as_ref().and_then(PublicMeta::sanitized),
            public_assets,
        };
        let json_bytes = serde_json::to_vec(&disk).map_err(|e| format!("serialize failed: {e}"))?;
        let mac = bundle_mac(&self.master_key, &json_bytes)?;
        let mut out = Vec::with_capacity(8 + 32 + json_bytes.len());
        out.extend_from_slice(VSWEB_V2_MAGIC);
        out.extend_from_slice(&mac);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    /// Authenticate and load a `.vsweb` v2 bundle from disk using the site's `master_key`.
    /// Pre-derives per-asset AES-256-GCM keys and AAD once so lease requests incur zero per-asset HKDF.
    pub fn from_bytes(master_key: SecretKey32, raw: &[u8]) -> Result<Self, String> {
        use base64::Engine as _;
        if raw.len() < 40 || &raw[..8] != VSWEB_V2_MAGIC {
            return Err("invalid .vsweb v2 bundle".into());
        }
        let provided_mac = &raw[8..40];
        let json_bytes = &raw[40..];
        let expected_mac = bundle_mac(&master_key, json_bytes)?;
        if !ct_eq(provided_mac, &expected_mac) {
            return Err("bundle authentication failed".into());
        }
        let disk: WebBundleDisk = serde_json::from_slice(json_bytes)
            .map_err(|e| format!("invalid .vsweb v2 json: {e}"))?;
        if disk.version != 2 {
            return Err(format!("unsupported .vsweb version {}", disk.version));
        }
        let mut assets = HashMap::with_capacity(disk.assets.len());
        for a in disk.assets {
            let aad_info = encode_asset_info(&disk.site_id, &a.path, &a.content_type);
            let asset_key = hkdf_sha256_32(master_key.as_bytes(), &a.asset_salt, &aad_info)
                .map_err(|_| "per-asset key derivation failed".to_string())?;
            let aad_b64 = B64.encode(&aad_info);
            assets.insert(
                a.path.clone(),
                SealedAsset {
                    path: a.path,
                    content_type: a.content_type,
                    etag: a.etag,
                    blob: Bytes::from(a.blob),
                    asset_salt: a.asset_salt,
                    asset_key,
                    aad_info,
                    aad_b64,
                },
            );
        }
        let validated_public_assets =
            validate_public_assets_in_bundle(&assets, &disk.public_assets)?;
        Ok(Self {
            site_id: disk.site_id,
            master_key,
            assets,
            public_meta: disk.public_meta.and_then(|pm| pm.sanitized()),
            public_assets: validated_public_assets,
        })
    }

    /// Decrypt a single sealed asset using its pre-derived per-asset key and AAD.
    pub fn decrypt_asset(&self, path: &str) -> Result<Vec<u8>, String> {
        let norm = path.trim_start_matches('/');
        let asset = self
            .assets
            .get(norm)
            .ok_or_else(|| format!("asset '{norm}' not found in bundle"))?;
        if asset.blob.len() < 12 + 16 {
            return Err(format!("sealed asset '{norm}' blob is truncated"));
        }
        let nonce: [u8; 12] = asset.blob[..12]
            .try_into()
            .map_err(|_| "invalid nonce length".to_string())?;
        aead_open(
            AeadAlg::Aes256Gcm,
            asset.asset_key.as_bytes(),
            &nonce,
            &asset.aad_info,
            &asset.blob[12..],
        )
        .map_err(|_| format!("failed to authenticate sealed asset '{norm}'"))
    }

    /// Attach sanitized public shell metadata (explicit `--public-meta` opt-in).
    pub fn with_public_meta(mut self, meta: Option<PublicMeta>) -> Self {
        self.public_meta = meta.and_then(|pm| pm.sanitized());
        self
    }

    /// Attach validated public asset allowlist (explicit `--public-assets` opt-in).
    pub fn with_public_assets(mut self, paths: &[String]) -> Result<Self, String> {
        self.public_assets = validate_public_assets_in_bundle(&self.assets, paths)?;
        Ok(self)
    }

    /// Seal `(relative_path, content_type, plaintext)` entries into content-hashed `.vsweb` v2 blobs.
    pub fn seal_files(
        site_id: impl Into<String>,
        master_key: SecretKey32,
        files: Vec<(String, String, Vec<u8>)>,
    ) -> Result<Self, vs_crypto::CryptoError> {
        Self::seal_files_with_progress(site_id, master_key, files, |_, _, _| {})
    }

    /// Seal `(relative_path, content_type, plaintext)` entries into `.vsweb` v2 blobs,
    /// invoking `on_file(completed, total, normalized_path)` after each asset is sealed.
    pub fn seal_files_with_progress<F>(
        site_id: impl Into<String>,
        master_key: SecretKey32,
        files: Vec<(String, String, Vec<u8>)>,
        mut on_file: F,
    ) -> Result<Self, vs_crypto::CryptoError>
    where
        F: FnMut(usize, usize, &str),
    {
        use base64::Engine as _;
        let site_id = site_id.into();
        let total = files.len();
        let mut assets = HashMap::with_capacity(total);
        for (idx, (rel, ct_type, plain)) in files.into_iter().enumerate() {
            let norm = rel.trim_start_matches('/').to_string();
            let asset_salt = random_bytes::<32>()?;
            let info = encode_asset_info(&site_id, &norm, &ct_type);
            let asset_key = hkdf_sha256_32(master_key.as_bytes(), &asset_salt, &info)?;
            let nonce = random_bytes::<12>()?;
            let ct = aead_seal(
                AeadAlg::Aes256Gcm,
                asset_key.as_bytes(),
                &nonce,
                &info,
                &plain,
            )?;
            let mut blob = Vec::with_capacity(12 + ct.len());
            blob.extend_from_slice(&nonce);
            blob.extend_from_slice(&ct);
            let digest = sha256(&blob);
            let etag = format!("\"{}\"", hex::encode(&digest[..12]));
            let aad_b64 = B64.encode(&info);
            on_file(idx + 1, total, &norm);
            assets.insert(
                norm.clone(),
                SealedAsset {
                    path: norm,
                    content_type: ct_type,
                    etag,
                    blob: Bytes::from(blob),
                    asset_salt,
                    asset_key,
                    aad_info: info,
                    aad_b64,
                },
            );
        }
        Ok(Self {
            site_id,
            master_key,
            assets,
            public_meta: None,
            public_assets: Vec::new(),
        })
    }
}

const MAX_WEB_USED_JTIS: usize = 50_000;
const MAX_WEB_RATE_BUCKETS: usize = 20_000;
const MAX_RESUME_TTL_SECS: u64 = 900;

struct WebRateBucket {
    tokens: f64,
    last_refill: Instant,
}

struct WebLeaseGuardState {
    jti_entries: HashMap<String, u64>,
    last_jti_prune: Instant,
    ip_buckets: HashMap<String, WebRateBucket>,
    global_bucket: WebRateBucket,
    last_rate_prune: Instant,
}

impl WebLeaseGuardState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            jti_entries: HashMap::new(),
            last_jti_prune: now,
            ip_buckets: HashMap::new(),
            global_bucket: WebRateBucket {
                tokens: 200.0,
                last_refill: now,
            },
            last_rate_prune: now,
        }
    }

    fn allow_lease_rate(&mut self, ip_key: &str, now: Instant) -> bool {
        let g_elapsed = now
            .duration_since(self.global_bucket.last_refill)
            .as_secs_f64();
        self.global_bucket.tokens = (self.global_bucket.tokens + g_elapsed * 50.0).min(200.0);
        self.global_bucket.last_refill = now;
        if self.global_bucket.tokens < 1.0 {
            return false;
        }

        if self.ip_buckets.len() >= MAX_WEB_RATE_BUCKETS && !self.ip_buckets.contains_key(ip_key) {
            if now.duration_since(self.last_rate_prune) >= Duration::from_secs(10) {
                self.last_rate_prune = now;
                self.ip_buckets
                    .retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(60));
            }
            if self.ip_buckets.len() >= MAX_WEB_RATE_BUCKETS {
                return false;
            }
        }
        let bucket = self
            .ip_buckets
            .entry(ip_key.to_string())
            .or_insert(WebRateBucket {
                tokens: 20.0,
                last_refill: now,
            });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * 4.0).min(20.0);
        bucket.last_refill = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        self.global_bucket.tokens -= 1.0;
        bucket.tokens -= 1.0;
        true
    }
}

#[derive(Clone)]
pub struct WebServerState {
    pub bundle: Arc<WebBundle>,
    pub auth_signing_key: Option<SecretKey32>,
    /// Optional shared secret (>= 32 UTF-8 bytes) requiring `X-VeilBreak-Verified` (`VB_VERIFIED_V1`)
    /// on sensitive fetch routes (`POST /__vibeslayer/lease` and `GET /assets/*`) while keeping the
    /// empty HTML shell (`/`, `/__vibeslayer/loader.js`, `/healthz`, SPA fallback) reachable for
    /// VeilBreak gate injection.
    pub require_veilbreak_key: Option<Arc<Zeroizing<String>>>,
    /// Must be explicitly `true` to serve `/__vibeslayer/lease` without a signed bearer grant.
    pub allow_anonymous_public_site: bool,
    pub spa_fallback: bool,
    pub guard_mode: GuardMode,
    pub trusted_proxies: Vec<IpNet>,
    /// Optional public shell metadata (explicit `--public-meta` opt-in; `None` by default).
    pub public_meta: Option<Arc<PublicMeta>>,
    /// Decrypted allowlisted plaintext public assets (explicit `--public-assets` opt-in; empty by default).
    pub public_assets: Arc<HashMap<String, PublicAsset>>,
    pub(super) shell_html: Bytes,
    public_assets_error: Option<String>,
    resume_signing_key: SecretKey32,
    guard_state: Arc<Mutex<WebLeaseGuardState>>,
    lease_sem: Arc<Semaphore>,
}

fn hydrate_public_assets_into(
    bundle: &WebBundle,
    map: &mut HashMap<String, PublicAsset>,
    paths: &[String],
) -> Result<(), String> {
    let mut total_bytes: usize = map.values().map(|a| a.body.len()).sum();
    for raw in paths {
        let norm = validate_public_asset_path(raw)?;
        if map.contains_key(&norm) {
            continue;
        }
        if map.len() >= MAX_PUBLIC_ASSET_COUNT {
            return Err(format!(
                "public assets allowlist exceeds max count ({MAX_PUBLIC_ASSET_COUNT})"
            ));
        }
        let sealed = bundle
            .assets
            .get(&norm)
            .ok_or_else(|| format!("public asset '{norm}' not found in bundle"))?;
        if is_disallowed_public_content_type(&sealed.content_type) {
            return Err(format!(
                "refusing to expose executable MIME '{}' for public asset '{norm}'",
                sealed.content_type
            ));
        }
        let plain = bundle.decrypt_asset(&norm)?;
        if plain.len() > MAX_PUBLIC_ASSET_BYTES {
            return Err(format!(
                "public asset '{norm}' exceeds {} byte cap ({} bytes)",
                MAX_PUBLIC_ASSET_BYTES,
                plain.len()
            ));
        }
        total_bytes = total_bytes.saturating_add(plain.len());
        if total_bytes > MAX_TOTAL_PUBLIC_ASSETS_BYTES {
            return Err(format!(
                "total public assets exceed {} byte cap",
                MAX_TOTAL_PUBLIC_ASSETS_BYTES
            ));
        }
        let digest = sha256(&plain);
        let etag = format!("\"{}\"", hex::encode(&digest[..12]));
        map.insert(
            norm,
            PublicAsset {
                content_type: sealed.content_type.clone(),
                etag,
                body: Bytes::from(plain),
            },
        );
    }
    Ok(())
}

impl WebServerState {
    pub fn new(
        bundle: Arc<WebBundle>,
        auth_signing_key: Option<SecretKey32>,
        allow_anonymous_public_site: bool,
        spa_fallback: bool,
        guard_mode: GuardMode,
    ) -> Self {
        let resume_signing_key = match SecretKey32::generate() {
            Ok(k) => k,
            Err(_) => {
                let fallback = hmac_sha256_parts(
                    bundle.master_key.as_bytes(),
                    &[b"VSWEB_V2_RESUME_SIGNING|", bundle.site_id.as_bytes()],
                );
                SecretKey32::from_bytes(fallback)
            }
        };
        let lease_permits = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 32))
            .unwrap_or(8);
        let public_meta = bundle
            .public_meta
            .as_ref()
            .and_then(PublicMeta::sanitized)
            .map(Arc::new);
        let mut public_assets = HashMap::new();
        let mut public_assets_error = None;
        if !bundle.public_assets.is_empty() {
            if let Err(err) =
                hydrate_public_assets_into(&bundle, &mut public_assets, &bundle.public_assets)
            {
                tracing::error!(error = %err, "web_public_assets_hydration_failed");
                public_assets.clear();
                public_assets_error = Some(err);
            }
        }
        let shell_html = Bytes::from(loader::build_shell_html(
            &bundle.site_id,
            public_meta.as_deref(),
        ));
        Self {
            bundle,
            auth_signing_key,
            require_veilbreak_key: None,
            allow_anonymous_public_site,
            spa_fallback,
            guard_mode,
            trusted_proxies: Vec::new(),
            public_meta,
            public_assets: Arc::new(public_assets),
            shell_html,
            public_assets_error,
            resume_signing_key,
            guard_state: Arc::new(Mutex::new(WebLeaseGuardState::new())),
            lease_sem: Arc::new(Semaphore::new(lease_permits)),
        }
    }

    /// Enable `--public-meta` at serve time (uses bundle's authenticated `public_meta` if present,
    /// or extracts strictly allowlisted OG/Twitter/SEO tags from `index.html` once at startup).
    pub fn with_public_meta_enabled(mut self) -> Result<Self, String> {
        if self.public_meta.is_some() {
            return Ok(self);
        }
        let html_path = if self.bundle.assets.contains_key("index.html") {
            "index.html"
        } else if self.bundle.assets.contains_key("index.htm") {
            "index.htm"
        } else {
            return Err(
                "--public-meta requires index.html (or pre-baked public_meta) in the bundle".into(),
            );
        };
        let plain = Zeroizing::new(self.bundle.decrypt_asset(html_path)?);
        let html = Zeroizing::new(
            std::str::from_utf8(&plain)
                .map_err(|_| {
                    format!("'{html_path}' is not valid UTF-8 for --public-meta extraction")
                })?
                .to_string(),
        );
        self.public_meta = extract_public_meta_from_html(&html).map(Arc::new);
        self.shell_html = Bytes::from(loader::build_shell_html(
            &self.bundle.site_id,
            self.public_meta.as_deref(),
        ));
        Ok(self)
    }

    /// Validate and decrypt allowlisted `--public-assets` incrementally (merged with any baked into
    /// the bundle) fail-closed at server startup, surfacing any baked hydration error.
    pub fn with_public_assets(mut self, extra_paths: &[String]) -> Result<Self, String> {
        if let Some(err) = self.public_assets_error.take() {
            return Err(err);
        }
        if extra_paths.is_empty() {
            return Ok(self);
        }
        let mut map =
            Arc::try_unwrap(self.public_assets).unwrap_or_else(|existing| (*existing).clone());
        hydrate_public_assets_into(&self.bundle, &mut map, extra_paths)?;
        self.public_assets = Arc::new(map);
        Ok(self)
    }

    pub fn with_trusted_proxies(mut self, trusted_proxies: Vec<IpNet>) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    pub fn with_require_veilbreak_key(mut self, key: impl Into<String>) -> Result<Self, String> {
        let key = Zeroizing::new(key.into());
        crate::validate_veilbreak_key(key.as_str())?;
        self.require_veilbreak_key = Some(Arc::new(key));
        Ok(self)
    }
}

pub fn build_web_router(mut state: WebServerState) -> Router {
    // Re-render and defensively sanitize shell HTML once at router build time so even direct
    // library mutations of `state.public_meta` are sanitized and zero per-request work is done.
    state.shell_html = Bytes::from(loader::build_shell_html(
        &state.bundle.site_id,
        state.public_meta.as_deref(),
    ));
    let veilbreak_verifier = state
        .require_veilbreak_key
        .take()
        .map(|k| Arc::new(crate::VeilBreakVerifier::new(k.as_str())));

    let mut gated_routes = Router::new()
        .route(
            "/__vibeslayer/lease",
            post(handlers::handle_lease).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/assets/{*asset_path}", get(handlers::handle_asset));

    if let Some(verifier) = veilbreak_verifier {
        gated_routes = gated_routes.layer(axum::middleware::from_fn_with_state(
            verifier,
            crate::veilbreak_handoff_middleware,
        ));
    }

    Router::new()
        .route("/", get(handlers::handle_shell))
        .route("/healthz", get(handlers::handle_web_health))
        .route("/__vibeslayer/loader.js", get(handlers::handle_loader_js))
        .merge(gated_routes)
        .fallback(get(handlers::handle_spa_fallback))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(20),
        ))
        .with_state(state)
}
