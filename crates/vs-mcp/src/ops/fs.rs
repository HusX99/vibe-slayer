//! Safe non-blocking file I/O, atomic 0600 writes, key-file hygiene, and
//! canonical `--root` workspace path confinement (`WorkspaceJail`).

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use vs_crypto::{random_bytes, SecretKey32};
use zeroize::Zeroizing;

use crate::sanitize::{
    contains_unexpanded_template, is_disallowed_control_or_bidi, looks_like_raw_secret,
    sanitize_untrusted_text,
};

/// Return an oracle-safe actionable operator hint for common CLI/MCP errors.
/// All vault authentication failures map to a single uniform hint so wrong key,
/// wrong AAD metadata, wrong cipher, and tampered ciphertext stay indistinguishable.
pub fn oracle_safe_error_hint(msg: &str) -> Option<&'static str> {
    if msg.starts_with("vault authentication failed") {
        Some(
            "Verify that --key-file / VIBESLAYER_KEY, --domain, --asset-id, --context, and file integrity all match the values used during seal.",
        )
    } else if msg.starts_with("missing key:") {
        Some(
            "Generate a 0600 key with `vibe-slayer keygen -o ./vault.key` and pass `--key-file ./vault.key`.",
        )
    } else {
        None
    }
}

pub fn check_regular_non_symlink(path: &Path, label: &str) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {label} {} failed: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} {} must not be a symlink", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    Ok(meta)
}

/// Atomically open a regular file without blocking on FIFOs (and without following symlinks
/// when `reject_symlink` is true) via kernel `O_NONBLOCK | O_NOFOLLOW` on Unix.
pub fn open_regular_file_nonblocking(
    path: &Path,
    reject_symlink: bool,
    label: &str,
) -> Result<(File, fs::Metadata), String> {
    let pre_meta = if reject_symlink {
        Some(check_regular_non_symlink(path, label)?)
    } else {
        let m = fs::metadata(path)
            .map_err(|e| format!("open {label} {} failed: {e}", path.display()))?;
        if !m.is_file() {
            return Err(format!("{label} {} must be a regular file", path.display()));
        }
        None
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
        if reject_symlink {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {label} {} failed: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {label} {} failed: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    #[cfg(unix)]
    if let Some(ref pre) = pre_meta {
        if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
            return Err(format!(
                "{label} {} changed concurrently during open",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok((file, meta))
}

pub fn read_key_file(path: &Path, allow_insecure: bool) -> Result<SecretKey32, String> {
    read_key_file_inner(path, allow_insecure, false)
}

pub fn read_key_file_strict_no_symlink(path: &Path) -> Result<SecretKey32, String> {
    read_key_file_inner(path, false, true)
}

fn read_key_file_inner(
    path: &Path,
    allow_insecure: bool,
    reject_symlink: bool,
) -> Result<SecretKey32, String> {
    let (file, meta) = open_regular_file_nonblocking(path, reject_symlink, "key file")?;
    if meta.len() > 256 {
        return Err(format!(
            "key file {} exceeds 256 byte safety cap ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    #[cfg(unix)]
    if !allow_insecure {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            if reject_symlink {
                return Err(format!(
                    "refusing insecure key file {} (mode {:04o}; run `chmod 600 {}`)",
                    path.display(),
                    mode,
                    path.display()
                ));
            }
            return Err(format!(
                "refusing insecure key file {} (mode {:04o}; run `chmod 600` or pass --allow-insecure-key-file)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = allow_insecure;

    let mut raw = Zeroizing::new(String::new());
    file.take(257)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read key file failed: {e}"))?;
    if raw.len() > 256 {
        return Err(format!(
            "key file {} exceeds 256 byte safety cap",
            path.display()
        ));
    }
    SecretKey32::from_hex(raw.trim())
        .map_err(|_| "invalid key file contents: expected 64 hex chars (32 bytes)".into())
}

pub fn read_bounded_file_no_symlink(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let (file, meta) = open_regular_file_nonblocking(path, true, "file")?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap ({} bytes)",
            path.display(),
            max_bytes,
            meta.len()
        ));
    }
    let mut out = Vec::with_capacity((meta.len() as usize).min(16 * 1024 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("read {} failed: {e}", path.display()))?;
    if (out.len() as u64) > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap",
            path.display(),
            max_bytes
        ));
    }
    Ok(out)
}

pub fn write_key_file_0600(path: &Path, key: &SecretKey32) -> Result<(), String> {
    let mut buf = Zeroizing::new([0u8; 65]);
    hex::encode_to_slice(key.as_bytes(), &mut buf[..64])
        .map_err(|e| format!("encode key failed: {e}"))?;
    buf[64] = b'\n';
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!(
                "key file {} already exists; refusing to overwrite",
                path.display()
            )
        } else {
            format!("create key file {} failed: {e}", path.display())
        }
    })?;
    if let Err(e) = f.write_all(&buf[..]).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(format!("write/sync key file failed: {e}"));
    }
    Ok(())
}

/// RAII guard guaranteeing sibling temp files are removed on ANY error path.
pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn persist(mut self, target: &Path) -> Result<(), String> {
        if let Some(ref p) = self.path {
            fs::rename(p, target).map_err(|e| format!("atomic rename failed: {e}"))?;
            self.path = None;
        }
        Ok(())
    }

    /// Persist atomically ONLY if `target` does not already exist via `hard_link` + unlink
    /// (atomic on POSIX filesystems and Windows NTFS/ReFS). Never falls back to racy
    /// check-then-rename; on filesystems without hard-link support, fails closed without
    /// modifying `target`.
    pub fn persist_no_overwrite(mut self, target: &Path) -> Result<(), String> {
        let Some(ref src) = self.path else {
            return Ok(());
        };
        match fs::hard_link(src, target) {
            Ok(()) => {
                let _ = fs::remove_file(src);
                self.path = None;
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(
                "destination already exists; pass overwrite=true to replace an existing regular file"
                    .to_string(),
            ),
            Err(e) if is_hardlink_unsupported(&e) => Err(
                "filesystem does not support atomic no-overwrite persistence (hard links unavailable); move workspace to a POSIX/NTFS volume or pass overwrite=true explicitly"
                    .to_string(),
            ),
            Err(e) => Err(format!("atomic persist failed: {e}")),
        }
    }
}

fn is_hardlink_unsupported(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM | libc::EXDEV)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(e.raw_os_error(), Some(1 | 50)) {
        // ERROR_INVALID_FUNCTION (1) / ERROR_NOT_SUPPORTED (50) on FAT32/exFAT
        return true;
    }
    false
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn create_unique_sibling_temp(out_path: &Path) -> Result<(TempFileGuard, File), String> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_stem = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("out");
    let mut stem_end = raw_stem.len().min(32);
    while stem_end > 0 && !raw_stem.is_char_boundary(stem_end) {
        stem_end -= 1;
    }
    let stem = if stem_end == 0 {
        "out"
    } else {
        &raw_stem[..stem_end]
    };
    let pid = std::process::id();
    for _ in 0..8 {
        let rand8 = random_bytes::<8>().map_err(|e| format!("rng failed: {e}"))?;
        let candidate = parent.join(format!(".{stem}.{pid}.{}.vstmp", hex::encode(rand8)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(f) => return Ok((TempFileGuard::new(candidate), f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp file failed: {e}")),
        }
    }
    Err("unable to allocate unique temp file".into())
}

pub fn write_atomic_0600(out_path: &Path, data: &[u8]) -> Result<(), String> {
    let (tmp_guard, mut out_f) = create_unique_sibling_temp(out_path)?;
    out_f
        .write_all(data)
        .map_err(|e| format!("write output failed: {e}"))?;
    out_f
        .sync_all()
        .map_err(|e| format!("sync output failed: {e}"))?;
    drop(out_f);
    tmp_guard.persist(out_path)
}

pub fn write_atomic_0600_checked(
    out_path: &Path,
    data: &[u8],
    allow_overwrite: bool,
) -> Result<(), String> {
    let (tmp_guard, mut out_f) = create_unique_sibling_temp(out_path)?;
    out_f
        .write_all(data)
        .map_err(|e| format!("write output failed: {e}"))?;
    out_f
        .sync_all()
        .map_err(|e| format!("sync output failed: {e}"))?;
    drop(out_f);
    if allow_overwrite {
        tmp_guard.persist(out_path)
    } else {
        tmp_guard.persist_no_overwrite(out_path)
    }
}

/// Strip Windows verbatim prefix `\\?\` (preserving `\\?\UNC\` as `\\` and keeping
/// verbatim prefix for paths >= 248 chars) for consistent cross-platform comparisons.
fn normalize_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            let candidate = format!(r"\\{unc}");
            if candidate.len() < 248 {
                return PathBuf::from(candidate);
            }
        } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if stripped.len() < 248 {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

fn is_windows_reserved_name(part: &str) -> bool {
    let trimmed = part.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return true;
    }
    if let Some(rest) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        return matches!(rest, "¹" | "²" | "³");
    }
    false
}

/// Canonical `--root` workspace jail for MCP operations.
#[derive(Debug, Clone)]
pub struct WorkspaceJail {
    canon_root: PathBuf,
    raw_abs_root: Option<PathBuf>,
    display_name: String,
}

/// Pinned write target returned by [`WorkspaceJail::resolve_write_target`] so write handlers
/// can re-verify parent directory identity (`(dev, ino)` on Unix) immediately before staging
/// and before persisting/renaming.
#[derive(Debug, Clone)]
pub struct WriteTarget {
    pub path: PathBuf,
    pub rel_posix: String,
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailError {
    InvalidPath(String),
    SecretInArg(String),
    OutsideRoot(String),
    SymlinkRejected(String),
    ForbiddenWriteTarget(String),
    NotFound(String),
}

impl JailError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "INVALID_PARAMS",
            Self::SecretInArg(_) => "SECRET_IN_ARG",
            Self::OutsideRoot(_) => "PATH_OUTSIDE_ROOT",
            Self::SymlinkRejected(_) => "SYMLINK_REJECTED",
            Self::ForbiddenWriteTarget(_) => "INVALID_PARAMS",
            Self::NotFound(_) => "NOT_FOUND",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InvalidPath(m)
            | Self::SecretInArg(m)
            | Self::OutsideRoot(m)
            | Self::SymlinkRejected(m)
            | Self::ForbiddenWriteTarget(m)
            | Self::NotFound(m) => m,
        }
    }
}

impl WorkspaceJail {
    /// Validate and pin canonical workspace root at startup.
    pub fn new(root: &Path) -> Result<Self, String> {
        let raw_s = root.to_string_lossy();
        if raw_s.trim().is_empty() || raw_s.contains('\0') {
            return Err("workspace --root must be a valid non-empty directory path".into());
        }
        if contains_unexpanded_template(&raw_s) {
            return Err(
                "workspace --root contains an unexpanded template placeholder; pass a concrete directory path (e.g. `vibe-slayer mcp --root /path/to/project`)"
                    .into(),
            );
        }
        let lmeta = fs::symlink_metadata(root)
            .map_err(|e| format!("workspace --root '{}' is inaccessible: {e}", root.display()))?;
        if lmeta.file_type().is_symlink() {
            return Err(format!(
                "workspace --root '{}' must be a real directory, not a symlink",
                root.display()
            ));
        }
        if !lmeta.is_dir() {
            return Err(format!(
                "workspace --root '{}' must be a directory",
                root.display()
            ));
        }
        let canon = normalize_verbatim(
            &fs::canonicalize(root)
                .map_err(|e| format!("canonicalize --root '{}' failed: {e}", root.display()))?,
        );
        // Refuse filesystem root `/` (or bare drive root `C:\`) to prevent accidental whole-disk scans.
        if canon.parent().is_none() {
            return Err(
                "refusing filesystem root as MCP workspace; pass a project directory via `vibe-slayer mcp --root <DIR>`".into(),
            );
        }
        // Preserve non-canonical absolute root (e.g. macOS `/tmp/...` vs `/private/tmp/...`) so
        // callers passing absolute paths under the startup root rebase cleanly onto `canon_root`.
        let raw_abs_root = if root.is_absolute() {
            let norm = normalize_verbatim(root);
            (norm != canon).then_some(norm)
        } else {
            std::env::current_dir().ok().and_then(|cwd| {
                let joined = normalize_verbatim(&cwd.join(root));
                (joined != canon).then_some(joined)
            })
        };
        let raw_display = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace");
        let clean_display = sanitize_untrusted_text(raw_display, 64);
        let display_name = if clean_display.is_empty() {
            "workspace".to_string()
        } else {
            clean_display
        };
        Ok(Self {
            canon_root: canon,
            raw_abs_root,
            display_name,
        })
    }

    pub fn root(&self) -> &Path {
        &self.canon_root
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Format any path inside the jail as a root-relative POSIX string (never leaking host prefix).
    pub fn relative_posix(&self, path: &Path) -> String {
        let norm = normalize_verbatim(path);
        if let Ok(rel) = norm.strip_prefix(&self.canon_root) {
            let s = rel.to_string_lossy().replace('\\', "/");
            if s.is_empty() {
                ".".to_string()
            } else {
                s
            }
        } else if let Ok(canon) = fs::canonicalize(path) {
            let cnorm = normalize_verbatim(&canon);
            if let Ok(rel) = cnorm.strip_prefix(&self.canon_root) {
                let s = rel.to_string_lossy().replace('\\', "/");
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s
                }
            } else {
                path.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".into())
            }
        } else {
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into())
        }
    }

    fn validate_raw_input(&self, raw: &str) -> Result<PathBuf, JailError> {
        if raw.is_empty()
            || raw.len() > 4096
            || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            || raw.chars().any(is_disallowed_control_or_bidi)
        {
            return Err(JailError::InvalidPath(
                "path must be non-empty, <= 4096 bytes, and contain no control, bidi, or NUL characters".into(),
            ));
        }
        if looks_like_raw_secret(raw) {
            return Err(JailError::SecretInArg(
                "Refusing raw cryptographic key or secret material in path argument.".into(),
            ));
        }
        if contains_unexpanded_template(raw) {
            return Err(JailError::InvalidPath(
                "path contains an unexpanded template variable; pass a concrete workspace-relative path".into(),
            ));
        }
        let p = Path::new(raw);
        for comp in p.components() {
            match comp {
                Component::ParentDir => {
                    return Err(JailError::OutsideRoot(format!(
                        "parent traversal ('..') is forbidden; paths must stay inside workspace '{}' (restart with `vibe-slayer mcp --root <DIR>` to widen)",
                        self.display_name
                    )));
                }
                Component::Normal(part) => {
                    let s = part.to_string_lossy();
                    if is_windows_reserved_name(&s) {
                        return Err(JailError::InvalidPath(
                            "path contains a reserved device filename".into(),
                        ));
                    }
                    #[cfg(windows)]
                    if s.contains(':') {
                        return Err(JailError::InvalidPath(
                            "alternate data streams (':') are forbidden in workspace paths".into(),
                        ));
                    }
                }
                _ => {}
            }
        }
        let candidate = if p.is_absolute() {
            let norm = normalize_verbatim(p);
            if norm.starts_with(&self.canon_root) {
                norm
            } else if let Some(ref raw_abs) = self.raw_abs_root {
                if let Ok(rel) = norm.strip_prefix(raw_abs) {
                    self.canon_root.join(rel)
                } else {
                    norm
                }
            } else {
                norm
            }
        } else {
            self.canon_root.join(p)
        };
        Ok(candidate)
    }

    /// Re-verify post-open that no ancestor was swapped to a symlink escaping `--root`.
    pub fn verify_post_open_confined(&self, path: &Path) -> Result<(), JailError> {
        self.check_no_symlink_components(path)?;
        let parent = path.parent().unwrap_or(&self.canon_root);
        let canon_parent =
            normalize_verbatim(&fs::canonicalize(parent).map_err(|_| {
                JailError::InvalidPath("cannot verify file parent directory".into())
            })?);
        if !canon_parent.starts_with(&self.canon_root) {
            return Err(JailError::OutsideRoot(format!(
                "path parent escaped workspace '{}'",
                self.display_name
            )));
        }
        Ok(())
    }

    /// Open a confined regular file non-blockingly and re-check parent symlink containment post-open.
    pub fn open_regular_file_confined(
        &self,
        canon_path: &Path,
        label: &str,
    ) -> Result<(File, fs::Metadata), String> {
        let (file, meta) = open_regular_file_nonblocking(canon_path, true, label)
            .map_err(|_| format!("{label} could not be opened as a non-symlink regular file"))?;
        self.verify_post_open_confined(canon_path)
            .map_err(|e| e.message().to_string())?;
        Ok((file, meta))
    }

    /// Read a bounded confined regular file with post-open parent symlink containment verification.
    pub fn read_bounded_file_confined(
        &self,
        canon_path: &Path,
        max_bytes: u64,
    ) -> Result<Vec<u8>, String> {
        let (file, meta) = self.open_regular_file_confined(canon_path, "file")?;
        if meta.len() > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte safety cap"));
        }
        let mut out = Vec::with_capacity((meta.len() as usize).min(16 * 1024 * 1024));
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|_| "failed to read workspace file".to_string())?;
        if (out.len() as u64) > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte safety cap"));
        }
        Ok(out)
    }

    /// Walk every component between `canon_root` and `target` ensuring NO intermediate or
    /// final component is a symlink.
    fn check_no_symlink_components(&self, target: &Path) -> Result<(), JailError> {
        let rel = target.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "path is outside workspace '{}' (restart with `vibe-slayer mcp --root <DIR>`)",
                self.display_name
            ))
        })?;
        let mut cur = self.canon_root.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => continue,
                Component::Normal(part) => {
                    cur.push(part);
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if m.file_type().is_symlink() => {
                            return Err(JailError::SymlinkRejected(
                                "symlinks are rejected inside MCP workspace paths".into(),
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                        Err(e) => {
                            return Err(JailError::InvalidPath(format!(
                                "cannot inspect path component: {e}"
                            )));
                        }
                    }
                }
                _ => {
                    return Err(JailError::OutsideRoot(format!(
                        "path escapes workspace '{}'",
                        self.display_name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Resolve an existing regular file or directory strictly inside `--root` (zero symlinks).
    pub fn resolve_existing(&self, raw: &str) -> Result<(PathBuf, String), JailError> {
        let candidate = self.validate_raw_input(raw)?;
        self.check_no_symlink_components(&candidate)?;

        let lmeta = fs::symlink_metadata(&candidate).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                JailError::NotFound("target path does not exist inside workspace".into())
            } else {
                JailError::InvalidPath(format!("cannot access path: {e}"))
            }
        })?;
        if lmeta.file_type().is_symlink() {
            return Err(JailError::SymlinkRejected(
                "symlinks are rejected inside MCP workspace paths".into(),
            ));
        }
        if !lmeta.is_file() && !lmeta.is_dir() {
            return Err(JailError::InvalidPath(
                "target path must be a regular file or directory (FIFOs/sockets/devices rejected)"
                    .into(),
            ));
        }
        let canon = normalize_verbatim(
            &fs::canonicalize(&candidate)
                .map_err(|e| JailError::InvalidPath(format!("canonicalize failed: {e}")))?,
        );
        if !canon.starts_with(&self.canon_root) {
            return Err(JailError::OutsideRoot(format!(
                "path resolves outside workspace '{}' (restart with `vibe-slayer mcp --root <DIR>`)",
                self.display_name
            )));
        }
        let rel = self.relative_posix(&canon);
        Ok((canon, rel))
    }

    /// Resolve an existing regular file strictly inside `--root` (rejects directories/symlinks/FIFOs).
    pub fn resolve_existing_file(&self, raw: &str) -> Result<(PathBuf, String), JailError> {
        let (canon, rel) = self.resolve_existing(raw)?;
        let meta = fs::symlink_metadata(&canon)
            .map_err(|e| JailError::InvalidPath(format!("stat failed: {e}")))?;
        if !meta.is_file() {
            return Err(JailError::InvalidPath(
                "target path must be a regular file (got directory or special file)".into(),
            ));
        }
        Ok((canon, rel))
    }

    /// Resolve an existing directory strictly inside `--root`.
    pub fn resolve_existing_dir(&self, raw: &str) -> Result<(PathBuf, String), JailError> {
        let (canon, rel) = self.resolve_existing(raw)?;
        let meta = fs::symlink_metadata(&canon)
            .map_err(|e| JailError::InvalidPath(format!("stat failed: {e}")))?;
        if !meta.is_dir() {
            return Err(JailError::InvalidPath(
                "target path must be a directory".into(),
            ));
        }
        Ok((canon, rel))
    }

    /// Resolve a file output destination strictly inside `--root` and pin its parent directory
    /// identity for pre-stage and pre-persist TOCTOU re-verification.
    pub fn resolve_write_target(
        &self,
        raw: &str,
        allow_overwrite: bool,
    ) -> Result<WriteTarget, JailError> {
        let candidate = self.validate_raw_input(raw)?;
        let rel = candidate.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "output path is outside workspace '{}' (restart with `vibe-slayer mcp --root <DIR>`)",
                self.display_name
            ))
        })?;
        if rel.as_os_str().is_empty() {
            return Err(JailError::ForbiddenWriteTarget(
                "output path must name a file, not the workspace root directory".into(),
            ));
        }

        // Forbid writing into `.git` or hidden dotfiles (`.bashrc`, `.env`, `.ssh`, etc.)
        for comp in rel.components() {
            if let Component::Normal(part) = comp {
                let s = part.to_string_lossy();
                if s.starts_with('.') {
                    return Err(JailError::ForbiddenWriteTarget(
                        "refusing to write hidden dotfiles or into dot-directories (e.g. .git, .env, .bashrc)".into(),
                    ));
                }
            }
        }

        let Some(parent) = candidate.parent() else {
            return Err(JailError::InvalidPath(
                "output path must have a valid parent directory".into(),
            ));
        };
        let Some(file_name) = candidate.file_name() else {
            return Err(JailError::InvalidPath(
                "output path must include a file name".into(),
            ));
        };

        self.check_no_symlink_components(parent)?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                JailError::NotFound(
                    "output parent directory does not exist inside workspace".into(),
                )
            } else {
                JailError::InvalidPath(format!("cannot access output parent directory: {e}"))
            }
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(JailError::SymlinkRejected(
                "output parent directory must be a real non-symlink directory".into(),
            ));
        }
        let canon_parent = normalize_verbatim(
            &fs::canonicalize(parent)
                .map_err(|e| JailError::InvalidPath(format!("canonicalize parent failed: {e}")))?,
        );
        let canon_parent_rel = canon_parent.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "output parent resolves outside workspace '{}'",
                self.display_name
            ))
        })?;
        // Re-check canonical relative parent components after `canonicalize` to defeat
        // Windows 8.3 short-name aliases (e.g. `GIT~1/hooks/pre-commit` -> `.git/hooks/pre-commit`).
        for comp in canon_parent_rel.components() {
            if let Component::Normal(part) = comp {
                if part.to_string_lossy().starts_with('.') {
                    return Err(JailError::ForbiddenWriteTarget(
                        "refusing to write hidden dotfiles or into dot-directories (e.g. .git, .env, .bashrc)".into(),
                    ));
                }
            }
        }
        #[cfg(unix)]
        let parent_dev_ino = {
            let cm = fs::symlink_metadata(&canon_parent).map_err(|_| {
                JailError::InvalidPath("cannot stat canonical parent directory".into())
            })?;
            if cm.file_type().is_symlink() || !cm.is_dir() {
                return Err(JailError::SymlinkRejected(
                    "output parent directory must be a real non-symlink directory".into(),
                ));
            }
            (cm.dev(), cm.ino())
        };
        let final_path = canon_parent.join(file_name);

        if let Ok(leaf_meta) = fs::symlink_metadata(&final_path) {
            if leaf_meta.file_type().is_symlink() {
                return Err(JailError::SymlinkRejected(
                    "refusing to write through a symlink output path".into(),
                ));
            }
            if !leaf_meta.is_file() {
                return Err(JailError::ForbiddenWriteTarget(
                    "refusing to overwrite a directory or special file".into(),
                ));
            }
            if !allow_overwrite {
                return Err(JailError::ForbiddenWriteTarget(
                    "destination file already exists; pass overwrite=true or choose a new filename"
                        .into(),
                ));
            }
        }

        let rel_posix = self.relative_posix(&final_path);
        Ok(WriteTarget {
            path: final_path,
            rel_posix,
            #[cfg(unix)]
            parent_dev_ino,
        })
    }

    /// Re-verify immediately before staging or persisting that the pinned write target
    /// remains confined inside `--root`, its parent directory identity has not changed,
    /// and the leaf path has not been replaced with a symlink or special file.
    pub fn verify_write_target_confined(
        &self,
        target: &WriteTarget,
        allow_overwrite: bool,
    ) -> Result<(), JailError> {
        self.verify_post_open_confined(&target.path)?;
        let Some(parent) = target.path.parent() else {
            return Err(JailError::InvalidPath(
                "output path must have a valid parent directory".into(),
            ));
        };
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|_| JailError::InvalidPath("cannot verify output parent directory".into()))?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(JailError::SymlinkRejected(
                "output parent directory must be a real non-symlink directory".into(),
            ));
        }
        #[cfg(unix)]
        if (pmeta.dev(), pmeta.ino()) != target.parent_dev_ino {
            return Err(JailError::OutsideRoot(
                "output parent directory changed concurrently during write".into(),
            ));
        }
        if let Ok(leaf_meta) = fs::symlink_metadata(&target.path) {
            if leaf_meta.file_type().is_symlink() {
                return Err(JailError::SymlinkRejected(
                    "refusing to write through a symlink output path".into(),
                ));
            }
            if !leaf_meta.is_file() {
                return Err(JailError::ForbiddenWriteTarget(
                    "refusing to overwrite a directory or special file".into(),
                ));
            }
            if !allow_overwrite {
                return Err(JailError::ForbiddenWriteTarget(
                    "destination file already exists; pass overwrite=true or choose a new filename"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Resolve a file output destination strictly inside `--root`.
    /// Forbids `.git/**`, hidden shell/dotfile targets, symlink ancestors, symlink leaves,
    /// and overwriting existing files unless `allow_overwrite` is true.
    pub fn resolve_write_file(
        &self,
        raw: &str,
        allow_overwrite: bool,
    ) -> Result<(PathBuf, String), JailError> {
        let t = self.resolve_write_target(raw, allow_overwrite)?;
        Ok((t.path, t.rel_posix))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vs_mcp_jail_{tag}_{}_{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn jail_blocks_parent_traversal_templates_and_dotfiles() {
        let root = mk_tmp("basic");
        fs::write(root.join("ok.txt"), b"hi").unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        assert!(jail.resolve_existing("ok.txt").is_ok());
        assert_eq!(
            jail.resolve_existing("../etc/passwd").unwrap_err().code(),
            "PATH_OUTSIDE_ROOT"
        );
        assert_eq!(
            jail.resolve_existing("${workspaceFolder}/ok.txt")
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );
        assert_eq!(
            jail.resolve_write_file(".bashrc", false)
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );
        assert_eq!(
            jail.resolve_write_file(".git/hooks/pre-commit", false)
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );
        assert!(jail.resolve_write_file("out.vsp3", false).is_ok());
        assert!(jail.resolve_write_file("ok.txt", false).is_err());
        assert!(jail.resolve_write_file("ok.txt", true).is_ok());

        assert!(WorkspaceJail::new(Path::new("${workspaceFolder}")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn jail_blocks_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = mk_tmp("sym_root");
        let outside = mk_tmp("sym_out");
        let secret = outside.join("secret.txt");
        fs::write(&secret, b"topsecret").unwrap();
        symlink(&secret, root.join("escape.txt")).unwrap();
        symlink(&outside, root.join("escape_dir")).unwrap();

        let jail = WorkspaceJail::new(&root).unwrap();
        assert_eq!(
            jail.resolve_existing("escape.txt").unwrap_err().code(),
            "SYMLINK_REJECTED"
        );
        assert_eq!(
            jail.resolve_write_file("escape_dir/pwn.txt", false)
                .unwrap_err()
                .code(),
            "SYMLINK_REJECTED"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
