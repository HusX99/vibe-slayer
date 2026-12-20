//! `vs-ffi`: Single-source-of-truth C ABI exposing `vs-vault` and `vs-crypto`
//! (backed by audited `ring` cryptographic primitives) to C/C++, Go (`cgo`),
//! desktop enclaves, mobile JNI, and native ELFs.
//!
//! Safety invariants at the FFI boundary:
//! - Every `extern "C"` entrypoint is wrapped in `catch_unwind` (never unwinds across C ABI).
//! - All raw pointer + length inputs are checked for null and `isize::MAX` bounds before forming slices.
//! - Input borrows always end BEFORE creating mutable output slices, safely supporting in-place / overlapping buffers.
//! - All secret key material and decrypted staging buffers are wrapped in `Zeroizing` and wiped before return.
//! - File unsealing opens inputs with `O_NOFOLLOW | O_NONBLOCK` + regular-file verification, validates the
//!   64-byte header commitment BEFORE creating any temp file, and persists atomically via a bounded sibling temp file
//!   (`0600` on Unix) with RAII cleanup on error.

#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, c_int, CStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use vs_crypto::{
    aead_open_detached, aead_open_in_place, hkdf_sha256_32, random_bytes, sha256, AeadAlg,
    SecretKey32, Sha256Stream,
};
use vs_vault::{
    seal_vspk3_v2_stream, unseal_vspk2_bounded, unseal_vspk3_v1, unseal_vspk3_v2_stream,
    verify_vspk3_v2_header_commitment, VSPK3_V2_PREFIX_LEN,
};
use zeroize::Zeroizing;

pub const VS_ERR_AUTH: c_int = -1;
pub const VS_ERR_AUTH_I64: i64 = -1;
pub const VS_ALG_AES256_GCM: c_int = 0;
pub const VS_ALG_CHACHA20_POLY1305: c_int = 1;

const MAX_IOVEC_PARTS: usize = 65536;
/// Upper bound on single-call in-memory AEAD open to prevent accidental OOM from bogus sizes.
const MAX_FFI_BUF_LEN: usize = 512 * 1024 * 1024;

pub type VsReadCb = extern "C" fn(ctx: usize, buf: *mut u8, len: usize) -> i64;
pub type VsWriteCb = extern "C" fn(ctx: usize, buf: *const u8, len: usize) -> i64;

fn parse_alg(alg: c_int) -> Option<AeadAlg> {
    match alg {
        VS_ALG_AES256_GCM => Some(AeadAlg::Aes256Gcm),
        VS_ALG_CHACHA20_POLY1305 => Some(AeadAlg::ChaCha20Poly1305),
        _ => None,
    }
}

/// # Safety
/// Caller must ensure `ptr` is valid for reading `len` bytes when `len > 0`.
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: Non-null and `len <= isize::MAX`; caller guarantees validity for `len` bytes.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Copy `src` into a potentially uninitialized C output buffer without forming `&mut [u8]`.
///
/// # Safety
/// Caller must ensure `dst` is valid for writing `src.len()` bytes when `!src.is_empty()`
/// and does not overlap `src` (satisfied because `src` is a separate Rust staging buffer).
unsafe fn write_bytes_to_raw(dst: *mut u8, src: &[u8]) -> bool {
    if src.is_empty() {
        return true;
    }
    if dst.is_null() || src.len() > isize::MAX as usize {
        return false;
    }
    // SAFETY: `src` is an initialized Rust buffer disjoint from caller memory `dst`;
    // `ptr::copy_nonoverlapping` safely initializes potentially uninitialized C buffers.
    unsafe { ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    true
}

/// # Safety
/// Caller must ensure `ptr` points to a valid NUL-terminated C string.
unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null NUL-terminated C string per FFI contract.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

/// # Safety
/// Caller must ensure `ptr` points to `len` readable UTF-8 bytes when `len > 0`.
unsafe fn bytes_to_str<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    let s = unsafe { slice_from_raw(ptr, len) }?;
    std::str::from_utf8(s).ok()
}

/// Convert a C file-path string to `&Path`, preserving arbitrary non-UTF-8 byte paths on Unix.
///
/// # Safety
/// Caller must ensure `ptr` points to a valid NUL-terminated C string.
unsafe fn cstr_to_path<'a>(ptr: *const c_char) -> Option<&'a Path> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null NUL-terminated C string per FFI contract.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    #[cfg(unix)]
    {
        Some(Path::new(std::ffi::OsStr::from_bytes(cstr.to_bytes())))
    }
    #[cfg(not(unix))]
    {
        cstr.to_str().ok().map(Path::new)
    }
}

/// # Safety
/// Caller must ensure `ptr` points to 32 readable bytes.
unsafe fn key_from_raw(ptr: *const u8) -> Option<SecretKey32> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null 32-byte key buffer per FFI contract.
    let s = unsafe { slice::from_raw_parts(ptr, 32) };
    SecretKey32::from_slice(s).ok()
}

/// Open a regular file without following symlinks and without blocking on FIFOs/devices.
fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input path is not a regular file",
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let sm = fs::symlink_metadata(path)?;
        if sm.file_type().is_symlink() || !sm.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input path is not a regular file",
            ));
        }
        let file = File::open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input path is not a regular file",
            ));
        }
        Ok(file)
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn persist(mut self, target: &Path) -> io::Result<()> {
        if let Some(ref p) = self.path {
            fs::rename(p, target)?;
            self.path = None;
        }
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn validate_output_file_path(out_path: &Path) -> io::Result<()> {
    let raw = out_path.as_os_str();
    if raw.is_empty() || out_path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid output file path",
        ));
    }
    #[cfg(unix)]
    if raw.as_bytes().ends_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output path must not end with path separator",
        ));
    }
    #[cfg(not(unix))]
    if let Some(s) = raw.to_str() {
        if s.ends_with('/') || s.ends_with('\\') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output path must not end with path separator",
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output path is a directory",
            ));
        }
    }
    Ok(())
}

fn create_unique_sibling_temp(out_path: &Path) -> io::Result<(TempFileGuard, File)> {
    validate_output_file_path(out_path)?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    for _ in 0..16 {
        let rand8 = random_bytes::<8>().map_err(|_| io::Error::other("rng failed"))?;
        // Bounded <= 34-byte filename avoids ENAMETOOLONG on valid 221..255-byte output names.
        let candidate = parent.join(format!(".vs.{pid}.{}.vstmp", hex::encode(rand8)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        // shortcut: Windows share_mode(0) prevents concurrent local reads while open without pulling in windows-sys; upgrade to a restricted user-only DACL if multi-user shared output directories are ever supported on Windows.
        #[cfg(windows)]
        opts.share_mode(0);
        match opts.open(&candidate) {
            Ok(f) => return Ok((TempFileGuard::new(candidate), f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "unable to allocate unique temp file",
    ))
}

struct CallbackReader {
    cb: VsReadCb,
    ctx: usize,
}

impl Read for CallbackReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = (self.cb)(self.ctx, buf.as_mut_ptr(), buf.len());
        if n < 0 {
            return Err(io::Error::other("read callback error"));
        }
        let Ok(n_usize) = usize::try_from(n) else {
            return Err(io::Error::other("read callback length overflow"));
        };
        if n_usize > buf.len() {
            return Err(io::Error::other("read callback exceeded buffer length"));
        }
        Ok(n_usize)
    }
}

struct CallbackWriter {
    cb: VsWriteCb,
    ctx: usize,
}

impl Write for CallbackWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = (self.cb)(self.ctx, buf.as_ptr(), buf.len());
        if n < 0 {
            return Err(io::Error::other("write callback error"));
        }
        let Ok(n_usize) = usize::try_from(n) else {
            return Err(io::Error::other("write callback length overflow"));
        };
        if n_usize == 0 || n_usize > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write callback wrote zero or invalid byte count",
            ));
        }
        Ok(n_usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn copy_plaintext_to_out(plain: Zeroizing<Vec<u8>>, plain_out: *mut u8, plain_cap: usize) -> c_int {
    if plain.len() > plain_cap || plain.len() > c_int::MAX as usize {
        return VS_ERR_AUTH;
    }
    // SAFETY: `plain.len() <= plain_cap`; null and `isize::MAX` verified by `write_bytes_to_raw`.
    if !unsafe { write_bytes_to_raw(plain_out, &plain) } {
        return VS_ERR_AUTH;
    }
    plain.len() as c_int
}

/// Disable core dumps and non-root ptrace attachment (`PR_SET_DUMPABLE=0`) on Linux.
#[no_mangle]
pub extern "C" fn vs_harden_process() -> c_int {
    catch_unwind(|| {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: Calls variadic `libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` with exact C ABI.
            unsafe {
                libc::prctl(
                    libc::PR_SET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    })
    .unwrap_or(VS_ERR_AUTH)
}

/// Legacy VSPK2 buffer unseal without asset_id pinning.
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk2(
    master_key32: *const u8,
    expected_domain: *const c_char,
    expected_context: *const c_char,
    vspk_bytes: *const u8,
    vspk_len: usize,
    plain_out: *mut u8,
    plain_cap: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let plain = {
            // SAFETY: Validated non-null / bounds inside helpers; all borrows end before writing `plain_out`.
            let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
                return VS_ERR_AUTH;
            };
            let (Some(domain), Some(context)) = (unsafe { cstr_to_str(expected_domain) }, unsafe {
                cstr_to_str(expected_context)
            }) else {
                return VS_ERR_AUTH;
            };
            let Some(blob) = (unsafe { slice_from_raw(vspk_bytes, vspk_len) }) else {
                return VS_ERR_AUTH;
            };
            match unseal_vspk2_bounded(
                &key,
                domain,
                None,
                context,
                blob,
                plain_cap.min(c_int::MAX as usize),
            ) {
                Ok(p) => Zeroizing::new(p),
                Err(_) => return VS_ERR_AUTH,
            }
        };
        copy_plaintext_to_out(plain, plain_out, plain_cap)
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Legacy VSPK2 buffer unseal with explicit `expected_asset_id` binding.
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk2_for_asset(
    master_key32: *const u8,
    expected_domain: *const c_char,
    expected_asset_id: *const c_char,
    expected_context: *const c_char,
    vspk_bytes: *const u8,
    vspk_len: usize,
    plain_out: *mut u8,
    plain_cap: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let plain = {
            // SAFETY: Validated non-null / bounds inside helpers; all borrows end before writing `plain_out`.
            let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
                return VS_ERR_AUTH;
            };
            let (Some(domain), Some(asset_id), Some(context)) = (
                unsafe { cstr_to_str(expected_domain) },
                unsafe { cstr_to_str(expected_asset_id) },
                unsafe { cstr_to_str(expected_context) },
            ) else {
                return VS_ERR_AUTH;
            };
            let Some(blob) = (unsafe { slice_from_raw(vspk_bytes, vspk_len) }) else {
                return VS_ERR_AUTH;
            };
            match unseal_vspk2_bounded(
                &key,
                domain,
                Some(asset_id),
                context,
                blob,
                plain_cap.min(c_int::MAX as usize),
            ) {
                Ok(p) => Zeroizing::new(p),
                Err(_) => return VS_ERR_AUTH,
            }
        };
        copy_plaintext_to_out(plain, plain_out, plain_cap)
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Legacy VSPK3 v1 buffer unseal with unified opaque `VS_ERR_AUTH` on any failure.
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3(
    master_key32: *const u8,
    expected_domain: *const c_char,
    asset_id: *const c_char,
    expected_context: *const c_char,
    vspk_bytes: *const u8,
    vspk_len: usize,
    plain_out: *mut u8,
    plain_cap: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let plain = {
            // SAFETY: Validated non-null / bounds inside helpers; all borrows end before writing `plain_out`.
            let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
                return VS_ERR_AUTH;
            };
            let (Some(domain), Some(aid), Some(context)) = (
                unsafe { cstr_to_str(expected_domain) },
                unsafe { cstr_to_str(asset_id) },
                unsafe { cstr_to_str(expected_context) },
            ) else {
                return VS_ERR_AUTH;
            };
            let Some(blob) = (unsafe { slice_from_raw(vspk_bytes, vspk_len) }) else {
                return VS_ERR_AUTH;
            };
            match unseal_vspk3_v1(&key, domain, aid, context, blob) {
                Ok(p) => Zeroizing::new(p),
                Err(_) => return VS_ERR_AUTH,
            }
        };
        copy_plaintext_to_out(plain, plain_out, plain_cap)
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Length-bearing metadata variant of `vs_unseal_vspk3` (supports arbitrary UTF-8 including embedded NULs).
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3_bytes(
    master_key32: *const u8,
    expected_domain: *const u8,
    expected_domain_len: usize,
    asset_id: *const u8,
    asset_id_len: usize,
    expected_context: *const u8,
    expected_context_len: usize,
    vspk_bytes: *const u8,
    vspk_len: usize,
    plain_out: *mut u8,
    plain_cap: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let plain = {
            let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
                return VS_ERR_AUTH;
            };
            let (Some(domain), Some(aid), Some(context)) = (
                unsafe { bytes_to_str(expected_domain, expected_domain_len) },
                unsafe { bytes_to_str(asset_id, asset_id_len) },
                unsafe { bytes_to_str(expected_context, expected_context_len) },
            ) else {
                return VS_ERR_AUTH;
            };
            let Some(blob) = (unsafe { slice_from_raw(vspk_bytes, vspk_len) }) else {
                return VS_ERR_AUTH;
            };
            match unseal_vspk3_v1(&key, domain, aid, context, blob) {
                Ok(p) => Zeroizing::new(p),
                Err(_) => return VS_ERR_AUTH,
            }
        };
        copy_plaintext_to_out(plain, plain_out, plain_cap)
    }))
    .unwrap_or(VS_ERR_AUTH)
}

fn unseal_file_inner(
    key: &SecretKey32,
    alg: AeadAlg,
    domain: &str,
    asset_id: &str,
    context: &str,
    in_path: &Path,
    out_path: &Path,
) -> Result<i64, ()> {
    if in_path.as_os_str().is_empty() {
        return Err(());
    }
    validate_output_file_path(out_path).map_err(|_| ())?;

    let mut input = open_regular_file_nofollow(in_path).map_err(|_| ())?;
    let mut prefix = [0u8; VSPK3_V2_PREFIX_LEN];
    input.read_exact(&mut prefix).map_err(|_| ())?;
    verify_vspk3_v2_header_commitment(key, alg, domain, asset_id, context, &prefix)
        .map_err(|_| ())?;
    input.rewind().map_err(|_| ())?;

    let (tmp_guard, out_file) = create_unique_sibling_temp(out_path).map_err(|_| ())?;
    let mut writer = BufWriter::new(out_file);
    let plain_bytes = unseal_vspk3_v2_stream(
        key,
        alg,
        domain,
        asset_id,
        context,
        BufReader::new(input),
        &mut writer,
    )
    .map_err(|_| ())?;
    writer.flush().map_err(|_| ())?;
    let inner = writer.into_inner().map_err(|_| ())?;
    inner.sync_all().map_err(|_| ())?;
    drop(inner);

    let ret = i64::try_from(plain_bytes).map_err(|_| ())?;
    tmp_guard.persist(out_path).map_err(|_| ())?;
    Ok(ret)
}

fn seal_file_inner(
    key: &SecretKey32,
    alg: AeadAlg,
    domain: &str,
    asset_id: &str,
    context: &str,
    in_path: &Path,
    out_path: &Path,
) -> Result<i64, ()> {
    if in_path.as_os_str().is_empty() {
        return Err(());
    }
    validate_output_file_path(out_path).map_err(|_| ())?;

    let input = open_regular_file_nofollow(in_path).map_err(|_| ())?;
    let (tmp_guard, out_file) = create_unique_sibling_temp(out_path).map_err(|_| ())?;
    let mut writer = BufWriter::new(out_file);
    let written = seal_vspk3_v2_stream(
        key,
        alg,
        domain,
        asset_id,
        context,
        BufReader::new(input),
        &mut writer,
    )
    .map_err(|_| ())?;
    writer.flush().map_err(|_| ())?;
    let inner = writer.into_inner().map_err(|_| ())?;
    inner.sync_all().map_err(|_| ())?;
    drop(inner);

    let ret = i64::try_from(written).map_err(|_| ())?;
    tmp_guard.persist(out_path).map_err(|_| ())?;
    Ok(ret)
}

/// Shared raw-pointer dispatcher for VSPK3 v2 file unseal (must be invoked inside `catch_unwind`).
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
unsafe fn unseal_vspk3_v2_file_ffi(
    master_key32: *const u8,
    alg: c_int,
    expected_domain: *const c_char,
    asset_id: *const c_char,
    expected_context: *const c_char,
    in_path: *const c_char,
    out_path: *const c_char,
) -> i64 {
    let Some(alg) = parse_alg(alg) else {
        return VS_ERR_AUTH_I64;
    };
    // SAFETY: Validated non-null / bounds inside helpers.
    let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
        return VS_ERR_AUTH_I64;
    };
    let (Some(domain), Some(aid), Some(context), Some(in_p), Some(out_p)) = (
        unsafe { cstr_to_str(expected_domain) },
        unsafe { cstr_to_str(asset_id) },
        unsafe { cstr_to_str(expected_context) },
        unsafe { cstr_to_path(in_path) },
        unsafe { cstr_to_path(out_path) },
    ) else {
        return VS_ERR_AUTH_I64;
    };
    unseal_file_inner(&key, alg, domain, aid, context, in_p, out_p).unwrap_or(VS_ERR_AUTH_I64)
}

/// 64-bit streaming VSPK3 v2 ChaCha20-Poly1305 file unseal (backward-compatible C99 ABI).
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3_v2_chacha20_file(
    master_key32: *const u8,
    expected_domain: *const c_char,
    asset_id: *const c_char,
    expected_context: *const c_char,
    in_path: *const c_char,
    out_path: *const c_char,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Validated inside `unseal_vspk3_v2_file_ffi`.
        unsafe {
            unseal_vspk3_v2_file_ffi(
                master_key32,
                VS_ALG_CHACHA20_POLY1305,
                expected_domain,
                asset_id,
                expected_context,
                in_path,
                out_path,
            )
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// 64-bit streaming VSPK3 v2 file unseal supporting both AES-256-GCM (`0`) and ChaCha20-Poly1305 (`1`).
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3_v2_file(
    master_key32: *const u8,
    alg: c_int,
    expected_domain: *const c_char,
    asset_id: *const c_char,
    expected_context: *const c_char,
    in_path: *const c_char,
    out_path: *const c_char,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Validated inside `unseal_vspk3_v2_file_ffi`.
        unsafe {
            unseal_vspk3_v2_file_ffi(
                master_key32,
                alg,
                expected_domain,
                asset_id,
                expected_context,
                in_path,
                out_path,
            )
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// 64-bit streaming VSPK3 v2 file seal supporting both AES-256-GCM (`0`) and ChaCha20-Poly1305 (`1`).
///
/// # Safety
/// Pointers must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_seal_vspk3_v2_file(
    master_key32: *const u8,
    alg: c_int,
    domain: *const c_char,
    asset_id: *const c_char,
    context: *const c_char,
    in_path: *const c_char,
    out_path: *const c_char,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(alg) = parse_alg(alg) else {
            return VS_ERR_AUTH_I64;
        };
        // SAFETY: Validated non-null / bounds inside helpers.
        let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
            return VS_ERR_AUTH_I64;
        };
        let (Some(dom), Some(aid), Some(ctx), Some(in_p), Some(out_p)) = (
            unsafe { cstr_to_str(domain) },
            unsafe { cstr_to_str(asset_id) },
            unsafe { cstr_to_str(context) },
            unsafe { cstr_to_path(in_path) },
            unsafe { cstr_to_path(out_path) },
        ) else {
            return VS_ERR_AUTH_I64;
        };
        seal_file_inner(&key, alg, dom, aid, ctx, in_p, out_p).unwrap_or(VS_ERR_AUTH_I64)
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// 64-bit streaming VSPK3 v2 callback seal (`io.Reader` / `io.Writer` bridge for Go & C).
///
/// # Safety
/// Pointers and callbacks must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_seal_vspk3_v2_stream_cb(
    master_key32: *const u8,
    alg: c_int,
    domain: *const c_char,
    asset_id: *const c_char,
    context: *const c_char,
    read_fn: Option<VsReadCb>,
    read_ctx: usize,
    write_fn: Option<VsWriteCb>,
    write_ctx: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(alg), Some(rf), Some(wf)) = (parse_alg(alg), read_fn, write_fn) else {
            return VS_ERR_AUTH_I64;
        };
        // SAFETY: Validated non-null / bounds inside helpers.
        let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
            return VS_ERR_AUTH_I64;
        };
        let (Some(dom), Some(aid), Some(ctx)) = (
            unsafe { cstr_to_str(domain) },
            unsafe { cstr_to_str(asset_id) },
            unsafe { cstr_to_str(context) },
        ) else {
            return VS_ERR_AUTH_I64;
        };
        let reader = CallbackReader {
            cb: rf,
            ctx: read_ctx,
        };
        let writer = CallbackWriter {
            cb: wf,
            ctx: write_ctx,
        };
        match seal_vspk3_v2_stream(&key, alg, dom, aid, ctx, reader, writer) {
            Ok(written) => i64::try_from(written).unwrap_or(VS_ERR_AUTH_I64),
            Err(_) => VS_ERR_AUTH_I64,
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// 64-bit streaming VSPK3 v2 callback unseal (`io.Reader` / `io.Writer` bridge for Go & C).
/// Note: authenticated 64 KiB prefix chunks are emitted incrementally to `write_fn`; callers must
/// discard or truncate partial output if this function returns `VS_ERR_AUTH`.
///
/// # Safety
/// Pointers and callbacks must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3_v2_stream_cb(
    master_key32: *const u8,
    alg: c_int,
    expected_domain: *const c_char,
    asset_id: *const c_char,
    expected_context: *const c_char,
    read_fn: Option<VsReadCb>,
    read_ctx: usize,
    write_fn: Option<VsWriteCb>,
    write_ctx: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(alg), Some(rf), Some(wf)) = (parse_alg(alg), read_fn, write_fn) else {
            return VS_ERR_AUTH_I64;
        };
        // SAFETY: Validated non-null / bounds inside helpers.
        let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
            return VS_ERR_AUTH_I64;
        };
        let (Some(dom), Some(aid), Some(ctx)) = (
            unsafe { cstr_to_str(expected_domain) },
            unsafe { cstr_to_str(asset_id) },
            unsafe { cstr_to_str(expected_context) },
        ) else {
            return VS_ERR_AUTH_I64;
        };
        let reader = CallbackReader {
            cb: rf,
            ctx: read_ctx,
        };
        let writer = CallbackWriter {
            cb: wf,
            ctx: write_ctx,
        };
        match unseal_vspk3_v2_stream(&key, alg, dom, aid, ctx, reader, writer) {
            Ok(plain_bytes) => i64::try_from(plain_bytes).unwrap_or(VS_ERR_AUTH_I64),
            Err(_) => VS_ERR_AUTH_I64,
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// Length-bearing metadata variant of `vs_seal_vspk3_v2_stream_cb` (supports arbitrary UTF-8 including embedded NULs).
///
/// # Safety
/// Pointers and callbacks must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_seal_vspk3_v2_stream_cb_bytes(
    master_key32: *const u8,
    alg: c_int,
    domain: *const u8,
    domain_len: usize,
    asset_id: *const u8,
    asset_id_len: usize,
    context: *const u8,
    context_len: usize,
    read_fn: Option<VsReadCb>,
    read_ctx: usize,
    write_fn: Option<VsWriteCb>,
    write_ctx: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(alg), Some(rf), Some(wf)) = (parse_alg(alg), read_fn, write_fn) else {
            return VS_ERR_AUTH_I64;
        };
        let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
            return VS_ERR_AUTH_I64;
        };
        let (Some(dom), Some(aid), Some(ctx)) = (
            unsafe { bytes_to_str(domain, domain_len) },
            unsafe { bytes_to_str(asset_id, asset_id_len) },
            unsafe { bytes_to_str(context, context_len) },
        ) else {
            return VS_ERR_AUTH_I64;
        };
        let reader = CallbackReader {
            cb: rf,
            ctx: read_ctx,
        };
        let writer = CallbackWriter {
            cb: wf,
            ctx: write_ctx,
        };
        match seal_vspk3_v2_stream(&key, alg, dom, aid, ctx, reader, writer) {
            Ok(written) => i64::try_from(written).unwrap_or(VS_ERR_AUTH_I64),
            Err(_) => VS_ERR_AUTH_I64,
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// Length-bearing metadata variant of `vs_unseal_vspk3_v2_stream_cb` (supports arbitrary UTF-8 including embedded NULs).
///
/// # Safety
/// Pointers and callbacks must follow the C ABI contract in `vibeslayer.h`.
#[no_mangle]
pub unsafe extern "C" fn vs_unseal_vspk3_v2_stream_cb_bytes(
    master_key32: *const u8,
    alg: c_int,
    expected_domain: *const u8,
    expected_domain_len: usize,
    asset_id: *const u8,
    asset_id_len: usize,
    expected_context: *const u8,
    expected_context_len: usize,
    read_fn: Option<VsReadCb>,
    read_ctx: usize,
    write_fn: Option<VsWriteCb>,
    write_ctx: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(alg), Some(rf), Some(wf)) = (parse_alg(alg), read_fn, write_fn) else {
            return VS_ERR_AUTH_I64;
        };
        let Some(key) = (unsafe { key_from_raw(master_key32) }) else {
            return VS_ERR_AUTH_I64;
        };
        let (Some(dom), Some(aid), Some(ctx)) = (
            unsafe { bytes_to_str(expected_domain, expected_domain_len) },
            unsafe { bytes_to_str(asset_id, asset_id_len) },
            unsafe { bytes_to_str(expected_context, expected_context_len) },
        ) else {
            return VS_ERR_AUTH_I64;
        };
        let reader = CallbackReader {
            cb: rf,
            ctx: read_ctx,
        };
        let writer = CallbackWriter {
            cb: wf,
            ctx: write_ctx,
        };
        match unseal_vspk3_v2_stream(&key, alg, dom, aid, ctx, reader, writer) {
            Ok(plain_bytes) => i64::try_from(plain_bytes).unwrap_or(VS_ERR_AUTH_I64),
            Err(_) => VS_ERR_AUTH_I64,
        }
    }))
    .unwrap_or(VS_ERR_AUTH_I64)
}

/// Audited `ring` SHA-256 digest (`0` on success, `-1` on invalid arguments). Safely supports in-place `data == out32`.
///
/// # Safety
/// `data` must be readable for `len` bytes when `len > 0`; `out32` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn vs_sha256(data: *const u8, len: usize, out32: *mut u8) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out32.is_null() {
            return VS_ERR_AUTH;
        }
        let digest = {
            // SAFETY: Input borrow ends before forming mutable output slice (supports aliasing/in-place).
            let Some(input) = (unsafe { slice_from_raw(data, len) }) else {
                return VS_ERR_AUTH;
            };
            sha256(input)
        };
        // SAFETY: Non-null 32-byte writable output buffer; no input borrows remain alive.
        if !unsafe { write_bytes_to_raw(out32, &digest) } {
            return VS_ERR_AUTH;
        }
        0
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Audited `ring` multi-segment SHA-256 digest (e.g. ELF64 `PT_LOAD` `PF_X` runtime hashing).
/// Safely supports unaligned `ptrs`/`lens` arrays and overlapping `out32`.
///
/// # Safety
/// `ptrs` and `lens` must contain `count` valid entries; `out32` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn vs_sha256_iovec(
    ptrs: *const *const u8,
    lens: *const usize,
    count: usize,
    out32: *mut u8,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if count > MAX_IOVEC_PARTS || out32.is_null() {
            return VS_ERR_AUTH;
        }
        let digest = if count == 0 {
            sha256(&[])
        } else {
            if ptrs.is_null() || lens.is_null() {
                return VS_ERR_AUTH;
            }
            let mut hasher = Sha256Stream::new();
            for i in 0..count {
                // SAFETY: `i < count <= MAX_IOVEC_PARTS`; `read_unaligned` avoids alignment UB on packed C structs.
                let p = unsafe { ptr::read_unaligned(ptrs.add(i)) };
                let l = unsafe { ptr::read_unaligned(lens.add(i)) };
                // SAFETY: Validated non-null / bounds inside helper; borrow ends immediately after `update`.
                let Some(seg) = (unsafe { slice_from_raw(p, l) }) else {
                    return VS_ERR_AUTH;
                };
                hasher.update(seg);
            }
            hasher.finish()
        };
        // SAFETY: Non-null 32-byte writable output buffer; no input borrows remain alive.
        if !unsafe { write_bytes_to_raw(out32, &digest) } {
            return VS_ERR_AUTH;
        }
        0
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Audited `ring` HKDF-SHA256 deriving a 32-byte key (`0` on success, `-1` on error). Safely supports overlapping `out32`.
///
/// # Safety
/// Input slices must be valid for their given lengths; `out32` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn vs_hkdf_sha256_32(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out32: *mut u8,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out32.is_null() {
            return VS_ERR_AUTH;
        }
        let derived = {
            // SAFETY: Input borrows end before writing output buffer (supports in-place key ratcheting).
            let (Some(ikm_s), Some(salt_s), Some(info_s)) = (
                unsafe { slice_from_raw(ikm, ikm_len) },
                unsafe { slice_from_raw(salt, salt_len) },
                unsafe { slice_from_raw(info, info_len) },
            ) else {
                return VS_ERR_AUTH;
            };
            match hkdf_sha256_32(ikm_s, salt_s, info_s) {
                Ok(d) => d,
                Err(_) => return VS_ERR_AUTH,
            }
        };
        // SAFETY: Non-null 32-byte writable output buffer; no input borrows remain alive.
        if !unsafe { write_bytes_to_raw(out32, derived.as_bytes()) } {
            return VS_ERR_AUTH;
        }
        0
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Audited `ring` RFC 8439 ChaCha20-Poly1305 detached AEAD open (`0` on success, `-1` on auth/arg error).
/// Safely supports in-place `ct == plain_out` without leaking unauthenticated plaintext on failure.
///
/// # Safety
/// Pointers must be valid for their declared lengths; `plain_out` must be writable for `ct_len` bytes when `ct_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn vs_chacha20_poly1305_open(
    key32: *const u8,
    nonce12: *const u8,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag16: *const u8,
    plain_out: *mut u8,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if ct_len > MAX_FFI_BUF_LEN || aad_len > MAX_FFI_BUF_LEN {
            return VS_ERR_AUTH;
        }
        if ct_len > 0 && plain_out.is_null() {
            return VS_ERR_AUTH;
        }
        let plain = {
            // SAFETY: Input borrows end before writing output buffer.
            let (Some(key_s), Some(nonce_s), Some(aad_s), Some(ct_s), Some(tag_s)) = (
                unsafe { slice_from_raw(key32, 32) },
                unsafe { slice_from_raw(nonce12, 12) },
                unsafe { slice_from_raw(aad, aad_len) },
                unsafe { slice_from_raw(ct, ct_len) },
                unsafe { slice_from_raw(tag16, 16) },
            ) else {
                return VS_ERR_AUTH;
            };
            let mut key_arr = Zeroizing::new([0u8; 32]);
            key_arr.copy_from_slice(key_s);
            let mut nonce_arr = [0u8; 12];
            nonce_arr.copy_from_slice(nonce_s);
            let mut tag_arr = [0u8; 16];
            tag_arr.copy_from_slice(tag_s);

            match aead_open_detached(
                AeadAlg::ChaCha20Poly1305,
                &key_arr,
                &nonce_arr,
                aad_s,
                ct_s,
                &tag_arr,
            ) {
                Ok(p) => Zeroizing::new(p),
                Err(_) => return VS_ERR_AUTH,
            }
        };
        if plain.len() != ct_len {
            return VS_ERR_AUTH;
        }
        // SAFETY: Non-null when `ct_len > 0` and `ct_len <= MAX_FFI_BUF_LEN <= isize::MAX`; no input borrows live.
        if !unsafe { write_bytes_to_raw(plain_out, &plain) } {
            return VS_ERR_AUTH;
        }
        0
    }))
    .unwrap_or(VS_ERR_AUTH)
}

/// Zero-allocation in-place RFC 8439 ChaCha20-Poly1305 AEAD open over an already-locked buffer
/// containing `ciphertext (ct_len bytes) || tag (16 bytes)`.
/// On success, the first `ct_len` bytes contain plaintext and the trailing 16 tag bytes are zeroized.
/// On authentication failure, all `ct_len + 16` bytes are zeroized and `VS_ERR_AUTH` is returned.
///
/// # Safety
/// - `key32` and `nonce12` must point to 32 and 12 readable bytes respectively.
/// - `aad` must point to `aad_len` readable bytes (or be null when `aad_len == 0`) and MUST NOT overlap `in_out_ct_and_tag`.
/// - `in_out_ct_and_tag` must point to `ct_len + 16` initialized readable/writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vs_chacha20_poly1305_open_in_place(
    key32: *const u8,
    nonce12: *const u8,
    aad: *const u8,
    aad_len: usize,
    in_out_ct_and_tag: *mut u8,
    ct_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(total_len) = ct_len.checked_add(16) else {
            return VS_ERR_AUTH;
        };
        if total_len > MAX_FFI_BUF_LEN || aad_len > MAX_FFI_BUF_LEN || in_out_ct_and_tag.is_null() {
            return VS_ERR_AUTH;
        }
        // Reject aliasing between `aad` and `in_out_ct_and_tag` before creating `&mut [u8]`.
        if aad_len > 0 {
            if aad.is_null() {
                return VS_ERR_AUTH;
            }
            let a_start = aad as usize;
            let b_start = in_out_ct_and_tag as usize;
            let Some(a_end) = a_start.checked_add(aad_len) else {
                return VS_ERR_AUTH;
            };
            let Some(b_end) = b_start.checked_add(total_len) else {
                return VS_ERR_AUTH;
            };
            if a_start < b_end && b_start < a_end {
                return VS_ERR_AUTH;
            }
        }
        let (key_arr, nonce_arr) = {
            // SAFETY: Input borrows end before forming mutable slice for `in_out_ct_and_tag`.
            let (Some(key_s), Some(nonce_s)) = (unsafe { slice_from_raw(key32, 32) }, unsafe {
                slice_from_raw(nonce12, 12)
            }) else {
                return VS_ERR_AUTH;
            };
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(key_s);
            let mut n = [0u8; 12];
            n.copy_from_slice(nonce_s);
            (k, n)
        };
        // SAFETY: `aad` verified non-overlapping with `in_out_ct_and_tag`; both lengths <= MAX_FFI_BUF_LEN <= isize::MAX.
        let Some(aad_s) = (unsafe { slice_from_raw(aad, aad_len) }) else {
            return VS_ERR_AUTH;
        };
        // SAFETY: Caller passes `ct_len + 16` initialized bytes; verified non-null and non-overlapping with `aad`.
        let buf = unsafe { slice::from_raw_parts_mut(in_out_ct_and_tag, total_len) };
        match aead_open_in_place(AeadAlg::ChaCha20Poly1305, &key_arr, &nonce_arr, aad_s, buf) {
            Ok(n) if n == ct_len => 0,
            _ => VS_ERR_AUTH,
        }
    }))
    .unwrap_or(VS_ERR_AUTH)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use vs_vault::{pack_vspk2, seal_vspk3_v1};

    fn make_private_temp_dir(prefix: &str) -> PathBuf {
        for _ in 0..16 {
            let r = random_bytes::<8>().unwrap();
            let dir = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                hex::encode(r)
            ));
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if fs::DirBuilder::new().mode(0o700).create(&dir).is_ok() {
                    return dir;
                }
            }
            #[cfg(not(unix))]
            {
                if fs::create_dir(&dir).is_ok() {
                    return dir;
                }
            }
        }
        panic!("failed to create unique private temp dir");
    }

    #[test]
    fn ffi_vspk2_vspk3_and_v2_file_roundtrip_and_tamper() {
        let mk = SecretKey32::from_bytes([0x33u8; 32]);
        let dom = CString::new("ffi-dom").unwrap();
        let aid = CString::new("asset-1").unwrap();
        let ctx = CString::new("prod").unwrap();
        let msg = b"SINGLE_SOURCE_OF_TRUTH_RING_FFI_OK";

        // 1. VSPK2
        let v2 = pack_vspk2(&mk, "ffi-dom", "asset-1", "prod", msg).unwrap();
        let mut out = [0u8; 128];
        let n2 = unsafe {
            vs_unseal_vspk2_for_asset(
                mk.as_bytes().as_ptr(),
                dom.as_ptr(),
                aid.as_ptr(),
                ctx.as_ptr(),
                v2.as_ptr(),
                v2.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(n2 as usize, msg.len());
        assert_eq!(&out[..msg.len()], msg);

        // 2. VSPK3 v1
        let v3 = seal_vspk3_v1(&mk, "ffi-dom", "asset-1", "prod", msg).unwrap();
        out.fill(0);
        let n3 = unsafe {
            vs_unseal_vspk3(
                mk.as_bytes().as_ptr(),
                dom.as_ptr(),
                aid.as_ptr(),
                ctx.as_ptr(),
                v3.as_ptr(),
                v3.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(n3 as usize, msg.len());
        assert_eq!(&out[..msg.len()], msg);

        // Null pointer safety
        assert_eq!(
            unsafe {
                vs_unseal_vspk3(
                    ptr::null(),
                    dom.as_ptr(),
                    aid.as_ptr(),
                    ctx.as_ptr(),
                    v3.as_ptr(),
                    v3.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            },
            VS_ERR_AUTH
        );

        // 3. VSPK3 v2 file seal & unseal (both AES-GCM and ChaCha20-Poly1305)
        let dir = make_private_temp_dir("vs_ffi_test");
        let in_f = dir.join("plain.bin");
        let big: Vec<u8> = (0..150_000usize)
            .map(|i| ((i * 29 + 7) & 0xff) as u8)
            .collect();
        fs::write(&in_f, &big).unwrap();

        for alg in [VS_ALG_AES256_GCM, VS_ALG_CHACHA20_POLY1305] {
            let sealed_f = dir.join(format!("sealed_{alg}.vsp3"));
            let restored_f = dir.join(format!("restored_{alg}.bin"));
            let c_in = CString::new(in_f.to_str().unwrap()).unwrap();
            let c_sealed = CString::new(sealed_f.to_str().unwrap()).unwrap();
            let c_rest = CString::new(restored_f.to_str().unwrap()).unwrap();

            let s_len = unsafe {
                vs_seal_vspk3_v2_file(
                    mk.as_bytes().as_ptr(),
                    alg,
                    dom.as_ptr(),
                    aid.as_ptr(),
                    ctx.as_ptr(),
                    c_in.as_ptr(),
                    c_sealed.as_ptr(),
                )
            };
            assert!(s_len > big.len() as i64);

            let u_len = unsafe {
                vs_unseal_vspk3_v2_file(
                    mk.as_bytes().as_ptr(),
                    alg,
                    dom.as_ptr(),
                    aid.as_ptr(),
                    ctx.as_ptr(),
                    c_sealed.as_ptr(),
                    c_rest.as_ptr(),
                )
            };
            assert_eq!(u_len, big.len() as i64);
            assert_eq!(fs::read(&restored_f).unwrap(), big);

            // 1-bit late tamper on final chunk must fail closed, preserve preexisting destination,
            // and unlink all `.vstmp` staging files.
            fs::write(&restored_f, b"PRESERVED_EXISTING").unwrap();
            let mut raw = fs::read(&sealed_f).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 0x01;
            fs::write(&sealed_f, &raw).unwrap();
            let bad = unsafe {
                vs_unseal_vspk3_v2_file(
                    mk.as_bytes().as_ptr(),
                    alg,
                    dom.as_ptr(),
                    aid.as_ptr(),
                    ctx.as_ptr(),
                    c_sealed.as_ptr(),
                    c_rest.as_ptr(),
                )
            };
            assert_eq!(bad, VS_ERR_AUTH_I64);
            assert_eq!(fs::read(&restored_f).unwrap(), b"PRESERVED_EXISTING");
            let leftover_tmps: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".vstmp"))
                .collect();
            assert!(
                leftover_tmps.is_empty(),
                "leftover staging files: {leftover_tmps:?}"
            );
        }

        // Symlink input must be rejected (O_NOFOLLOW)
        #[cfg(unix)]
        {
            let sym = dir.join("sym_in.bin");
            let sym_out = dir.join("sym_out.vsp3");
            std::os::unix::fs::symlink(&in_f, &sym).unwrap();
            let c_sym = CString::new(sym.to_str().unwrap()).unwrap();
            let c_out = CString::new(sym_out.to_str().unwrap()).unwrap();
            assert_eq!(
                unsafe {
                    vs_seal_vspk3_v2_file(
                        mk.as_bytes().as_ptr(),
                        VS_ALG_AES256_GCM,
                        dom.as_ptr(),
                        aid.as_ptr(),
                        ctx.as_ptr(),
                        c_sym.as_ptr(),
                        c_out.as_ptr(),
                    )
                },
                VS_ERR_AUTH_I64
            );
            assert!(!sym_out.exists());
        }

        // Long output filename must NOT fail with ENAMETOOLONG (respecting Windows MAX_PATH)
        let long_name = format!("{}.vsp3", "a".repeat(if cfg!(unix) { 235 } else { 140 }));
        let long_out = dir.join(long_name);
        let c_in = CString::new(in_f.to_str().unwrap()).unwrap();
        let c_long = CString::new(long_out.to_str().unwrap()).unwrap();
        assert!(
            unsafe {
                vs_seal_vspk3_v2_file(
                    mk.as_bytes().as_ptr(),
                    VS_ALG_AES256_GCM,
                    dom.as_ptr(),
                    aid.as_ptr(),
                    ctx.as_ptr(),
                    c_in.as_ptr(),
                    c_long.as_ptr(),
                )
            } > 0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffi_primitives_rfc8439_kat_in_place_and_iovec_sha256() {
        let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap();
        let nonce = hex::decode("070000004041424344454647").unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();
        let expected = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        // Overlapping in-place decryption using single derived mut ptr (Stacked Borrows sound)
        let mut buf = ct.clone();
        let buf_ptr = buf.as_mut_ptr();
        let rc = unsafe {
            vs_chacha20_poly1305_open(
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                buf_ptr as *const u8,
                buf.len(),
                tag.as_ptr(),
                buf_ptr,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(buf.as_slice(), expected.as_slice());

        // Overlapping in-place SHA-256 and HKDF ratcheting
        let mut inplace = [0x42u8; 32];
        let exp_sha = sha256(&inplace);
        let ip_ptr = inplace.as_mut_ptr();
        assert_eq!(unsafe { vs_sha256(ip_ptr as *const u8, 32, ip_ptr) }, 0);
        assert_eq!(inplace, exp_sha);

        let exp_hk = hkdf_sha256_32(&inplace, &inplace, b"ratchet").unwrap();
        let ip_ptr2 = inplace.as_mut_ptr();
        assert_eq!(
            unsafe {
                vs_hkdf_sha256_32(
                    ip_ptr2 as *const u8,
                    32,
                    ip_ptr2 as *const u8,
                    32,
                    b"ratchet".as_ptr(),
                    7,
                    ip_ptr2,
                )
            },
            0
        );
        assert_eq!(inplace, *exp_hk.as_bytes());

        // iovec SHA-256 equals single-buffer SHA-256
        let p1 = b"hello ";
        let p2 = b"vibe-slayer";
        let ptrs = [p1.as_ptr(), p2.as_ptr()];
        let lens = [p1.len(), p2.len()];
        let mut d_iov = [0u8; 32];
        let mut d_one = [0u8; 32];
        assert_eq!(
            unsafe { vs_sha256_iovec(ptrs.as_ptr(), lens.as_ptr(), 2, d_iov.as_mut_ptr()) },
            0
        );
        assert_eq!(
            unsafe { vs_sha256(b"hello vibe-slayer".as_ptr(), 17, d_one.as_mut_ptr()) },
            0
        );
        assert_eq!(d_iov, d_one);

        // Zero-allocation in-place ChaCha20-Poly1305 AEAD open (success, tamper zeroization, alias rejection)
        let mut combined = Vec::with_capacity(ct.len() + 16);
        combined.extend_from_slice(&ct);
        combined.extend_from_slice(&tag);
        let rc_ip = unsafe {
            vs_chacha20_poly1305_open_in_place(
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                combined.as_mut_ptr(),
                ct.len(),
            )
        };
        assert_eq!(rc_ip, 0);
        assert_eq!(&combined[..ct.len()], expected.as_slice());
        assert_eq!(&combined[ct.len()..], &[0u8; 16]);

        let mut tampered = Vec::with_capacity(ct.len() + 16);
        tampered.extend_from_slice(&ct);
        tampered.extend_from_slice(&tag);
        tampered[0] ^= 0x01;
        let rc_bad = unsafe {
            vs_chacha20_poly1305_open_in_place(
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                tampered.as_mut_ptr(),
                ct.len(),
            )
        };
        assert_eq!(rc_bad, VS_ERR_AUTH);
        assert!(tampered.iter().all(|&b| b == 0));

        // Aliasing aad with in_out_ct_and_tag must fail closed
        let mut alias_buf = Vec::with_capacity(ct.len() + 16);
        alias_buf.extend_from_slice(&ct);
        alias_buf.extend_from_slice(&tag);
        let rc_alias = unsafe {
            vs_chacha20_poly1305_open_in_place(
                key.as_ptr(),
                nonce.as_ptr(),
                alias_buf.as_ptr(),
                4,
                alias_buf.as_mut_ptr(),
                ct.len(),
            )
        };
        assert_eq!(rc_alias, VS_ERR_AUTH);
    }
}
