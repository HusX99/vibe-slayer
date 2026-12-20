//! Pure-Rust WebAssembly private key vault backed by audited constant-time RustCrypto `aes-gcm`.
//!
//! Security properties:
//! - Delegates AES-256-GCM to audited constant-time RustCrypto `aes-gcm` (bitsliced software AES, zero S-box tables).
//! - Zero calls to browser `window.crypto.subtle.decrypt` (defeats SubtleCrypto JS hooks).
//! - Zero JSON key strings (`asset_key_b64`) exposed to `JSON.parse` or JS heap.
//! - Constant-time tag verification, opt-in per-slot burn on authenticated decrypt (`burn != 0`),
//!   and unconditional full-vault zeroization via `vs_seal()`.
//! - Compiles to a compact standalone `wasm32-unknown-unknown` binary.

use core::ptr;
use std::alloc::{alloc as std_alloc, dealloc as std_dealloc, Layout};
use std::sync::Mutex;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce, Tag};
use zeroize::{Zeroize, Zeroizing};

#[inline]
fn ranges_overlap(a_ptr: *const u8, a_len: usize, b_ptr: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_start = a_ptr as usize;
    let b_start = b_ptr as usize;
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

#[inline]
fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
    out: &mut [u8],
) -> Result<usize, ()> {
    if ct_and_tag.len() < 16 {
        return Err(());
    }
    let ct_len = ct_and_tag.len() - 16;
    if out.len() < ct_len {
        return Err(());
    }
    let (ct, tag_bytes) = ct_and_tag.split_at(ct_len);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    let tag = Tag::from_slice(tag_bytes);
    let mut raw_staging = Vec::new();
    raw_staging.try_reserve_exact(ct_len).map_err(|_| ())?;
    raw_staging.extend_from_slice(ct);
    let mut staging = Zeroizing::new(raw_staging);
    cipher
        .decrypt_in_place_detached(nonce, aad, &mut staging, tag)
        .map_err(|_| ())?;
    out[..ct_len].copy_from_slice(&staging);
    Ok(ct_len)
}

// ============================================================================
// Private In-WASM Asset Key Vault (Keys NEVER cross into JavaScript!)
// ============================================================================

struct ZeroizeKey([u8; 32]);

impl Drop for ZeroizeKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct AssetSlot {
    key: ZeroizeKey,
    aad: Vec<u8>,
    burned: bool,
}

impl AssetSlot {
    fn wipe(&mut self) {
        zeroize_bytes(&mut self.key.0);
        zeroize_bytes(&mut self.aad);
        self.aad.clear();
        self.burned = true;
    }
}

impl Drop for AssetSlot {
    fn drop(&mut self) {
        self.wipe();
    }
}

struct VaultState {
    slots: Vec<AssetSlot>,
    sealed: bool,
}

static VAULT: Mutex<VaultState> = Mutex::new(VaultState {
    slots: Vec::new(),
    sealed: false,
});

// ============================================================================
// Compact WASM C-ABI Exports
// ============================================================================

#[no_mangle]
pub extern "C" fn vs_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 16) else {
        return ptr::null_mut();
    };
    unsafe { std_alloc(layout) }
}

/// Zeroize and deallocate a buffer previously allocated by `vs_alloc`.
///
/// # Safety
/// `ptr_raw` must be null or a valid pointer returned by `vs_alloc(len)` that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn vs_dealloc(ptr_raw: *mut u8, len: usize) {
    if ptr_raw.is_null() || len == 0 || ((ptr_raw as usize) & 15) != 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 16) {
        unsafe {
            zeroize_bytes(core::slice::from_raw_parts_mut(ptr_raw, len));
            std_dealloc(ptr_raw, layout);
        }
    }
}

/// Decrypt an AES-256-GCM envelope inside WASM (for Stage-2 bootstrapper).
/// `key_ptr` must point to 32 bytes, `nonce_ptr` to 12 bytes.
///
/// # Safety
/// All non-null pointers must be valid for reads/writes of their respective lengths (`key_ptr`: 32,
/// `nonce_ptr`: 12, `aad_ptr`: `aad_len`, `ct_ptr`: `ct_len`, `out_ptr`: `ct_len - 16`) in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn vs_open_aead(
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    out_ptr: *mut u8,
) -> i32 {
    if key_ptr.is_null()
        || nonce_ptr.is_null()
        || ct_ptr.is_null()
        || ct_len < 16
        || (out_ptr.is_null() && ct_len > 16)
        || (aad_ptr.is_null() && aad_len != 0)
    {
        return -1;
    }
    if ct_len > isize::MAX as usize || aad_len > isize::MAX as usize {
        return -1;
    }
    let out_len = ct_len - 16;
    if i32::try_from(out_len).is_err()
        || ranges_overlap(key_ptr, 32, out_ptr, out_len)
        || ranges_overlap(nonce_ptr, 12, out_ptr, out_len)
        || ranges_overlap(aad_ptr, aad_len, out_ptr, out_len)
        || ranges_overlap(ct_ptr, ct_len, out_ptr, out_len)
    {
        return -1;
    }
    let key_slice = unsafe { core::slice::from_raw_parts(key_ptr, 32) };
    let nonce_slice = unsafe { core::slice::from_raw_parts(nonce_ptr, 12) };
    let aad = if aad_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(aad_ptr, aad_len) }
    };
    let ct = unsafe { core::slice::from_raw_parts(ct_ptr, ct_len) };
    let out = if out_len == 0 {
        &mut []
    } else {
        unsafe { core::slice::from_raw_parts_mut(out_ptr, out_len) }
    };

    let mut key = ZeroizeKey([0u8; 32]);
    key.0.copy_from_slice(key_slice);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_slice);

    let res = aes256_gcm_open(&key.0, &nonce, aad, ct, out);
    match res {
        Ok(n) => i32::try_from(n).unwrap_or(-1),
        Err(()) => -1,
    }
}

/// Load a binary key-table strictly into private WASM memory and immediately zeroize input buffer!
/// Wire format:
///   u16 count
///   repeat count:
///     [32B asset_key] [u16 aad_len] [aad_bytes]
///
/// # Safety
/// `buf_ptr` must be valid for reads and writes of `buf_len` bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn vs_load_vault(buf_ptr: *mut u8, buf_len: usize) -> i32 {
    if buf_ptr.is_null() || buf_len == 0 || buf_len > isize::MAX as usize {
        return -1;
    }
    let buf = unsafe { core::slice::from_raw_parts_mut(buf_ptr, buf_len) };
    if buf_len < 2 {
        zeroize_bytes(buf);
        return -1;
    }
    let count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if count > 256 {
        zeroize_bytes(buf);
        return -1;
    }
    let mut off = 2usize;
    let mut slots: Vec<AssetSlot> = Vec::new();
    if slots.try_reserve_exact(count).is_err() {
        zeroize_bytes(buf);
        return -1;
    }
    for _ in 0..count {
        if off + 34 > buf_len {
            zeroize_bytes(buf);
            return -1;
        }
        let mut key = ZeroizeKey([0u8; 32]);
        key.0.copy_from_slice(&buf[off..off + 32]);
        off += 32;
        let aad_len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        if off + aad_len > buf_len {
            zeroize_bytes(buf);
            return -1;
        }
        let mut aad = Vec::new();
        if aad.try_reserve_exact(aad_len).is_err() {
            zeroize_bytes(buf);
            return -1;
        }
        aad.extend_from_slice(&buf[off..off + aad_len]);
        off += aad_len;
        slots.push(AssetSlot {
            key,
            aad,
            burned: false,
        });
    }
    let trailing = off != buf_len;
    zeroize_bytes(buf);
    if trailing {
        return -1;
    }

    let Ok(mut guard) = VAULT.lock() else {
        return -1;
    };
    if guard.sealed {
        return -1;
    }
    for old in guard.slots.iter_mut() {
        old.wipe();
    }
    guard.slots = slots;
    count as i32
}

/// Decrypt an encrypted `.vsweb` asset blob (`nonce12 || ciphertext || tag16`) using private WASM slot `slot_id`.
/// If `burn != 0`, zeroizes the slot's 32-byte key immediately after successful authentication.
///
/// # Safety
/// `blob_ptr` must be valid for reads of `blob_len` bytes and `out_ptr` valid for writes of `blob_len - 28` bytes.
#[no_mangle]
pub unsafe extern "C" fn vs_decrypt_slot(
    slot_id: u32,
    blob_ptr: *const u8,
    blob_len: usize,
    out_ptr: *mut u8,
    burn: u32,
) -> i32 {
    if blob_ptr.is_null() || blob_len < 28 || (out_ptr.is_null() && blob_len > 28) {
        return -1;
    }
    let Ok(mut guard) = VAULT.lock() else {
        return -1;
    };
    if guard.sealed {
        return -1;
    }
    let idx = slot_id as usize;
    if idx >= guard.slots.len() || guard.slots[idx].burned {
        return -1;
    }
    if blob_len > isize::MAX as usize {
        return -1;
    }
    let out_len = blob_len - 28;
    if i32::try_from(out_len).is_err()
        || ranges_overlap(blob_ptr, blob_len, out_ptr, out_len)
        || ranges_overlap(guard.slots[idx].key.0.as_ptr(), 32, out_ptr, out_len)
        || ranges_overlap(
            guard.slots[idx].aad.as_ptr(),
            guard.slots[idx].aad.len(),
            out_ptr,
            out_len,
        )
    {
        return -1;
    }
    let blob = unsafe { core::slice::from_raw_parts(blob_ptr, blob_len) };
    let out = if out_len == 0 {
        &mut []
    } else {
        unsafe { core::slice::from_raw_parts_mut(out_ptr, out_len) }
    };
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[..12]);
    let res = aes256_gcm_open(
        &guard.slots[idx].key.0,
        &nonce,
        &guard.slots[idx].aad,
        &blob[12..],
        out,
    );
    match res {
        Ok(n) => {
            if burn != 0 {
                guard.slots[idx].wipe();
            }
            i32::try_from(n).unwrap_or(-1)
        }
        Err(()) => -1,
    }
}

/// Permanently zeroize and destroy every key & AAD inside WASM linear memory.
/// Subsequent `vs_load_vault` and `vs_decrypt_slot` calls are permanently rejected.
#[no_mangle]
pub extern "C" fn vs_seal() {
    if let Ok(mut guard) = VAULT.lock() {
        guard.sealed = true;
        for s in guard.slots.iter_mut() {
            s.wipe();
        }
        guard.slots.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).unwrap();
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
            out.push(((hi << 4) | lo) as u8);
        }
        out
    }

    // NIST SP 800-38D Test Case 13 (AES-256-GCM, empty plaintext & AAD)
    #[test]
    fn nist_sp800_38d_tc13_empty_plaintext() {
        let key: [u8; 32] =
            hex_decode("0000000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000000000000000000000").try_into().unwrap();
        let tag = hex_decode("530f8afbc74536b9a963b4f1c4cb738b");
        let mut out = [0u8; 0];
        assert_eq!(aes256_gcm_open(&key, &nonce, &[], &tag, &mut out), Ok(0));

        let mut bad_tag = tag.clone();
        bad_tag[15] ^= 0x01;
        assert_eq!(
            aes256_gcm_open(&key, &nonce, &[], &bad_tag, &mut out),
            Err(())
        );
    }

    // NIST SP 800-38D Test Case 14 (AES-256-GCM, 16-byte plaintext, empty AAD)
    #[test]
    fn nist_sp800_38d_tc14_single_block() {
        let key: [u8; 32] =
            hex_decode("0000000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000000000000000000000").try_into().unwrap();
        let mut ct_tag = hex_decode("cea7403d4d606b6e074ec5d3baf39d18");
        ct_tag.extend_from_slice(&hex_decode("d0d1c8a799996bf0265b98b5d48ab919"));
        let mut out = [0u8; 16];
        assert_eq!(
            aes256_gcm_open(&key, &nonce, &[], &ct_tag, &mut out),
            Ok(16)
        );
        assert_eq!(out, [0u8; 16]);
    }

    // NIST SP 800-38D Test Case 16 (AES-256-GCM, non-block-aligned 60B plaintext + 20B AAD)
    #[test]
    fn nist_sp800_38d_tc16_unaligned_plaintext_and_aad() {
        let key: [u8; 32] =
            hex_decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_pt = hex_decode(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut ct_tag = hex_decode(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        ct_tag.extend_from_slice(&hex_decode("76fc6ece0f4e1768cddf8853bb2d551b"));

        let mut out = vec![0u8; expected_pt.len()];
        assert_eq!(
            aes256_gcm_open(&key, &nonce, &aad, &ct_tag, &mut out),
            Ok(expected_pt.len())
        );
        assert_eq!(out, expected_pt);

        // 1-bit flip in AAD, CT, nonce, and tag must all fail
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x80;
        assert_eq!(
            aes256_gcm_open(&key, &nonce, &bad_aad, &ct_tag, &mut out),
            Err(())
        );
        let mut bad_ct = ct_tag.clone();
        bad_ct[5] ^= 0x01;
        assert_eq!(
            aes256_gcm_open(&key, &nonce, &aad, &bad_ct, &mut out),
            Err(())
        );
        let mut bad_nonce = nonce;
        bad_nonce[11] ^= 0x01;
        assert_eq!(
            aes256_gcm_open(&key, &bad_nonce, &aad, &ct_tag, &mut out),
            Err(())
        );
    }

    #[test]
    fn ffi_rejects_overlapping_buffers_and_trailing_vault_bytes() {
        let key = hex_decode("0000000000000000000000000000000000000000000000000000000000000000");
        let nonce = hex_decode("000000000000000000000000");
        let mut buf =
            hex_decode("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
        // In-place overlap must fail cleanly (-1) instead of creating aliasing slices
        let rc = unsafe {
            vs_open_aead(
                key.as_ptr(),
                nonce.as_ptr(),
                ptr::null(),
                0,
                buf.as_ptr(),
                buf.len(),
                buf.as_mut_ptr(),
            )
        };
        assert_eq!(rc, -1);

        // Trailing bytes in vault buffer must be rejected and buffer still wiped
        let mut vault_with_trailer = Vec::new();
        vault_with_trailer.extend_from_slice(&1u16.to_le_bytes());
        vault_with_trailer.extend_from_slice(&key);
        vault_with_trailer.extend_from_slice(&0u16.to_le_bytes());
        vault_with_trailer.push(0xAA); // illegal trailing byte
        let load_rc =
            unsafe { vs_load_vault(vault_with_trailer.as_mut_ptr(), vault_with_trailer.len()) };
        assert_eq!(load_rc, -1);
        assert!(vault_with_trailer.iter().all(|&b| b == 0));

        // Valid vault load, burn-once decrypt, and post-seal rejection
        let mut valid_vault = Vec::new();
        valid_vault.extend_from_slice(&1u16.to_le_bytes());
        valid_vault.extend_from_slice(&key);
        valid_vault.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            unsafe { vs_load_vault(valid_vault.as_mut_ptr(), valid_vault.len()) },
            1
        );
        assert!(valid_vault.iter().all(|&b| b == 0));

        let mut blob = nonce.clone();
        blob.extend_from_slice(&buf);
        let mut out = [0u8; 16];
        // Overlapping blob/out must be rejected
        assert_eq!(
            unsafe { vs_decrypt_slot(0, blob.as_ptr(), blob.len(), blob.as_mut_ptr(), 0) },
            -1
        );
        // Non-overlapping decrypt with burn=1 succeeds once, then fails on replay
        assert_eq!(
            unsafe { vs_decrypt_slot(0, blob.as_ptr(), blob.len(), out.as_mut_ptr(), 1) },
            16
        );
        assert_eq!(out, [0u8; 16]);
        assert_eq!(
            unsafe { vs_decrypt_slot(0, blob.as_ptr(), blob.len(), out.as_mut_ptr(), 1) },
            -1
        );

        // After vs_seal(), loading new vaults is permanently rejected
        vs_seal();
        let mut valid_vault2 = Vec::new();
        valid_vault2.extend_from_slice(&1u16.to_le_bytes());
        valid_vault2.extend_from_slice(&key);
        valid_vault2.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            unsafe { vs_load_vault(valid_vault2.as_mut_ptr(), valid_vault2.len()) },
            -1
        );
    }
}
