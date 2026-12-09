//! Pure-Rust, zero-dependency WebAssembly AES-256-GCM + private in-WASM key vault.
//!
//! Security properties:
//! - Zero calls to browser `window.crypto.subtle.decrypt` (defeats SubtleCrypto JS hooks).
//! - Zero JSON key strings (`asset_key_b64`) exposed to `JSON.parse` or JS heap.
//! - Constant-time tag verification (`ct_eq_16`) + immediate per-slot burn + full `vs_seal()` zeroize.
//! - Compiles to a compact standalone `wasm32-unknown-unknown` binary (~10 KB gzipped).

use core::ptr;
use std::alloc::{alloc as std_alloc, dealloc as std_dealloc, Layout};
use std::sync::Mutex;

// ============================================================================
// FIPS-197 AES-256 Block Cipher (Encryption only, needed for GCM CTR + H)
// ============================================================================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1).wrapping_neg() & 0x1b)
}

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut rk = [0u8; 240];
    rk[..32].copy_from_slice(key);
    let mut rcon_idx = 0usize;
    let mut i = 32usize;
    while i < 240 {
        let mut t = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
        if (i & 31) == 0 {
            t = [
                SBOX[t[1] as usize] ^ RCON[rcon_idx],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
                SBOX[t[0] as usize],
            ];
            rcon_idx += 1;
        } else if (i & 31) == 16 {
            t = [
                SBOX[t[0] as usize],
                SBOX[t[1] as usize],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
            ];
        }
        rk[i] = rk[i - 32] ^ t[0];
        rk[i + 1] = rk[i - 31] ^ t[1];
        rk[i + 2] = rk[i - 30] ^ t[2];
        rk[i + 3] = rk[i - 29] ^ t[3];
        i += 4;
    }
    rk
}

fn aes256_encrypt_block(rk: &[u8; 240], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[i];
    }
    for round in 1..=14 {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;

        s.swap(2, 10);
        s.swap(6, 14);

        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        if round != 14 {
            for c in 0..4 {
                let idx = c * 4;
                let (a0, a1, a2, a3) = (s[idx], s[idx + 1], s[idx + 2], s[idx + 3]);
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                s[idx] ^= tmp ^ xtime(a0 ^ a1);
                s[idx + 1] ^= tmp ^ xtime(a1 ^ a2);
                s[idx + 2] ^= tmp ^ xtime(a2 ^ a3);
                s[idx + 3] ^= tmp ^ xtime(a3 ^ a0);
            }
        }
        let off = round * 16;
        for i in 0..16 {
            s[i] ^= rk[off + i];
        }
    }
    s
}

// ============================================================================
// NIST SP 800-38D GHASH & AES-256-GCM Open (Constant-Time Tag Verification)
// ============================================================================

fn gf128_mul(x: [u8; 16], h: [u8; 16]) -> [u8; 16] {
    let mut z_hi = 0u64;
    let mut z_lo = 0u64;
    let mut v_hi = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    let mut v_lo = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);

    for &byte in &x {
        for bit in (0..8).rev() {
            let mask = (((byte >> bit) & 1) as u64).wrapping_neg();
            z_hi ^= v_hi & mask;
            z_lo ^= v_lo & mask;
            let lsb = (v_lo & 1).wrapping_neg();
            v_lo = (v_lo >> 1) | (v_hi << 63);
            v_hi = (v_hi >> 1) ^ (0xe100_0000_0000_0000u64 & lsb);
        }
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&z_hi.to_be_bytes());
    out[8..].copy_from_slice(&z_lo.to_be_bytes());
    out
}

fn ghash_update(acc: &mut [u8; 16], h: [u8; 16], data: &[u8]) {
    let mut offset = 0usize;
    while offset < data.len() {
        let take = (data.len() - offset).min(16);
        for i in 0..take {
            acc[i] ^= data[offset + i];
        }
        *acc = gf128_mul(*acc, h);
        offset += take;
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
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
    let ct = &ct_and_tag[..ct_len];
    let tag = &ct_and_tag[ct_len..];

    let rk = ZeroizeRoundKeys(aes256_expand_key(key));
    let h = aes256_encrypt_block(&rk.0, &[0u8; 16]);

    // Compute GHASH(H, A, C)
    let mut g = [0u8; 16];
    ghash_update(&mut g, h, aad);
    ghash_update(&mut g, h, ct);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
    ghash_update(&mut g, h, &len_block);

    // J0 = nonce || 0x00000001
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s_mask = aes256_encrypt_block(&rk.0, &j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = g[i] ^ s_mask[i];
    }

    if !ct_eq_16(&expected_tag, tag) {
        return Err(());
    }

    // Decrypt via GCTR starting at inc32(J0) = counter 2
    let mut ctr = 2u32;
    let mut offset = 0usize;
    let mut ctr_block = j0;
    while offset < ct_len {
        ctr_block[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes256_encrypt_block(&rk.0, &ctr_block);
        let take = (ct_len - offset).min(16);
        for i in 0..take {
            out[offset + i] = ct[offset + i] ^ ks[i];
        }
        offset += take;
        ctr = ctr.wrapping_add(1);
    }

    Ok(ct_len)
}

// ============================================================================
// Private In-WASM Asset Key Vault (Keys NEVER cross into JavaScript!)
// ============================================================================

struct ZeroizeRoundKeys([u8; 240]);

impl Drop for ZeroizeRoundKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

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
    if ptr_raw.is_null() || len == 0 {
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
        || out_ptr.is_null()
        || ct_len < 16
        || (aad_ptr.is_null() && aad_len != 0)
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
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr, ct_len - 16) };

    let mut key = ZeroizeKey([0u8; 32]);
    key.0.copy_from_slice(key_slice);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_slice);

    let res = aes256_gcm_open(&key.0, &nonce, aad, ct, out);
    match res {
        Ok(n) => n as i32,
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
    if buf_ptr.is_null() || buf_len == 0 {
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
    let mut slots: Vec<AssetSlot> = Vec::with_capacity(count);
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
        let aad = buf[off..off + aad_len].to_vec();
        off += aad_len;
        slots.push(AssetSlot {
            key,
            aad,
            burned: false,
        });
    }
    zeroize_bytes(buf);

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
    if blob_ptr.is_null() || out_ptr.is_null() || blob_len < 28 {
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
    let blob = unsafe { core::slice::from_raw_parts(blob_ptr, blob_len) };
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr, blob_len - 28) };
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
            n as i32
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
