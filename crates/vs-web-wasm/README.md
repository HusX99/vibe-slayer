# `vs-web-wasm` — Independent Browser WebAssembly Key Vault

`vs-web-wasm` is a standalone, pure-Rust WebAssembly (`wasm32-unknown-unknown`) AES-256-GCM key vault for browser runtimes that want in-WASM key isolation without calling `window.crypto.subtle.decrypt`.

## Why it is an independent Cargo workspace

The root VibeSlayer workspace builds native Rust binaries and libraries backed by `ring` (native C/assembly). `crates/vs-web-wasm` declares its own `[workspace]` table and `Cargo.lock` so it can compile cleanly to `wasm32-unknown-unknown` (`crate-type = ["cdylib"]`) using audited, constant-time RustCrypto `aes-gcm` (bitsliced software AES with zero S-box tables) and `zeroize`, without pulling native `ring` toolchains into browser builds.

## Security guarantees

- **Private WASM linear memory vault:** Asset keys are loaded as a compact binary table and kept inside WASM memory—never exposed as JSON key strings on the JS heap.
- **No SubtleCrypto hook surface:** AES-256-GCM decryption runs inside WASM instead of `window.crypto.subtle.decrypt`.
- **Input zeroization & overlap rejection:** `vs_load_vault` zeroizes the caller's staging buffer immediately after parsing; `vs_open_aead` and `vs_decrypt_slot` reject overlapping input/output pointers (`-1`).
- **One-shot burn & permanent seal:** Pass `burn = 1` to `vs_decrypt_slot` to wipe a slot's 32-byte key immediately after authentication, or call `vs_seal()` to wipe every slot and permanently lock the vault.

## Building & testing

`vs-web-wasm` exports a minimal C ABI with zero `wasm-bindgen` runtime glue, so it builds directly with `cargo` (no `wasm-pack` wrapper required; optionally run `wasm-opt -Oz` on the output `.wasm`, or use `wasm-pack` only if you add a `wasm-bindgen` wrapper crate on top):

```bash
# Add the browser WASM target once
rustup target add wasm32-unknown-unknown

# Build the optimized release .wasm binary
cargo build --locked --release \
  --manifest-path crates/vs-web-wasm/Cargo.toml \
  --target wasm32-unknown-unknown
# Output: crates/vs-web-wasm/target/wasm32-unknown-unknown/release/vs_web_wasm.wasm

# Run host unit tests (NIST SP 800-38D vectors, buffer overlap, burn-once & seal invariants)
cargo test --locked --release --manifest-path crates/vs-web-wasm/Cargo.toml
```

## Exported C-ABI functions

| Export | Signature | Purpose |
| :--- | :--- | :--- |
| `vs_alloc` | `(len: usize) -> *mut u8` | Allocate a 16-byte-aligned buffer inside WASM linear memory |
| `vs_dealloc` | `(ptr: *mut u8, len: usize)` | Zeroize and free a buffer allocated by `vs_alloc` |
| `vs_open_aead` | `(key_ptr, nonce_ptr, aad_ptr, aad_len, ct_ptr, ct_len, out_ptr) -> i32` | One-shot AES-256-GCM open over `ciphertext \|\| tag16`; returns plaintext byte length or `-1` |
| `vs_load_vault` | `(buf_ptr: *mut u8, buf_len: usize) -> i32` | Load up to 256 slots (`[u16 le count]` + repeated `[32B key][u16 le aad_len][aad]`) and zeroize `buf_ptr`; returns slot count or `-1` |
| `vs_decrypt_slot` | `(slot_id: u32, blob_ptr, blob_len, out_ptr, burn: u32) -> i32` | Decrypt a `.vsweb` blob (`nonce12 \|\| ciphertext \|\| tag16`) using slot `slot_id`; wipes slot on auth when `burn != 0` |
| `vs_seal` | `()` | Permanently zeroize all keys/AADs and reject all future vault calls |

## Browser JavaScript usage

```js
const { instance } = await WebAssembly.instantiateStreaming(
  fetch("/vs_web_wasm.wasm")
);
const { memory, vs_alloc, vs_dealloc, vs_load_vault, vs_decrypt_slot, vs_seal } =
  instance.exports;

// 1. Pack binary vault table: u16 LE count + [32B key | u16 LE aadLen | aadBytes]
function loadSlots(slots) {
  const totalLen = 2 + slots.reduce((n, s) => n + 34 + s.aad.length, 0);
  const ptr = vs_alloc(totalLen);
  try {
    const view = new DataView(memory.buffer, ptr, totalLen);
    const bytes = new Uint8Array(memory.buffer, ptr, totalLen);
    view.setUint16(0, slots.length, true);
    let off = 2;
    for (const { key32, aad } of slots) {
      bytes.set(key32, off);
      off += 32;
      view.setUint16(off, aad.length, true);
      off += 2;
      bytes.set(aad, off);
      off += aad.length;
    }
    const loaded = vs_load_vault(ptr, totalLen);
    if (loaded < 0) throw new Error("vault load failed");
    return loaded;
  } finally {
    vs_dealloc(ptr, totalLen);
  }
}

// 2. Decrypt a fetched .vsweb asset blob (nonce12 || ciphertext || tag16)
function decryptSlot(slotId, blobBytes, burn = 1) {
  const inPtr = vs_alloc(blobBytes.length);
  const outLen = blobBytes.length - 28;
  const outPtr = vs_alloc(Math.max(outLen, 1));
  try {
    new Uint8Array(memory.buffer, inPtr, blobBytes.length).set(blobBytes);
    const n = vs_decrypt_slot(slotId, inPtr, blobBytes.length, outPtr, burn);
    if (n < 0) throw new Error("asset authentication failed");
    return new Uint8Array(memory.buffer, outPtr, n).slice();
  } finally {
    vs_dealloc(inPtr, blobBytes.length);
    vs_dealloc(outPtr, Math.max(outLen, 1));
  }
}

// 3. Permanently wipe and lock the vault once bootstrap completes
vs_seal();
```

## License

Apache License 2.0. See [LICENSE](../../LICENSE).
