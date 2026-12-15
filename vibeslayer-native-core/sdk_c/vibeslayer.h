#ifndef VIBESLAYER_SDK_H
#define VIBESLAYER_SDK_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#if defined(VIBESLAYER_BUILD_DLL)
#define VS_API __declspec(dllexport)
#elif defined(VIBESLAYER_DLL)
#define VS_API __declspec(dllimport)
#else
#define VS_API
#endif
#elif defined(__GNUC__)
#define VS_API __attribute__((visibility("default")))
#else
#define VS_API
#endif

#define VS_ERR_AUTH (-1)
#define VS_ALG_AES256_GCM 0
#define VS_ALG_CHACHA20_POLY1305 1

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Streaming I/O callback contracts:
 * - `vs_read_cb`: read up to `len` bytes into `buf` (valid only for the duration of the call).
 *   Return `> 0` (<= `len`) for bytes read, `0` ONLY on EOF (do not return `0` for transient
 *   empty reads), or `< 0` on error.
 * - `vs_write_cb`: write up to `len` bytes from `buf` (valid only for the duration of the call).
 *   Return `> 0` (<= `len`) for bytes written (short writes are retried automatically).
 *   Returning `0` when `len > 0` or returning `< 0` aborts the stream with `VS_ERR_AUTH`.
 */
typedef int64_t (*vs_read_cb)(uintptr_t ctx, uint8_t *buf, size_t len);
typedef int64_t (*vs_write_cb)(uintptr_t ctx, const uint8_t *buf, size_t len);

/* Disable core dumps / ptrace attachment on Linux (`PR_SET_DUMPABLE=0`). */
VS_API int vs_harden_process(void);

/*
 * Legacy VSPK2 buffer unseal (backed by Rust `vs-vault` + `ring`).
 * Returns >= 0 (plaintext bytes written) or VS_ERR_AUTH (-1) on any auth/bounds failure.
 */
VS_API int vs_unseal_vspk2(
    const uint8_t master_key32[32],
    const char *expected_domain,
    const char *expected_context,
    const uint8_t *vspk_bytes,
    size_t vspk_len,
    uint8_t *plain_out,
    size_t plain_cap
);

VS_API int vs_unseal_vspk2_for_asset(
    const uint8_t master_key32[32],
    const char *expected_domain,
    const char *expected_asset_id,
    const char *expected_context,
    const uint8_t *vspk_bytes,
    size_t vspk_len,
    uint8_t *plain_out,
    size_t plain_cap
);

/*
 * Legacy VSPK3 v1 buffer unseal with unified opaque VS_ERR_AUTH (-1) on any failure
 * (eliminates CMT-4 vs AEAD vs padding error oracles).
 */
VS_API int vs_unseal_vspk3(
    const uint8_t master_key32[32],
    const char *expected_domain,
    const char *asset_id,
    const char *expected_context,
    const uint8_t *vspk_bytes,
    size_t vspk_len,
    uint8_t *plain_out,
    size_t plain_cap
);

/* Length-bearing metadata variant of vs_unseal_vspk3 (supports arbitrary UTF-8 including embedded NULs). */
VS_API int vs_unseal_vspk3_bytes(
    const uint8_t master_key32[32],
    const uint8_t *expected_domain,
    size_t expected_domain_len,
    const uint8_t *asset_id,
    size_t asset_id_len,
    const uint8_t *expected_context,
    size_t expected_context_len,
    const uint8_t *vspk_bytes,
    size_t vspk_len,
    uint8_t *plain_out,
    size_t plain_cap
);

/*
 * 64-bit streaming VSPK3 v2 ChaCha20-Poly1305 + Bellare-Hoang Ctx/UtC CMT-4 file unseal.
 * Backed directly by Rust `vs-vault::unseal_vspk3_v2_stream` (`ring`, constant ~134 KiB RAM).
 * Returns plaintext byte count (>= 0) on success, or VS_ERR_AUTH (-1) on any error.
 */
VS_API int64_t vs_unseal_vspk3_v2_chacha20_file(
    const uint8_t master_key32[32],
    const char *expected_domain,
    const char *asset_id,
    const char *expected_context,
    const char *in_path,
    const char *out_path
);

/*
 * 64-bit streaming VSPK3 v2 file seal/unseal supporting both VS_ALG_AES256_GCM (0)
 * and VS_ALG_CHACHA20_POLY1305 (1) with atomic 0600 temp files.
 */
VS_API int64_t vs_seal_vspk3_v2_file(
    const uint8_t master_key32[32],
    int alg,
    const char *domain,
    const char *asset_id,
    const char *context,
    const char *in_path,
    const char *out_path
);

VS_API int64_t vs_unseal_vspk3_v2_file(
    const uint8_t master_key32[32],
    int alg,
    const char *expected_domain,
    const char *asset_id,
    const char *expected_context,
    const char *in_path,
    const char *out_path
);

/*
 * 64-bit streaming VSPK3 v2 callback seal/unseal (constant ~134 KiB RAM for Go io.Reader/io.Writer & C streams).
 * Note: both `vs_unseal_vspk3_v2_stream_cb` and `vs_unseal_vspk3_v2_stream_cb_bytes` write authenticated
 * 64 KiB prefix chunks incrementally to `write_fn`; callers of either API MUST discard or truncate any
 * partial output if `VS_ERR_AUTH` (-1) is returned.
 */
VS_API int64_t vs_seal_vspk3_v2_stream_cb(
    const uint8_t master_key32[32],
    int alg,
    const char *domain,
    const char *asset_id,
    const char *context,
    vs_read_cb read_fn,
    uintptr_t read_ctx,
    vs_write_cb write_fn,
    uintptr_t write_ctx
);

VS_API int64_t vs_unseal_vspk3_v2_stream_cb(
    const uint8_t master_key32[32],
    int alg,
    const char *expected_domain,
    const char *asset_id,
    const char *expected_context,
    vs_read_cb read_fn,
    uintptr_t read_ctx,
    vs_write_cb write_fn,
    uintptr_t write_ctx
);

/* Length-bearing metadata variants of callback stream seal/unseal (zero CString alloc, supports embedded NULs). */
VS_API int64_t vs_seal_vspk3_v2_stream_cb_bytes(
    const uint8_t master_key32[32],
    int alg,
    const uint8_t *domain,
    size_t domain_len,
    const uint8_t *asset_id,
    size_t asset_id_len,
    const uint8_t *context,
    size_t context_len,
    vs_read_cb read_fn,
    uintptr_t read_ctx,
    vs_write_cb write_fn,
    uintptr_t write_ctx
);

VS_API int64_t vs_unseal_vspk3_v2_stream_cb_bytes(
    const uint8_t master_key32[32],
    int alg,
    const uint8_t *expected_domain,
    size_t expected_domain_len,
    const uint8_t *asset_id,
    size_t asset_id_len,
    const uint8_t *expected_context,
    size_t expected_context_len,
    vs_read_cb read_fn,
    uintptr_t read_ctx,
    vs_write_cb write_fn,
    uintptr_t write_ctx
);

/* Audited ring-backed cryptographic primitives (zero hand-rolled C crypto). */
VS_API int vs_sha256(const uint8_t *data, size_t len, uint8_t out32[32]);

VS_API int vs_sha256_iovec(
    const uint8_t *const *ptrs,
    const size_t *lens,
    size_t count,
    uint8_t out32[32]
);

VS_API int vs_hkdf_sha256_32(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t out32[32]
);

/*
 * Detached RFC 8439 ChaCha20-Poly1305 AEAD open (`0` on success, `VS_ERR_AUTH` on error).
 * `plain_out` must point to at least `ct_len` writable bytes (`plain_out` may be NULL only when `ct_len == 0`).
 * Safely supports in-place decryption (`plain_out == ct`) without exposing unauthenticated plaintext on failure.
 */
VS_API int vs_chacha20_poly1305_open(
    const uint8_t key32[32],
    const uint8_t nonce12[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t tag16[16],
    uint8_t *plain_out
);

/*
 * Zero-allocation in-place RFC 8439 ChaCha20-Poly1305 AEAD open (`0` on success, `VS_ERR_AUTH` on error).
 * `in_out_ct_and_tag` must contain `ct_len` ciphertext bytes immediately followed by 16 tag bytes
 * (so decryption runs directly inside caller-locked `mlock`/`MADV_DONTDUMP` memory with zero heap copy).
 * `aad` must not overlap `in_out_ct_and_tag`.
 * Preflight argument-validation errors (null pointers, overlapping `aad`, or lengths > 512 MiB) return
 * `VS_ERR_AUTH` without modifying `in_out_ct_and_tag`; AEAD authentication failures zeroize all `ct_len + 16` bytes.
 */
VS_API int vs_chacha20_poly1305_open_in_place(
    const uint8_t key32[32],
    const uint8_t nonce12[12],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *in_out_ct_and_tag,
    size_t ct_len
);

#ifdef __cplusplus
}
#endif

#endif
