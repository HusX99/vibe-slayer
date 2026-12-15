#define _GNU_SOURCE
#include <elf.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vs_build_cfg.h"
#include "vs_util.h"
#include "vs_syscall.h"
#include "vs_runtime_guards.h"
#include "vibeslayer.h"

typedef struct __attribute__((packed)) {
    uint8_t magic[8];           /* Per-build random 8-byte tag */
    uint32_t policy_flags;      /* XOR-masked with VS_META_MASK_32 */
    uint32_t payload_len;       /* XOR-masked with VS_META_MASK_32 (1..4096) */
    uint32_t code_len;          /* XOR-masked with VS_META_MASK_32 (0 or 1..4096) */
    uint32_t code_entry_offset; /* XOR-masked with VS_META_MASK_32 (0 or < code_len) */
    uint8_t payload_nonce[12];
    uint8_t payload_tag[16];
    uint8_t code_nonce[12];
    uint8_t code_tag[16];
    uint8_t asset_id_enc[64];
    uint8_t asset_id_len;       /* XOR-masked with VS_META_MASK_8 (1..63) */
    uint8_t reserved[15];       /* Authenticated zero bytes */
    uint8_t payload_ct[4096];
    uint8_t code_ct[4096];
} vs_embedded_blob_t;

typedef char vs_blob_size_check[(sizeof(vs_embedded_blob_t) == 8352U) ? 1 : -1];

__attribute__((section(VS_BLOB_SECTION_NAME), used, aligned(16)))
static const volatile vs_embedded_blob_t VS_SEALED_BLOB = {
    .magic = VS_BLOB_MAGIC_INIT,
    .policy_flags = VS_POLICY_FLAGS ^ VS_META_MASK_32,
    .payload_len = VS_META_MASK_32,
    .code_len = VS_META_MASK_32,
    .code_entry_offset = VS_META_MASK_32
};

/* Per-build randomized `.rodata` anchor for deterministic `.rodata` tamper verification. */
__attribute__((used, section(".rodata"), aligned(16)))
const volatile uint8_t vs_rodata_integrity_anchor[32] = VS_RODATA_ANCHOR_INIT;

/* Per-build randomized `.text` anchor for deterministic `.text` tamper verification. */
__attribute__((noinline, used))
int vs_text_integrity_anchor(uint32_t seed) {
    volatile uint32_t x = seed ^ VS_TEXT_ANCHOR_C1;
    x = (x << 7) | (x >> 25);
    x += VS_TEXT_ANCHOR_C2;
    x ^= (x >> 13);
    x *= VS_TEXT_ANCHOR_C3;
    return (int)(x & 0x7FFFFFFFU);
}

#if !(VS_POLICY_FLAGS & VS_POL_ENCRYPT_TEXT)
__attribute__((noinline, used))
static int vs_plain_kernel_fallback(const uint8_t *unsealed_cfg, size_t len) {
    uint32_t acc = 2166136261U;
    for (size_t i = 0U; i < len; i++) {
        acc ^= (uint32_t)unsealed_cfg[i];
        acc *= 16777619U;
    }
    return (int)(acc & 0x7FFFFFFFU);
}
#endif

/*
 * Runs in `.preinit_array` on glibc (BEFORE any `LD_PRELOAD` constructor and BEFORE Rust `really_init`),
 * with a `constructor(101)` fallback for musl libc (whose ld-musl executes `DT_INIT_ARRAY` only).
 */
__attribute__((section(".preinit_array"), used))
static void (*const vs_preinit_entry)(void) = vs_preinit_lockdown;

__attribute__((constructor(101)))
static void vs_init_fallback_lockdown(void) {
    vs_preinit_lockdown();
}

typedef int (*vs_kernel_fn_t)(const uint8_t *unsealed_cfg, size_t len);

static int vs_verify_blob_magic(const uint8_t magic[8]) {
    static const uint8_t enc[8] = VS_BLOB_MAGIC_ENC;
    static const uint8_t mask[8] = VS_BLOB_MAGIC_MASK;
    uint8_t expected[8];
    for (size_t i = 0U; i < 8U; i++) {
        expected[i] = (uint8_t)(enc[i] ^ mask[i]);
    }
    int ok = vs_ct_memeq(magic, expected, 8U);
    vs_secure_zero(expected, sizeof(expected));
    return ok;
}

int main(int argc, char **argv) {
    vs_guard_early_lockdown();
    if (argc < 0) {
        return vs_text_integrity_anchor((uint32_t)vs_rodata_integrity_anchor[0]);
    }
    long dumpable_raw = vs_sys_prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
    /* Fail closed before accepting any lease key if PR_SET_DUMPABLE=0 did not take effect. */
    if (dumpable_raw != 0L) {
        return 4;
    }
    int dumpable = (int)dumpable_raw;

    /* 1. Active pre-lease runtime security guards -> folded cryptographically into HKDF. */
    uint32_t tok_preload = 0U;
    uint32_t tok_dbg_pre = 0U;
    uint32_t tok_inst = 0U;
    uint32_t tok_dbg_post = 0U;

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U) {
        const uintptr_t critical_fns[5] = {
            (uintptr_t)&vs_chacha20_poly1305_open_in_place,
            (uintptr_t)&vs_hkdf_sha256_32,
            (uintptr_t)&vs_sha256_iovec,
            (uintptr_t)&vs_sha256,
            (uintptr_t)&main
        };
        tok_preload = vs_guard_anti_preload(critical_fns, 5U);
        if (tok_preload != VS_TOK_ANTI_PRELOAD) {
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_pre = vs_guard_anti_debug(0, VS_TOK_ANTI_DEBUG_PRE);
        if (tok_dbg_pre != VS_TOK_ANTI_DEBUG_PRE) {
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        tok_inst = vs_guard_anti_instrumentation();
        if (tok_inst != VS_TOK_ANTI_INSTRUMENT) {
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    /* 2. Parse 256-bit hex lease key (strictly stdin-only when VS_POL_STDIN_ONLY is set). */
    if (argc < 2) {
        VS_EMIT_ERR(ERR_MISSING);
        return 2;
    }

    char flag_stdin[16];
    VS_DECODE_STR(flag_stdin, FLAG_STDIN);
    int is_stdin = (strcmp(argv[1], flag_stdin) == 0);
    vs_secure_zero(flag_stdin, sizeof(flag_stdin));

    if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U && !is_stdin) {
        size_t a1_len = strlen(argv[1]);
        vs_secure_zero(argv[1], a1_len);
        VS_EMIT_ERR(ERR_MISSING);
        return 2;
    }

    uint8_t lease_key[32];
    int dec_rc = -1;
    if (is_stdin) {
        char line[128];
        int rlen = vs_read_line_unbuffered(0, line, sizeof(line));
        if (rlen <= 0) {
            vs_secure_zero(line, sizeof(line));
            VS_EMIT_ERR(ERR_MISSING);
            return 2;
        }
        dec_rc = vs_hex_decode(line, lease_key, 32U);
        vs_secure_zero(line, sizeof(line));
    } else {
        size_t arg1_len = strlen(argv[1]);
        dec_rc = vs_hex_decode(argv[1], lease_key, 32U);
        vs_secure_zero(argv[1], arg1_len);
    }

    if (dec_rc != 32) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        VS_EMIT_ERR(ERR_MALFORMED);
        return 2;
    }

    /* 3. Start timing guard + post-lease anti-debug & anti-instrumentation re-checks (closes stdin TOCTOU). */
    uint64_t t_start_ns = 0ULL;
    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        if (vs_sys_clock_mono_ns(&t_start_ns) != 0) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        /* Check-only TracerPid verification (never turns ordinary launcher into a ptrace tracer). */
        tok_dbg_post = vs_guard_anti_debug(0, VS_TOK_ANTI_DEBUG_POST);
        if (tok_dbg_post != VS_TOK_ANTI_DEBUG_POST) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        if (vs_guard_anti_instrumentation() != VS_TOK_ANTI_INSTRUMENT) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    /* 4. Live self-measurement of executable PT_LOAD (RX) and non-blob read-only PT_LOAD (RO). */
    uint8_t rx_hash[32];
    uint8_t ro_hash[32];
    int bind_ro = ((VS_POLICY_FLAGS & VS_POL_BIND_RODATA) != 0U) ? 1 : 0;
    if (vs_measure_elf_segments(
            (const void *)&VS_SEALED_BLOB, sizeof(VS_SEALED_BLOB),
            rx_hash, ro_hash, bind_ro) != 0) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    /* 5. Cryptographic guard interlock digest folded directly into HKDF-SHA256. */
    uint8_t transcript[32];
    memset(transcript, 0, sizeof(transcript));
    vs_put_u32_le(transcript + 0U, VS_POLICY_FLAGS);
    vs_put_u32_le(transcript + 4U, tok_preload);
    vs_put_u32_le(transcript + 8U, tok_dbg_pre);
    vs_put_u32_le(transcript + 12U, tok_inst);
    vs_put_u32_le(transcript + 16U, bind_ro ? VS_TOK_BIND_RODATA : 0U);
    vs_put_u32_le(transcript + 20U, ((VS_POLICY_FLAGS & VS_POL_ENCRYPT_TEXT) != 0U) ? VS_TOK_ENCRYPT_TEXT : 0U);
    vs_put_u32_le(transcript + 24U, ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U) ? VS_TOK_STDIN_ONLY : 0U);
    vs_put_u32_le(transcript + 28U, tok_dbg_post);

    uint8_t guard_digest[32];
    if (vs_sha256(transcript, sizeof(transcript), guard_digest) != 0) {
        vs_secure_zero(transcript, sizeof(transcript));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }
    vs_secure_zero(transcript, sizeof(transcript));

    char rx_hex[65], ro_hex[65], guard_hex[65];
    vs_hex_encode(rx_hash, 32U, rx_hex);
    vs_hex_encode(ro_hash, 32U, ro_hex);
    vs_hex_encode(guard_digest, 32U, guard_hex);
    vs_secure_zero(rx_hash, sizeof(rx_hash));
    vs_secure_zero(ro_hash, sizeof(ro_hash));
    vs_secure_zero(guard_digest, sizeof(guard_digest));

    /* 6. Snapshot sealed blob, unmask metadata, and verify magic + policy + zero reserved bytes. */
    vs_embedded_blob_t snap;
    const volatile uint8_t *blob_src = (const volatile uint8_t *)&VS_SEALED_BLOB;
    uint8_t *snap_dst = (uint8_t *)&snap;
    for (size_t i = 0U; i < sizeof(snap); i++) {
        snap_dst[i] = blob_src[i];
    }

    uint32_t policy_flags = snap.policy_flags ^ VS_META_MASK_32;
    uint32_t payload_len = snap.payload_len ^ VS_META_MASK_32;
    uint32_t code_len = snap.code_len ^ VS_META_MASK_32;
    uint32_t code_entry_offset = snap.code_entry_offset ^ VS_META_MASK_32;
    uint8_t asset_id_len = (uint8_t)(snap.asset_id_len ^ VS_META_MASK_8);

    uint8_t res_or = 0U;
    for (size_t i = 0U; i < sizeof(snap.reserved); i++) {
        res_or |= snap.reserved[i];
    }

    int encrypt_text = ((VS_POLICY_FLAGS & VS_POL_ENCRYPT_TEXT) != 0U) ? 1 : 0;
    if (!vs_verify_blob_magic(snap.magic) ||
        res_or != 0U ||
        policy_flags != VS_POLICY_FLAGS ||
        payload_len == 0U || payload_len > sizeof(snap.payload_ct) ||
        asset_id_len == 0U || asset_id_len >= sizeof(snap.asset_id_enc) ||
        (encrypt_text && (code_len == 0U || code_len > sizeof(snap.code_ct) ||
                          code_entry_offset >= code_len))) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    char asset_id[64];
#if VS_OBF_STRINGS
    vs_deobf_str_ex(asset_id, snap.asset_id_enc, asset_id_len, VS_ASSET_KEY, VS_ASSET_MUL, VS_ASSET_ADD);
#else
    memcpy(asset_id, snap.asset_id_enc, asset_id_len);
    asset_id[asset_id_len] = '\0';
#endif

    char dom_payload[32];
    VS_DECODE_STR(dom_payload, DOM_NATIVE_ELF);
    char info[320];
    int info_len = vs_build_kdf_info(
        info, sizeof(info),
        dom_payload, VS_S_DOM_NATIVE_ELF_LEN,
        asset_id, asset_id_len,
        rx_hex, ro_hex, guard_hex
    );
    vs_secure_zero(dom_payload, sizeof(dom_payload));

    char dom_code[32];
    VS_DECODE_STR(dom_code, DOM_NATIVE_CODE);
    char code_info[340];
    int code_info_len = vs_build_kdf_info(
        code_info, sizeof(code_info) - 20U,
        dom_code, VS_S_DOM_NATIVE_CODE_LEN,
        asset_id, asset_id_len,
        rx_hex, ro_hex, guard_hex
    );
    vs_secure_zero(dom_code, sizeof(dom_code));
    vs_secure_zero(rx_hex, sizeof(rx_hex));
    vs_secure_zero(ro_hex, sizeof(ro_hex));
    vs_secure_zero(guard_hex, sizeof(guard_hex));

    /* Cryptographically bind `code_entry_offset` into `code_info` (HKDF + Poly1305 AAD)! */
    if (code_info_len > 0) {
        size_t cp = (size_t)code_info_len;
        code_info[cp++] = '|';
        cp += vs_fmt_u32(code_info + cp, sizeof(code_info) - 1U - cp, code_entry_offset);
        code_info[cp] = '\0';
        code_info_len = (int)cp;
    }

    if (info_len <= 0 || (size_t)info_len >= sizeof(info) ||
        code_info_len <= 0 || (size_t)code_info_len >= sizeof(code_info)) {
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(asset_id, sizeof(asset_id));
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    uint8_t payload_key[32];
    uint8_t code_key[32];
    int hkdf_rc = vs_hkdf_sha256_32(
        lease_key, 32U,
        (const uint8_t *)asset_id, asset_id_len,
        (const uint8_t *)info, (size_t)info_len,
        payload_key
    );
    int code_hkdf_rc = 0;
    if (hkdf_rc == 0 && encrypt_text) {
        code_hkdf_rc = vs_hkdf_sha256_32(
            lease_key, 32U,
            (const uint8_t *)asset_id, asset_id_len,
            (const uint8_t *)code_info, (size_t)code_info_len,
            code_key
        );
    }
    vs_secure_zero(lease_key, sizeof(lease_key));
    vs_secure_zero(asset_id, sizeof(asset_id));

    if (hkdf_rc != 0 || code_hkdf_rc != 0) {
        vs_secure_zero(payload_key, sizeof(payload_key));
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        return 3;
    }

    /* 7. Zero-heap-copy in-place AEAD decryption inside locked, non-dumpable, wipe-on-fork memory. */
    const size_t locked_len = 8192U;
    uint8_t *page = (uint8_t *)vs_sys_mmap(NULL, locked_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        vs_secure_zero(payload_key, sizeof(payload_key));
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        return 4;
    }
    /* Best-effort mlock, MADV_DONTDUMP, and MADV_WIPEONFORK (kernel/rlimit may reject; decrypt continues). */
    (void)vs_sys_mlock(page, locked_len);
    (void)vs_sys_madvise(page, locked_len, MADV_DONTDUMP);
    (void)vs_sys_madvise(page, locked_len, MADV_WIPEONFORK);

    memcpy(page, snap.payload_ct, payload_len);
    memcpy(page + payload_len, snap.payload_tag, 16U);

    int rc = vs_chacha20_poly1305_open_in_place(
        payload_key,
        snap.payload_nonce,
        (const uint8_t *)info, (size_t)info_len,
        page, payload_len
    );
    vs_secure_zero(payload_key, sizeof(payload_key));
    vs_secure_zero(info, sizeof(info));

    if (rc != 0) {
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        VS_EMIT_ERR(ERR_AEAD);
        return 3;
    }

    /* 8. Decrypt protected `.text` kernel in-place strictly under W^X (RW -> RX -> execute -> RW -> wipe). */
    int kernel_tag = 0;
#if (VS_POLICY_FLAGS & VS_POL_ENCRYPT_TEXT)
    uint8_t *code_page = (uint8_t *)vs_sys_mmap(NULL, locked_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code_page == MAP_FAILED) {
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        return 4;
    }
    (void)vs_sys_mlock(code_page, locked_len);
    (void)vs_sys_madvise(code_page, locked_len, MADV_DONTDUMP);
    (void)vs_sys_madvise(code_page, locked_len, MADV_WIPEONFORK);

    memcpy(code_page, snap.code_ct, code_len);
    memcpy(code_page + code_len, snap.code_tag, 16U);

    int code_rc = vs_chacha20_poly1305_open_in_place(
        code_key,
        snap.code_nonce,
        (const uint8_t *)code_info, (size_t)code_info_len,
        code_page, code_len
    );
    vs_secure_zero(code_key, sizeof(code_key));
    vs_secure_zero(code_info, sizeof(code_info));

    if (code_rc != 0) {
        vs_secure_zero(code_page, locked_len);
        (void)vs_sys_munlock(code_page, locked_len);
        (void)vs_sys_munmap(code_page, locked_len);
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        VS_EMIT_ERR(ERR_AEAD);
        return 3;
    }

    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        uint64_t t_end_ns = 0ULL;
        if (vs_sys_clock_mono_ns(&t_end_ns) != 0 ||
            t_end_ns < t_start_ns ||
            (t_end_ns - t_start_ns) > ((uint64_t)VS_TIMING_BUDGET_MS * 1000000ULL)) {
            vs_secure_zero(code_page, locked_len);
            (void)vs_sys_munlock(code_page, locked_len);
            (void)vs_sys_munmap(code_page, locked_len);
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)vs_sys_munlock(page, locked_len);
            (void)vs_sys_munmap(page, locked_len);
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    __builtin___clear_cache((char *)code_page, (char *)code_page + code_len);
    if (vs_sys_mprotect(code_page, locked_len, PROT_READ | PROT_EXEC) != 0L) {
        vs_secure_zero(code_page, locked_len);
        (void)vs_sys_munlock(code_page, locked_len);
        (void)vs_sys_munmap(code_page, locked_len);
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        return 4;
    }

    vs_kernel_fn_t kernel_fn = (vs_kernel_fn_t)(uintptr_t)(code_page + code_entry_offset);
    kernel_tag = kernel_fn(page, payload_len);

    int wipe_failed = 0;
    if ((VS_POLICY_FLAGS & VS_POL_WIPE_AFTER_EXEC) != 0U) {
        if (vs_sys_mprotect(code_page, locked_len, PROT_READ | PROT_WRITE) == 0L) {
            vs_secure_zero(code_page, locked_len);
        } else {
            wipe_failed = 1;
        }
    }
    (void)vs_sys_munlock(code_page, locked_len);
    (void)vs_sys_munmap(code_page, locked_len);
    if (wipe_failed) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        VS_EMIT_ERR(ERR_SECURITY);
        return 4;
    }
#else
    vs_secure_zero(code_key, sizeof(code_key));
    vs_secure_zero(code_info, sizeof(code_info));
    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        uint64_t t_end_ns = 0ULL;
        if (vs_sys_clock_mono_ns(&t_end_ns) != 0 ||
            t_end_ns < t_start_ns ||
            (t_end_ns - t_start_ns) > ((uint64_t)VS_TIMING_BUDGET_MS * 1000000ULL)) {
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)vs_sys_munlock(page, locked_len);
            (void)vs_sys_munmap(page, locked_len);
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }
    kernel_tag = vs_plain_kernel_fallback(page, payload_len);
#endif

    uint8_t payload_sha[32];
    if (vs_sha256(page, payload_len, payload_sha) != 0) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)vs_sys_munlock(page, locked_len);
        (void)vs_sys_munmap(page, locked_len);
        return 3;
    }
    char payload_sha_hex[65];
    vs_hex_encode(payload_sha, 32U, payload_sha_hex);

    char j1[32], j2[24], j3[24], j4[32], j5[8];
    VS_DECODE_STR(j1, JSON_PART_1);
    VS_DECODE_STR(j2, JSON_PART_2);
    VS_DECODE_STR(j3, JSON_PART_3);
    VS_DECODE_STR(j4, JSON_PART_4);
    VS_DECODE_STR(j5, JSON_PART_5);

    char out_line[320];
    size_t op = 0U;
    vs_append_bytes(out_line, sizeof(out_line), &op, j1, VS_S_JSON_PART_1_LEN);
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, dumpable);
    vs_append_bytes(out_line, sizeof(out_line), &op, j2, VS_S_JSON_PART_2_LEN);
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, kernel_tag);
    vs_append_bytes(out_line, sizeof(out_line), &op, j3, VS_S_JSON_PART_3_LEN);
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, encrypt_text);
    vs_append_bytes(out_line, sizeof(out_line), &op, j4, VS_S_JSON_PART_4_LEN);
    vs_append_bytes(out_line, sizeof(out_line), &op, payload_sha_hex, 64U);
    vs_append_bytes(out_line, sizeof(out_line), &op, j5, VS_S_JSON_PART_5_LEN);
    /* Wipe and unmap decrypted payload BEFORE writing JSON stdout, and ignore SIGPIPE so closed pipe exits cleanly with status 4. */
    vs_secure_zero(&snap, sizeof(snap));
    vs_secure_zero(page, locked_len);
    (void)vs_sys_munlock(page, locked_len);
    (void)vs_sys_munmap(page, locked_len);
    (void)signal(SIGPIPE, SIG_IGN);

    int w_rc = vs_sys_write_all_fd(1, out_line, op);

    vs_secure_zero(out_line, sizeof(out_line));
    vs_secure_zero(j1, sizeof(j1));
    vs_secure_zero(j2, sizeof(j2));
    vs_secure_zero(j3, sizeof(j3));
    vs_secure_zero(j4, sizeof(j4));
    vs_secure_zero(j5, sizeof(j5));
    vs_secure_zero(payload_sha, sizeof(payload_sha));
    vs_secure_zero(payload_sha_hex, sizeof(payload_sha_hex));
    return (w_rc == 0) ? 0 : 4;
}
