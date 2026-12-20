#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vs_build_cfg.h"
#include "vs_util.h"
#include "vs_win_guards.h"
#include "vibeslayer.h"

#if defined(_MSC_VER)
#pragma pack(push, 1)
typedef struct {
#else
typedef struct __attribute__((packed)) {
#endif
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
#if defined(_MSC_VER)
#pragma pack(pop)
#endif

typedef char vs_blob_size_check[(sizeof(vs_embedded_blob_t) == 8352U) ? 1 : -1];

/*
 * Embedded sealed vault inside `.rdata`.
 * Located at build time via unique 24-byte (magic[8] + placeholder sentinel in payload_ct[0..15]),
 * then overwritten in-place with AEAD ciphertext so zero placeholder sentinel remains on disk.
 */
static const vs_embedded_blob_t VS_SEALED_BLOB = {
    VS_BLOB_MAGIC_INIT,
    0U,
    0U,
    0U,
    0U,
    { 0U },
    { 0U },
    { 0U },
    { 0U },
    { 0U },
    0U,
    { 0U },
    VS_BLOB_PLACEHOLDER_INIT,
    { 0U }
};

static const uint8_t vs_rodata_integrity_anchor[32] = VS_RODATA_ANCHOR_INIT;

#if defined(_MSC_VER)
__declspec(noinline)
#else
__attribute__((noinline, used))
#endif
int vs_text_integrity_anchor(uint32_t x) {
    volatile uint32_t c1 = VS_TEXT_ANCHOR_C1;
    uint32_t a = x ^ c1;
    a = (a << 7) | (a >> 25);
    a = (a + VS_TEXT_ANCHOR_C2) * VS_TEXT_ANCHOR_C3;
    return (int)(a & 0x7fffffffU);
}

typedef int (*vs_kernel_fn_t)(const uint8_t *unsealed_cfg, size_t len);

/* Narrow no-CFG invocation wrapper exclusively for the AEAD-authenticated W^X PIC kernel buffer. */
static VS_WIN_NO_CFG int vs_win_call_kernel(vs_kernel_fn_t kfn, const uint8_t *unsealed_cfg, size_t len) {
    return kfn(unsealed_cfg, len);
}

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
    vs_win_early_lockdown();
    if (argc < 0) {
        const uint8_t * volatile ap = vs_rodata_integrity_anchor;
        return vs_text_integrity_anchor((uint32_t)ap[0]);
    }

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
        tok_preload = vs_win_guard_anti_preload(critical_fns, 5U);
        if (tok_preload != VS_TOK_ANTI_PRELOAD) {
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_pre = vs_win_guard_anti_debug(VS_TOK_ANTI_DEBUG_PRE, 1);
        if (tok_dbg_pre != VS_TOK_ANTI_DEBUG_PRE) {
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        tok_inst = vs_win_guard_anti_instrumentation();
        if (tok_inst != VS_TOK_ANTI_INSTRUMENT) {
            return 4;
        }
    }

    char flag_stdin[16];
    VS_DECODE_STR(flag_stdin, FLAG_STDIN);
    int use_stdin = (argc >= 2 && strcmp(argv[1], flag_stdin) == 0);
    vs_secure_zero(flag_stdin, sizeof(flag_stdin));

    if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U && !use_stdin) {
        return 2;
    }

    char lease_hex[128];
    memset(lease_hex, 0, sizeof(lease_hex));
    int lease_ok = 0;

    if (use_stdin) {
        int line_len = vs_win_read_line_handle(GetStdHandle(STD_INPUT_HANDLE), lease_hex, sizeof(lease_hex));
        if (line_len == 64) {
            lease_ok = 1;
        }
    } else if (argc >= 2 && argv[1] && strlen(argv[1]) == 64U) {
        memcpy(lease_hex, argv[1], 64U);
        lease_hex[64] = '\0';
        vs_secure_zero(argv[1], 64U);
        lease_ok = 1;
    } else if (argc < 2) {
        return 2;
    }

    if (!lease_ok) {
        vs_secure_zero(lease_hex, sizeof(lease_hex));
        return 2;
    }

    uint8_t lease_key[32];
    if (vs_hex_decode(lease_hex, lease_key, sizeof(lease_key)) != 32) {
        vs_secure_zero(lease_hex, sizeof(lease_hex));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 2;
    }
    vs_secure_zero(lease_hex, sizeof(lease_hex));

    uint64_t t_start_ns = 0ULL;
    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        t_start_ns = vs_win_now_ns();
        if (t_start_ns == 0ULL) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            return 4;
        }
    }

    /*
     * Snapshot VS_SEALED_BLOB via a local volatile pointer indirection so `-O2` (both Clang-MSVC
     * and MinGW GCC) cannot constant-fold the placeholder zero fields or dead-strip the symbol,
     * while keeping VS_SEALED_BLOB as plain `static const` inside read-only `.rdata`.
     */
    const uint8_t * volatile blob_addr = (const uint8_t *)&VS_SEALED_BLOB;
    const volatile uint8_t *blob_src = (const volatile uint8_t *)blob_addr;
    vs_embedded_blob_t snap;
    uint8_t *snap_dst = (uint8_t *)&snap;
    for (size_t i = 0U; i < sizeof(snap); i++) {
        snap_dst[i] = blob_src[i];
    }

    uint32_t policy_flags = snap.policy_flags ^ VS_META_MASK_32;
    uint32_t payload_len = snap.payload_len ^ VS_META_MASK_32;
    uint32_t code_len = snap.code_len ^ VS_META_MASK_32;
    uint32_t code_entry_off = snap.code_entry_offset ^ VS_META_MASK_32;
    uint8_t asset_len = (uint8_t)(snap.asset_id_len ^ VS_META_MASK_8);
    uint8_t res_or = 0U;
    for (size_t i = 0U; i < sizeof(snap.reserved); i++) res_or |= snap.reserved[i];

    int encrypt_text = ((policy_flags & VS_POL_ENCRYPT_TEXT) != 0U) ? 1 : 0;
    int bind_rodata = ((policy_flags & VS_POL_BIND_RODATA) != 0U) ? 1 : 0;

    if (!vs_verify_blob_magic(snap.magic) ||
        policy_flags != VS_POLICY_FLAGS ||
        res_or != 0U ||
        payload_len == 0U || payload_len > sizeof(snap.payload_ct) ||
        asset_len == 0U || asset_len >= sizeof(snap.asset_id_enc) ||
        (encrypt_text && (code_len == 0U || code_len > sizeof(snap.code_ct) || code_entry_off >= code_len)) ||
        (!encrypt_text && (code_len != 0U || code_entry_off != 0U))) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }
#if defined(_M_ARM64) || defined(__aarch64__)
    if (encrypt_text && (code_entry_off & 3U) != 0U) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }
#endif

    uint8_t rx_hash[32], ro_hash[32];
    if (vs_win_measure_pe_segments((const uint8_t *)blob_addr, sizeof(VS_SEALED_BLOB), bind_rodata, rx_hash, ro_hash) != 0) {
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_post = vs_win_guard_anti_debug(VS_TOK_ANTI_DEBUG_POST, 0);
        if (tok_dbg_post != VS_TOK_ANTI_DEBUG_POST) {
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        if (vs_win_guard_anti_instrumentation() != VS_TOK_ANTI_INSTRUMENT) {
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        uint64_t t_end_ns = vs_win_now_ns();
        uint64_t budget_ns = (uint64_t)VS_TIMING_BUDGET_MS * 1000000ULL;
        if (t_end_ns == 0ULL || t_end_ns < t_start_ns || (budget_ns > 0ULL && (t_end_ns - t_start_ns) > budget_ns)) {
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    uint32_t tok_ro = bind_rodata ? VS_TOK_BIND_RODATA : 0U;
    uint32_t tok_enc = encrypt_text ? VS_TOK_ENCRYPT_TEXT : 0U;
    uint32_t tok_stdin = ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U) ? VS_TOK_STDIN_ONLY : 0U;

    char rx_hex[65], ro_hex[65], guard_hex[65];
    vs_hex_encode(rx_hash, 32U, rx_hex);
    vs_hex_encode(ro_hash, 32U, ro_hex);
    vs_compute_guard_digest_hex(
        VS_POLICY_FLAGS,
        tok_preload, tok_dbg_pre, tok_inst, tok_ro, tok_enc, tok_stdin, tok_dbg_post,
        guard_hex
    );
    vs_secure_zero(rx_hash, sizeof(rx_hash));
    vs_secure_zero(ro_hash, sizeof(ro_hash));

    char asset_id[64];
#if VS_OBF_STRINGS
    vs_deobf_str_ex(asset_id, snap.asset_id_enc, asset_len, VS_ASSET_KEY, VS_ASSET_MUL, VS_ASSET_ADD);
#else
    memcpy(asset_id, snap.asset_id_enc, asset_len);
    asset_id[asset_len] = '\0';
#endif

    char dom_elf[32], dom_code[32];
    VS_DECODE_STR(dom_elf, DOM_NATIVE_ELF);
    VS_DECODE_STR(dom_code, DOM_NATIVE_CODE);

    char info[320];
    size_t info_len = 0U;
    vs_append_bytes(info, sizeof(info), &info_len, dom_elf, VS_S_DOM_NATIVE_ELF_LEN);
    vs_append_bytes(info, sizeof(info), &info_len, asset_id, asset_len);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, rx_hex, 64U);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, ro_hex, 64U);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, guard_hex, 64U);

    char code_info[340];
    size_t code_info_len = 0U;
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, dom_code, VS_S_DOM_NATIVE_CODE_LEN);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, asset_id, asset_len);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, "|", 1U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, rx_hex, 64U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, "|", 1U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, ro_hex, 64U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, "|", 1U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, guard_hex, 64U);
    vs_append_bytes(code_info, sizeof(code_info), &code_info_len, "|", 1U);
    code_info_len += vs_fmt_i32(code_info + code_info_len, sizeof(code_info) - code_info_len, (int)code_entry_off);

    vs_secure_zero(dom_elf, sizeof(dom_elf));
    vs_secure_zero(dom_code, sizeof(dom_code));
    vs_secure_zero(rx_hex, sizeof(rx_hex));
    vs_secure_zero(ro_hex, sizeof(ro_hex));
    vs_secure_zero(guard_hex, sizeof(guard_hex));

    uint8_t payload_key[32], code_key[32];
    int hkdf_rc = vs_hkdf_sha256_32(
        lease_key, 32U,
        (const uint8_t *)asset_id, asset_len,
        (const uint8_t *)info, info_len,
        payload_key
    );
    int code_hkdf_rc = 0;
    if (hkdf_rc == 0 && encrypt_text) {
        code_hkdf_rc = vs_hkdf_sha256_32(
            lease_key, 32U,
            (const uint8_t *)asset_id, asset_len,
            (const uint8_t *)code_info, code_info_len,
            code_key
        );
    } else {
        memset(code_key, 0, sizeof(code_key));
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

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t page_sz = (si.dwPageSize >= 4096U) ? (size_t)si.dwPageSize : 4096U;
    size_t locked_len = ((payload_len + 16U) + page_sz - 1U) & ~(page_sz - 1U);

    uint8_t *page = (uint8_t *)VirtualAlloc(NULL, locked_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) {
        vs_secure_zero(payload_key, sizeof(payload_key));
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        return 4;
    }
    /* Best-effort VirtualLock (process working-set quota may reject; decrypt continues). */
    (void)VirtualLock(page, locked_len);

    memcpy(page, snap.payload_ct, payload_len);
    memcpy(page + payload_len, snap.payload_tag, 16U);

    int rc = vs_chacha20_poly1305_open_in_place(
        payload_key,
        snap.payload_nonce,
        (const uint8_t *)info, info_len,
        page, payload_len
    );
    vs_secure_zero(payload_key, sizeof(payload_key));
    vs_secure_zero(info, sizeof(info));

    if (rc != 0) {
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(code_info, sizeof(code_info));
        vs_secure_zero(&snap, sizeof(snap));
        vs_secure_zero(page, locked_len);
        (void)VirtualUnlock(page, locked_len);
        (void)VirtualFree(page, 0U, MEM_RELEASE);
        return 3;
    }

    int kernel_tag = 0;
    if (encrypt_text) {
        size_t code_map_len = ((code_len + 16U) + page_sz - 1U) & ~(page_sz - 1U);
        uint8_t *code_page = (uint8_t *)VirtualAlloc(NULL, code_map_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!code_page) {
            vs_secure_zero(code_key, sizeof(code_key));
            vs_secure_zero(code_info, sizeof(code_info));
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)VirtualUnlock(page, locked_len);
            (void)VirtualFree(page, 0U, MEM_RELEASE);
            return 4;
        }
        (void)VirtualLock(code_page, code_map_len);
        memcpy(code_page, snap.code_ct, code_len);
        memcpy(code_page + code_len, snap.code_tag, 16U);

        int code_rc = vs_chacha20_poly1305_open_in_place(
            code_key,
            snap.code_nonce,
            (const uint8_t *)code_info, code_info_len,
            code_page, code_len
        );
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(code_info, sizeof(code_info));

        if (code_rc != 0) {
            vs_secure_zero(code_page, code_map_len);
            (void)VirtualUnlock(code_page, code_map_len);
            (void)VirtualFree(code_page, 0U, MEM_RELEASE);
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)VirtualUnlock(page, locked_len);
            (void)VirtualFree(page, 0U, MEM_RELEASE);
            return 3;
        }
        /* Zero trailing 16-byte AEAD tag slot before transitioning to RX */
        vs_secure_zero(code_page + code_len, 16U);

        DWORD old_prot = 0U;
        if (!VirtualProtect(code_page, code_map_len, PAGE_EXECUTE_READ, &old_prot)) {
            vs_secure_zero(code_page, code_map_len);
            (void)VirtualUnlock(code_page, code_map_len);
            (void)VirtualFree(code_page, 0U, MEM_RELEASE);
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)VirtualUnlock(page, locked_len);
            (void)VirtualFree(page, 0U, MEM_RELEASE);
            return 4;
        }
        (void)FlushInstructionCache(GetCurrentProcess(), code_page, code_len);
        vs_win_mark_cfg_valid_target(code_page, code_map_len, (size_t)code_entry_off);

        vs_kernel_fn_t kfn = (vs_kernel_fn_t)(uintptr_t)(code_page + code_entry_off);
        kernel_tag = vs_win_call_kernel(kfn, page, payload_len);

        int wipe_failed = 0;
        if ((VS_POLICY_FLAGS & VS_POL_WIPE_AFTER_EXEC) != 0U) {
            if (VirtualProtect(code_page, code_map_len, PAGE_READWRITE, &old_prot)) {
                vs_secure_zero(code_page, code_map_len);
            } else {
                wipe_failed = 1;
            }
        }
        (void)VirtualUnlock(code_page, code_map_len);
        (void)VirtualFree(code_page, 0U, MEM_RELEASE);
        if (wipe_failed) {
            vs_secure_zero(&snap, sizeof(snap));
            vs_secure_zero(page, locked_len);
            (void)VirtualUnlock(page, locked_len);
            (void)VirtualFree(page, 0U, MEM_RELEASE);
            return 4;
        }
    } else {
        vs_secure_zero(code_key, sizeof(code_key));
        vs_secure_zero(code_info, sizeof(code_info));
        /* Non-encrypted-code fallback tag (FNV-1a parity with Linux native template). */
        uint32_t acc = 2166136261U;
        for (size_t i = 0U; i < payload_len; i++) {
            acc ^= (uint32_t)page[i];
            acc *= 16777619U;
        }
        kernel_tag = (int)(acc & 0x7fffffffU);
    }

    uint8_t payload_sha[32];
    int sha_rc = vs_sha256(page, payload_len, payload_sha);
    vs_secure_zero(&snap, sizeof(snap));
    vs_secure_zero(page, locked_len);
    (void)VirtualUnlock(page, locked_len);
    (void)VirtualFree(page, 0U, MEM_RELEASE);
    if (sha_rc != 0) {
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
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, 0);
    vs_append_bytes(out_line, sizeof(out_line), &op, j2, VS_S_JSON_PART_2_LEN);
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, kernel_tag);
    vs_append_bytes(out_line, sizeof(out_line), &op, j3, VS_S_JSON_PART_3_LEN);
    op += vs_fmt_i32(out_line + op, sizeof(out_line) - op, encrypt_text);
    vs_append_bytes(out_line, sizeof(out_line), &op, j4, VS_S_JSON_PART_4_LEN);
    vs_append_bytes(out_line, sizeof(out_line), &op, payload_sha_hex, 64U);
    vs_append_bytes(out_line, sizeof(out_line), &op, j5, VS_S_JSON_PART_5_LEN);

    int w_rc = vs_win_write_all_handle(GetStdHandle(STD_OUTPUT_HANDLE), out_line, op);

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
