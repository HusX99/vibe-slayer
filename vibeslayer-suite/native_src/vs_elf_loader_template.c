#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vs_build_cfg.h"
#include "vs_util.h"
#include "vs_syscall.h"
#include "vs_runtime_guards.h"
#include "vibeslayer.h"

#define VS_MAX_ELF_BYTES (128ULL * 1024ULL * 1024ULL)

typedef struct __attribute__((packed)) {
    uint8_t magic[8];           /* Per-build random 8-byte tag */
    uint32_t policy_flags;      /* XOR-masked with VS_META_MASK_32 */
    uint32_t reserved;          /* Authenticated zero */
    uint64_t cipher_len;        /* XOR-masked with VS_META_MASK_64 */
    uint8_t nonce[12];
    uint8_t tag[16];
    uint8_t asset_id_enc[64];
    uint8_t asset_id_len;       /* XOR-masked with VS_META_MASK_8 (1..63) */
    uint8_t pad[3];             /* Authenticated zero */
} vs_elf_trailer_t;

typedef char vs_trailer_size_check[(sizeof(vs_elf_trailer_t) == 120U) ? 1 : -1];

/* Per-build randomized `.rodata` anchor for deterministic `.rodata` tamper verification. */
__attribute__((used, section(".rodata"), aligned(16)))
const volatile uint8_t vs_rodata_integrity_anchor[32] = VS_RODATA_ANCHOR_INIT;

/* Per-build randomized `.text` anchor for deterministic `.text` tamper verification. */
__attribute__((noinline, used))
int vs_text_integrity_anchor(uint32_t seed) {
    volatile uint32_t x = seed ^ VS_TEXT_ANCHOR_C1;
    x = (x << 11) | (x >> 21);
    x += VS_TEXT_ANCHOR_C2;
    x ^= (x >> 15);
    x *= VS_TEXT_ANCHOR_C3;
    return (int)(x & 0x7FFFFFFFU);
}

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

static size_t vs_page_align(size_t n) {
    if (n == 0U) return 4096U;
    if (n > SIZE_MAX - 4095U) return 0U;
    return (n + 4095U) & ~(size_t)4095U;
}

static int vs_verify_trailer_magic(const uint8_t magic[8]) {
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

static int vs_pread_exact(int fd, uint8_t *dst, size_t len, int64_t off) {
    size_t done = 0U;
    while (done < len) {
        long r = vs_sys_pread64(fd, dst + done, len - done, off + (int64_t)done);
        if (r < 0L) {
            if (r == -EINTR) continue;
            return -1;
        }
        if (r == 0L) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int vs_write_exact(int fd, const uint8_t *src, size_t len) {
    size_t done = 0U;
    while (done < len) {
        long w = vs_sys_write(fd, src + done, len - done);
        if (w < 0L) {
            if (w == -EINTR) continue;
            return -1;
        }
        if (w == 0L) return -1;
        done += (size_t)w;
    }
    return 0;
}

static int vs_parse_fd_arg(const char *s) {
    if (!s || s[0] == '\0') return -1;
    int val = 0;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        if (val > 10000) return -1;
        val = val * 10 + (int)(s[i] - '0');
    }
    return (val >= 3 && val <= 1024) ? val : -1;
}

int main(int argc, char **argv) {
    vs_guard_early_lockdown();
    if (argc < 0) {
        return vs_text_integrity_anchor((uint32_t)vs_rodata_integrity_anchor[0]);
    }
    /* Fail closed before accepting any lease key if PR_SET_DUMPABLE=0 was denied or did not take effect. */
    if (vs_sys_prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0L) {
        return 4;
    }

    /* 1. Active pre-lease runtime guards -> cryptographically folded into HKDF. */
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

    /* 2. Parse optional `--vs-verify-only` + lease key (--stdin, --vs-lease-fd <fd>, or argv when !STDIN_ONLY). */
    int arg_idx = 1;
    int verify_only = 0;
    if (arg_idx < argc) {
        char flag_verify[24];
        VS_DECODE_STR(flag_verify, FLAG_VERIFY_ONLY);
        if (strcmp(argv[arg_idx], flag_verify) == 0) {
            verify_only = 1;
            arg_idx++;
        }
        vs_secure_zero(flag_verify, sizeof(flag_verify));
    }

    if (arg_idx >= argc) {
        VS_EMIT_ERR(ERR_MISSING);
        return 2;
    }

    char flag_stdin[16], flag_fd[24], flag_lease[24];
    VS_DECODE_STR(flag_stdin, FLAG_STDIN);
    VS_DECODE_STR(flag_fd, FLAG_LEASE_FD);
    VS_DECODE_STR(flag_lease, FLAG_LEASE_ARG);

    int mode_stdin = (strcmp(argv[arg_idx], flag_stdin) == 0);
    int mode_fd = (strcmp(argv[arg_idx], flag_fd) == 0);
    int mode_arg_flag = (strcmp(argv[arg_idx], flag_lease) == 0);

    vs_secure_zero(flag_stdin, sizeof(flag_stdin));
    vs_secure_zero(flag_fd, sizeof(flag_fd));
    vs_secure_zero(flag_lease, sizeof(flag_lease));

    if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U && !mode_stdin && !mode_fd) {
        for (int i = arg_idx; i < argc; i++) {
            vs_secure_zero(argv[i], strlen(argv[i]));
        }
        VS_EMIT_ERR(ERR_MISSING);
        return 2;
    }

    uint8_t lease_key[32];
    int dec_rc = -1;
    int forward_idx = arg_idx + 1;

    if (mode_stdin) {
        char line[128];
        int rlen = vs_read_line_unbuffered(0, line, sizeof(line));
        if (rlen <= 0) {
            vs_secure_zero(line, sizeof(line));
            VS_EMIT_ERR(ERR_MISSING);
            return 2;
        }
        dec_rc = vs_hex_decode(line, lease_key, 32U);
        vs_secure_zero(line, sizeof(line));
        forward_idx = arg_idx + 1;
    } else if (mode_fd) {
        if (arg_idx + 1 >= argc) {
            VS_EMIT_ERR(ERR_MISSING);
            return 2;
        }
        int lfd = vs_parse_fd_arg(argv[arg_idx + 1]);
        if (lfd < 0) {
            VS_EMIT_ERR(ERR_MALFORMED);
            return 2;
        }
        char line[128];
        int rlen = vs_read_line_unbuffered(lfd, line, sizeof(line));
        (void)vs_sys_close(lfd);
        if (rlen <= 0) {
            vs_secure_zero(line, sizeof(line));
            VS_EMIT_ERR(ERR_MISSING);
            return 2;
        }
        dec_rc = vs_hex_decode(line, lease_key, 32U);
        vs_secure_zero(line, sizeof(line));
        forward_idx = arg_idx + 2;
    } else if (mode_arg_flag) {
        if (arg_idx + 1 >= argc) {
            VS_EMIT_ERR(ERR_MISSING);
            return 2;
        }
        size_t alen = strlen(argv[arg_idx + 1]);
        dec_rc = vs_hex_decode(argv[arg_idx + 1], lease_key, 32U);
        vs_secure_zero(argv[arg_idx + 1], alen);
        forward_idx = arg_idx + 2;
    } else {
        size_t alen = strlen(argv[arg_idx]);
        dec_rc = vs_hex_decode(argv[arg_idx], lease_key, 32U);
        vs_secure_zero(argv[arg_idx], alen);
        forward_idx = arg_idx + 1;
    }

    if (dec_rc != 32) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        VS_EMIT_ERR(ERR_MALFORMED);
        return 2;
    }

    if (forward_idx < argc && strcmp(argv[forward_idx], "--") == 0) {
        forward_idx++;
    }

    /* 3. Timing guard start + post-lease anti-debug & anti-instrumentation re-checks. */
    uint64_t t_start_ns = 0ULL;
    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        if (vs_sys_clock_mono_ns(&t_start_ns) != 0) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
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

    /* 4. Live self-measurement of loader PT_LOAD RX + pure PF_R segments. */
    uint8_t rx_hash[32];
    uint8_t ro_hash[32];
    int bind_ro = ((VS_POLICY_FLAGS & VS_POL_BIND_RODATA) != 0U) ? 1 : 0;
    if (vs_measure_elf_segments(NULL, 0U, rx_hash, ro_hash, bind_ro) != 0) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    /* 5. Cryptographic guard interlock digest folded into HKDF-SHA256. */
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

    /* 6. Read appended trailer & encrypted target ELF from `/proc/self/exe` via raw syscalls. */
    char exe_path[32];
    VS_DECODE_STR(exe_path, PROC_EXE);
    long exe_fd = vs_sys_openat(AT_FDCWD, exe_path, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(exe_path, sizeof(exe_path));
    if (exe_fd < 0L) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    long file_size = vs_sys_lseek((int)exe_fd, 0, SEEK_END);
    if (file_size <= (long)sizeof(vs_elf_trailer_t)) {
        (void)vs_sys_close((int)exe_fd);
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    vs_elf_trailer_t tr;
    memset(&tr, 0, sizeof(tr));
    if (vs_pread_exact(
            (int)exe_fd, (uint8_t *)&tr, sizeof(tr),
            (int64_t)file_size - (int64_t)sizeof(tr)
        ) != 0) {
        (void)vs_sys_close((int)exe_fd);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }
    uint32_t tr_policy = tr.policy_flags ^ VS_META_MASK_32;
    uint64_t tr_cipher_len = tr.cipher_len ^ VS_META_MASK_64;
    uint8_t tr_asset_len = (uint8_t)(tr.asset_id_len ^ VS_META_MASK_8);
    uint8_t pad_or = (uint8_t)(tr.pad[0] | tr.pad[1] | tr.pad[2]);

    if (!vs_verify_trailer_magic(tr.magic) ||
        tr.reserved != 0U ||
        pad_or != 0U ||
        tr_policy != VS_POLICY_FLAGS ||
        tr_cipher_len < 64ULL ||
        tr_cipher_len > VS_MAX_ELF_BYTES ||
        tr_cipher_len > (uint64_t)file_size - (uint64_t)sizeof(tr) ||
        tr_asset_len == 0U || tr_asset_len >= sizeof(tr.asset_id_enc)) {
        (void)vs_sys_close((int)exe_fd);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    /* Single locked buffer holds `ciphertext || tag16` for zero-heap-copy in-place decryption (1x RAM). */
    size_t ct_len = (size_t)tr_cipher_len;
    size_t map_len = vs_page_align(ct_len + 16U);
    if (map_len == 0U) {
        (void)vs_sys_close((int)exe_fd);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 4;
    }

    uint8_t *work_buf = (uint8_t *)vs_sys_mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (work_buf == MAP_FAILED) {
        (void)vs_sys_close((int)exe_fd);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 4;
    }
    /* Best-effort mlock, MADV_DONTDUMP, and MADV_WIPEONFORK (kernel/rlimit may reject; decrypt continues). */
    (void)vs_sys_mlock(work_buf, map_len);
    (void)vs_sys_madvise(work_buf, map_len, MADV_DONTDUMP);
    (void)vs_sys_madvise(work_buf, map_len, MADV_WIPEONFORK);

    int64_t ct_off = (int64_t)file_size - (int64_t)sizeof(tr) - (int64_t)ct_len;
    int ct_read_rc = vs_pread_exact((int)exe_fd, work_buf, ct_len, ct_off);
    (void)vs_sys_close((int)exe_fd);
    if (ct_read_rc != 0) {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }
    memcpy(work_buf + ct_len, tr.tag, 16U);

    /* 7. Derive 256-bit ELF key bound to (lease_key, asset_id, rx_hex, ro_hex, guard_hex). */
    char asset_id[64];
#if VS_OBF_STRINGS
    vs_deobf_str_ex(asset_id, tr.asset_id_enc, tr_asset_len, VS_ASSET_KEY, VS_ASSET_MUL, VS_ASSET_ADD);
#else
    memcpy(asset_id, tr.asset_id_enc, tr_asset_len);
    asset_id[tr_asset_len] = '\0';
#endif

    char dom_loader[32];
    VS_DECODE_STR(dom_loader, DOM_ELF_LOADER);
    char info[320];
    int info_len = vs_build_kdf_info(
        info, sizeof(info),
        dom_loader, VS_S_DOM_ELF_LOADER_LEN,
        asset_id, tr_asset_len,
        rx_hex, ro_hex, guard_hex
    );
    vs_secure_zero(dom_loader, sizeof(dom_loader));
    vs_secure_zero(rx_hex, sizeof(rx_hex));
    vs_secure_zero(ro_hex, sizeof(ro_hex));
    vs_secure_zero(guard_hex, sizeof(guard_hex));

    if (info_len <= 0 || (size_t)info_len >= sizeof(info)) {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(asset_id, sizeof(asset_id));
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    uint8_t elf_key[32];
    int hkdf_rc = vs_hkdf_sha256_32(
        lease_key, 32U,
        (const uint8_t *)asset_id, tr_asset_len,
        (const uint8_t *)info, (size_t)info_len,
        elf_key
    );
    vs_secure_zero(lease_key, sizeof(lease_key));
    vs_secure_zero(asset_id, sizeof(asset_id));

    if (hkdf_rc != 0) {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        vs_secure_zero(elf_key, sizeof(elf_key));
        vs_secure_zero(info, sizeof(info));
        vs_secure_zero(&tr, sizeof(tr));
        return 3;
    }

    /* 8. Decrypt full target ELF64 strictly in-place inside locked, non-dumpable RAM. */
    int open_rc = vs_chacha20_poly1305_open_in_place(
        elf_key,
        tr.nonce,
        (const uint8_t *)info, (size_t)info_len,
        work_buf, ct_len
    );
    vs_secure_zero(elf_key, sizeof(elf_key));
    vs_secure_zero(info, sizeof(info));
    vs_secure_zero(&tr, sizeof(tr));

    if (open_rc != 0 ||
        work_buf[0] != 0x7FU || work_buf[1] != 'E' ||
        work_buf[2] != 'L' || work_buf[3] != 'F') {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        VS_EMIT_ERR(ERR_AEAD);
        return 3;
    }

    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        uint64_t t_end_ns = 0ULL;
        if (vs_sys_clock_mono_ns(&t_end_ns) != 0 ||
            t_end_ns < t_start_ns ||
            (t_end_ns - t_start_ns) > ((uint64_t)VS_TIMING_BUDGET_MS * 1000000ULL)) {
            vs_secure_zero(work_buf, map_len);
            (void)vs_sys_munlock(work_buf, map_len);
            (void)vs_sys_munmap(work_buf, map_len);
            VS_EMIT_ERR(ERR_SECURITY);
            return 4;
        }
    }

    if (verify_only) {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        return 0;
    }

    /*
     * 9. Execute decrypted target ELF strictly from sealed execute-only anonymous RAM:
     *    - Try `MFD_EXEC` first (Linux >= 6.3 `vm.memfd_noexec=1` compatible), falling back on `-EINVAL`.
     *    - `fchmod(mfd, 0100)` strips owner read permission BEFORE `F_ADD_SEALS` + `execveat` so Linux
     *      `would_dump()` enforces `PR_SET_DUMPABLE=0` across `execveat` (blocking same-UID `/proc/<pid>/exe`
     *      & `/proc/<pid>/mem` reads and `ptrace(PTRACE_ATTACH)` on the decrypted target ELF!).
     */
    long mfd = vs_sys_memfd_create("", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC);
    if (mfd == -EINVAL) {
        mfd = vs_sys_memfd_create("", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    }
    if (mfd < 0L) {
        vs_secure_zero(work_buf, map_len);
        (void)vs_sys_munlock(work_buf, map_len);
        (void)vs_sys_munmap(work_buf, map_len);
        return 4;
    }

    int w_rc = vs_write_exact((int)mfd, work_buf, ct_len);
    vs_secure_zero(work_buf, map_len);
    (void)vs_sys_munlock(work_buf, map_len);
    (void)vs_sys_munmap(work_buf, map_len);

    if (w_rc != 0) {
        (void)vs_sys_close((int)mfd);
        return 4;
    }

    /* Execute-only memfd (`0100`) enforces non-dumpable (`dumpable=0`) in the wrapped child process. */
    if (vs_sys_fchmod((int)mfd, 0100U) != 0L) {
        (void)vs_sys_close((int)mfd);
        return 4;
    }

    long seal_rc = vs_sys_fcntl(
        (int)mfd, F_ADD_SEALS,
        (long)(F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)
    );
    if (seal_rc != 0L) {
        (void)vs_sys_close((int)mfd);
        return 4;
    }

    /* Build clean child argv & sanitized envp (strips LD_*, DYLD_*, GLIBC_TUNABLES, GCONV_PATH, etc.). */
    size_t child_argc = 1U + (size_t)((argc > forward_idx) ? (argc - forward_idx) : 0);
    char **child_argv = (char **)calloc(child_argc + 1U, sizeof(char *));
    if (!child_argv) {
        (void)vs_sys_close((int)mfd);
        return 4;
    }
    child_argv[0] = argv[0];
    for (int i = forward_idx; i < argc; i++) {
        child_argv[1 + (i - forward_idx)] = argv[i];
    }
    child_argv[child_argc] = NULL;

    size_t env_count = 0U;
    if (environ) {
        while (environ[env_count] != NULL) env_count++;
    }
    char **clean_envp = (char **)calloc(env_count + 1U, sizeof(char *));
    if (!clean_envp) {
        free(child_argv);
        (void)vs_sys_close((int)mfd);
        return 4;
    }
    size_t out_env = 0U;
    if (environ) {
        for (size_t i = 0U; i < env_count; i++) {
            if (!vs_is_child_strip_env(environ[i])) {
                clean_envp[out_env++] = environ[i];
            }
        }
    }
    clean_envp[out_env] = NULL;

    (void)vs_sys_execveat((int)mfd, "", child_argv, clean_envp, AT_EMPTY_PATH);

    free(clean_envp);
    free(child_argv);
    (void)vs_sys_close((int)mfd);
    return 4;
}
