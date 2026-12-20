#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "vs_build_cfg.h"
#include "vs_util.h"
#include "vs_macos_guards.h"
#include "vibeslayer.h"

/*
 * Sealed macOS Mach-O 64-bit binary loader (`v2.5.0`).
 *
 * Payload storage:
 *   Embedded inside a per-build randomized `__DATA,<VS_MAC_PAYLOAD_SEC>` section created at link
 *   time (`-Wl,-sectcreate,__DATA,<sec>,<file>`), patched in-place before `codesign --force --sign -`.
 *   Zero trailing bytes after `__LINKEDIT` so `codesign --verify --deep --strict` and Apple Silicon
 *   AMFI succeed cleanly.
 *
 * Runtime guarantees:
 * 1. Zero plaintext target Mach-O bytes on disk statically.
 * 2. `__RESTRICT,__restrict` + constructor(101) `DYLD_*` check + `PT_DENY_ATTACH` + `sysctl` `P_TRACED`
 *    + Mach breakpoint port check + `_dyld_image_count` allowlist + `mach_vm_region` RWX check folded
 *    into HKDF-SHA256 along with live `__TEXT,__text` / `__TEXT,__const` hashes.
 * 3. `--vs-verify-only` requires `mlock` and authenticates/validates the Mach-O header strictly in
 *    locked RAM without touching disk.
 * 4. Execution masks `SIGINT`/`SIGTERM`/`SIGHUP` across the staging window, writes into an exclusive
 *    `0700` temp directory (`mkdtemp` + pinned `openat`), spawns with `posix_spawn` (restoring the
 *    caller's signal mask in the child and stripping `DYLD_*` / `LD_*` / `Malloc*`), immediately
 *    unlinks `app` + `rmdir` on successful spawn (without overwriting the mapped vnode to avoid
 *    `CS_KILL`), and performs best-effort zero-overwrite + unlink on failure paths before waiting.
 */

#define VS_MAX_MACHO_BYTES (128ULL * 1024ULL * 1024ULL)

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
} vs_mac_trailer_t;

typedef char vs_mac_trailer_size_check[(sizeof(vs_mac_trailer_t) == 120U) ? 1 : -1];

__attribute__((section("__TEXT,__const"), used))
static const uint8_t vs_rodata_integrity_anchor[32] = VS_RODATA_ANCHOR_INIT;

__attribute__((noinline, used))
int vs_text_integrity_anchor(uint32_t x) {
    volatile uint32_t c1 = VS_TEXT_ANCHOR_C1;
    uint32_t a = x ^ c1;
    a = (a << 7) | (a >> 25);
    a = (a + VS_TEXT_ANCHOR_C2) * VS_TEXT_ANCHOR_C3;
    return (int)(a & 0x7fffffffU);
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

static int vs_write_fd_exact(int fd, const uint8_t *src, size_t len) {
    size_t done = 0U;
    while (done < len) {
        ssize_t w = write(fd, src + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        done += (size_t)w;
    }
    return 0;
}

static volatile sig_atomic_t g_vs_mac_child_pid = 0;

static void vs_mac_forward_sig(int sig) {
    pid_t p = (pid_t)g_vs_mac_child_pid;
    if (p > 0) {
        (void)kill(p, sig);
    }
}

static void vs_wipe_and_unlinkat(int dir_fd, const char *name, size_t len) {
    if (dir_fd >= 0) {
        int fd = openat(dir_fd, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            uint8_t zeros[4096];
            memset(zeros, 0, sizeof(zeros));
            size_t rem = len;
            while (rem > 0U) {
                size_t chunk = (rem > sizeof(zeros)) ? sizeof(zeros) : rem;
                ssize_t w = write(fd, zeros, chunk);
                if (w <= 0) break;
                rem -= (size_t)w;
            }
            (void)close(fd);
        }
        (void)unlinkat(dir_fd, name, 0);
    }
}

static int vs_mac_is_child_strip_env(const char *entry) {
    if (!entry) return 1;
    size_t len = strlen(entry);
    if (vs_mac_is_hostile_env_entry(entry, len)) return 1;

    char p_ld[8], p_benv[12], p_env[8], p_ifs[8], p_node[16], p_py[12], p_rb[12], p_pl[12], p_jt[24];
    VS_DECODE_STR(p_ld, CENV_LD_);
    VS_DECODE_STR(p_benv, CENV_BASH_ENV);
    VS_DECODE_STR(p_env, CENV_ENV);
    VS_DECODE_STR(p_ifs, CENV_IFS);
    VS_DECODE_STR(p_node, WIN_ENV_NODE_OPTIONS);
    VS_DECODE_STR(p_py, CENV_PYTHON);
    VS_DECODE_STR(p_rb, CENV_RUBYOPT);
    VS_DECODE_STR(p_pl, CENV_PERL5OPT);
    VS_DECODE_STR(p_jt, CENV_JAVA_TOOL);

    int strip =
        (len >= VS_S_CENV_LD__LEN && memcmp(entry, p_ld, VS_S_CENV_LD__LEN) == 0) ||
        (len >= VS_S_CENV_BASH_ENV_LEN && memcmp(entry, p_benv, VS_S_CENV_BASH_ENV_LEN) == 0) ||
        (len >= VS_S_CENV_ENV_LEN && memcmp(entry, p_env, VS_S_CENV_ENV_LEN) == 0) ||
        (len >= VS_S_CENV_IFS_LEN && memcmp(entry, p_ifs, VS_S_CENV_IFS_LEN) == 0) ||
        (len >= VS_S_WIN_ENV_NODE_OPTIONS_LEN && memcmp(entry, p_node, VS_S_WIN_ENV_NODE_OPTIONS_LEN) == 0) ||
        (len >= VS_S_CENV_PYTHON_LEN && memcmp(entry, p_py, VS_S_CENV_PYTHON_LEN) == 0) ||
        (len >= VS_S_CENV_RUBYOPT_LEN && memcmp(entry, p_rb, VS_S_CENV_RUBYOPT_LEN) == 0) ||
        (len >= VS_S_CENV_PERL5OPT_LEN && memcmp(entry, p_pl, VS_S_CENV_PERL5OPT_LEN) == 0) ||
        (len >= VS_S_CENV_JAVA_TOOL_LEN && memcmp(entry, p_jt, VS_S_CENV_JAVA_TOOL_LEN) == 0);

    vs_secure_zero(p_ld, sizeof(p_ld));
    vs_secure_zero(p_benv, sizeof(p_benv));
    vs_secure_zero(p_env, sizeof(p_env));
    vs_secure_zero(p_ifs, sizeof(p_ifs));
    vs_secure_zero(p_node, sizeof(p_node));
    vs_secure_zero(p_py, sizeof(p_py));
    vs_secure_zero(p_rb, sizeof(p_rb));
    vs_secure_zero(p_pl, sizeof(p_pl));
    vs_secure_zero(p_jt, sizeof(p_jt));
    return strip;
}

int main(int argc, char **argv) {
    vs_mac_early_lockdown();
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
        tok_preload = vs_mac_guard_anti_preload(critical_fns, 5U);
        if (tok_preload != VS_TOK_ANTI_PRELOAD) return 4;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_pre = vs_mac_guard_anti_debug(VS_TOK_ANTI_DEBUG_PRE);
        if (tok_dbg_pre != VS_TOK_ANTI_DEBUG_PRE) return 4;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        tok_inst = vs_mac_guard_anti_instrumentation();
        if (tok_inst != VS_TOK_ANTI_INSTRUMENT) return 4;
    }

    char flag_stdin[16], flag_fd[24], flag_lease[16], flag_verify[24];
    VS_DECODE_STR(flag_stdin, FLAG_STDIN);
    VS_DECODE_STR(flag_fd, FLAG_LEASE_FD);
    VS_DECODE_STR(flag_lease, FLAG_LEASE_ARG);
    VS_DECODE_STR(flag_verify, FLAG_VERIFY_ONLY);

    int lease_fd = -1;
    int close_lease_fd = 0;
    int verify_only = 0;
    int child_arg_start = argc;
    char lease_hex[128];
    memset(lease_hex, 0, sizeof(lease_hex));
    int got_lease_arg = 0;

    int arg_idx = 1;
    if (arg_idx < argc && strcmp(argv[arg_idx], flag_verify) == 0) {
        verify_only = 1;
        arg_idx++;
    }

    if (arg_idx < argc && strcmp(argv[arg_idx], flag_stdin) == 0) {
        lease_fd = STDIN_FILENO;
        arg_idx++;
        if (arg_idx < argc && strcmp(argv[arg_idx], "--") == 0) arg_idx++;
        child_arg_start = arg_idx;
    } else if (arg_idx + 1 < argc && strcmp(argv[arg_idx], flag_fd) == 0) {
        lease_fd = vs_parse_fd_arg(argv[arg_idx + 1]);
        if (lease_fd < 0) {
            vs_secure_zero(flag_stdin, sizeof(flag_stdin));
            vs_secure_zero(flag_fd, sizeof(flag_fd));
            vs_secure_zero(flag_lease, sizeof(flag_lease));
            vs_secure_zero(flag_verify, sizeof(flag_verify));
            return 2;
        }
        close_lease_fd = 1;
        arg_idx += 2;
        if (arg_idx < argc && strcmp(argv[arg_idx], "--") == 0) arg_idx++;
        child_arg_start = arg_idx;
    } else if (arg_idx + 1 < argc && strcmp(argv[arg_idx], flag_lease) == 0) {
        if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U) {
            vs_secure_zero(flag_stdin, sizeof(flag_stdin));
            vs_secure_zero(flag_fd, sizeof(flag_fd));
            vs_secure_zero(flag_lease, sizeof(flag_lease));
            vs_secure_zero(flag_verify, sizeof(flag_verify));
            return 2;
        }
        size_t alen = strlen(argv[arg_idx + 1]);
        if (alen == 64U) {
            memcpy(lease_hex, argv[arg_idx + 1], 64U);
            lease_hex[64] = '\0';
            vs_secure_zero(argv[arg_idx + 1], 64U);
            got_lease_arg = 1;
        }
        arg_idx += 2;
        if (arg_idx < argc && strcmp(argv[arg_idx], "--") == 0) arg_idx++;
        child_arg_start = arg_idx;
    } else if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U) {
        vs_secure_zero(flag_stdin, sizeof(flag_stdin));
        vs_secure_zero(flag_fd, sizeof(flag_fd));
        vs_secure_zero(flag_lease, sizeof(flag_lease));
        vs_secure_zero(flag_verify, sizeof(flag_verify));
        return 2;
    } else if (arg_idx < argc && strlen(argv[arg_idx]) == 64U) {
        memcpy(lease_hex, argv[arg_idx], 64U);
        lease_hex[64] = '\0';
        vs_secure_zero(argv[arg_idx], 64U);
        got_lease_arg = 1;
        arg_idx++;
        if (arg_idx < argc && strcmp(argv[arg_idx], "--") == 0) arg_idx++;
        child_arg_start = arg_idx;
    } else {
        vs_secure_zero(flag_stdin, sizeof(flag_stdin));
        vs_secure_zero(flag_fd, sizeof(flag_fd));
        vs_secure_zero(flag_lease, sizeof(flag_lease));
        vs_secure_zero(flag_verify, sizeof(flag_verify));
        return 2;
    }

    vs_secure_zero(flag_stdin, sizeof(flag_stdin));
    vs_secure_zero(flag_fd, sizeof(flag_fd));
    vs_secure_zero(flag_lease, sizeof(flag_lease));
    vs_secure_zero(flag_verify, sizeof(flag_verify));

    if (lease_fd >= 0) {
        int r = vs_mac_read_line_unbuffered(lease_fd, lease_hex, sizeof(lease_hex));
        if (close_lease_fd) (void)close(lease_fd);
        if (r != 64) {
            vs_secure_zero(lease_hex, sizeof(lease_hex));
            return 2;
        }
        got_lease_arg = 1;
    }

    uint8_t lease_key[32];
    if (!got_lease_arg || vs_hex_decode(lease_hex, lease_key, sizeof(lease_key)) != 32) {
        vs_secure_zero(lease_hex, sizeof(lease_hex));
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 2;
    }
    vs_secure_zero(lease_hex, sizeof(lease_hex));

    uint64_t t_start_ns = 0ULL;
    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        t_start_ns = vs_mac_now_ns();
        if (t_start_ns == 0ULL) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            return 4;
        }
    }

    int bind_rodata = ((VS_POLICY_FLAGS & VS_POL_BIND_RODATA) != 0U) ? 1 : 0;
    uint8_t rx_hash[32], ro_hash[32];
    if (vs_mac_measure_macho_segments(NULL, 0U, bind_rodata, rx_hash, ro_hash) != 0) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_post = vs_mac_guard_anti_debug(VS_TOK_ANTI_DEBUG_POST);
        if (tok_dbg_post != VS_TOK_ANTI_DEBUG_POST) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        if (vs_mac_guard_anti_instrumentation() != VS_TOK_ANTI_INSTRUMENT) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_TIMING_GUARD) != 0U) {
        uint64_t t_end_ns = vs_mac_now_ns();
        uint64_t budget_ns = (uint64_t)VS_TIMING_BUDGET_MS * 1000000ULL;
        if (t_end_ns == 0ULL || t_end_ns < t_start_ns || (budget_ns > 0ULL && (t_end_ns - t_start_ns) > budget_ns)) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    uint32_t tok_ro = bind_rodata ? VS_TOK_BIND_RODATA : 0U;
    uint32_t tok_enc = ((VS_POLICY_FLAGS & VS_POL_ENCRYPT_TEXT) != 0U) ? VS_TOK_ENCRYPT_TEXT : 0U;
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

    /* Locate embedded sealed payload + 120-byte trailer in `__DATA,<VS_MAC_PAYLOAD_SEC>` */
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0U);
    unsigned long sec_size = 0UL;
    const uint8_t *sec_data = mh ? getsectiondata(mh, "__DATA", VS_MAC_PAYLOAD_SEC_NAME, &sec_size) : NULL;
    if (!sec_data || sec_size <= sizeof(vs_mac_trailer_t)) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    vs_mac_trailer_t tr;
    memcpy(&tr, sec_data + (sec_size - sizeof(tr)), sizeof(tr));
    uint32_t tr_policy = tr.policy_flags ^ VS_META_MASK_32;
    uint64_t tr_cipher_len = tr.cipher_len ^ VS_META_MASK_64;
    uint8_t tr_asset_len = (uint8_t)(tr.asset_id_len ^ VS_META_MASK_8);
    uint8_t pad_or = (uint8_t)(tr.pad[0] | tr.pad[1] | tr.pad[2]);

    if (!vs_verify_trailer_magic(tr.magic) ||
        tr.reserved != 0U ||
        pad_or != 0U ||
        tr_policy != VS_POLICY_FLAGS ||
        tr_cipher_len < 64ULL ||
        tr_cipher_len > VS_MAX_MACHO_BYTES ||
        tr_cipher_len != (uint64_t)sec_size - (uint64_t)sizeof(tr) ||
        tr_asset_len == 0U || tr_asset_len >= sizeof(tr.asset_id_enc)) {
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    size_t ct_len = (size_t)tr_cipher_len;
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0 && ps <= 65536) ? (size_t)ps : 16384U;
    size_t map_len = ((ct_len + 16U) + page_sz - 1U) & ~(page_sz - 1U);

    uint8_t *work_buf = (uint8_t *)mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (work_buf == MAP_FAILED) {
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 4;
    }
    int mlock_ok = (mlock(work_buf, map_len) == 0);
    if (verify_only && !mlock_ok) {
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        (void)munmap(work_buf, map_len);
        return 4;
    }
    memcpy(work_buf, sec_data, ct_len);
    memcpy(work_buf + ct_len, tr.tag, 16U);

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
    size_t info_len = 0U;
    vs_append_bytes(info, sizeof(info), &info_len, dom_loader, VS_S_DOM_ELF_LOADER_LEN);
    vs_append_bytes(info, sizeof(info), &info_len, asset_id, tr_asset_len);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, rx_hex, 64U);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, ro_hex, 64U);
    vs_append_bytes(info, sizeof(info), &info_len, "|", 1U);
    vs_append_bytes(info, sizeof(info), &info_len, guard_hex, 64U);

    vs_secure_zero(dom_loader, sizeof(dom_loader));
    vs_secure_zero(rx_hex, sizeof(rx_hex));
    vs_secure_zero(ro_hex, sizeof(ro_hex));
    vs_secure_zero(guard_hex, sizeof(guard_hex));

    uint8_t bin_key[32];
    int hkdf_rc = vs_hkdf_sha256_32(
        lease_key, 32U,
        (const uint8_t *)asset_id, tr_asset_len,
        (const uint8_t *)info, info_len,
        bin_key
    );
    vs_secure_zero(lease_key, sizeof(lease_key));
    vs_secure_zero(asset_id, sizeof(asset_id));

    int open_rc = -1;
    if (hkdf_rc == 0) {
        open_rc = vs_chacha20_poly1305_open_in_place(
            bin_key, tr.nonce,
            (const uint8_t *)info, info_len,
            work_buf, ct_len
        );
    }
    vs_secure_zero(bin_key, sizeof(bin_key));
    vs_secure_zero(info, sizeof(info));
    vs_secure_zero(&tr, sizeof(tr));

    /* Validate full Mach-O 64-bit header, executable filetype/CPU, and bounded LC_MAIN + __TEXT in locked RAM. */
    int macho_valid = 0;
    if (open_rc == 0 && ct_len >= sizeof(struct mach_header_64)) {
        struct mach_header_64 mh_t;
        memcpy(&mh_t, work_buf, sizeof(mh_t));
        if (mh_t.magic == MH_MAGIC_64 &&
            mh_t.filetype == MH_EXECUTE &&
            (mh_t.cputype == CPU_TYPE_ARM64 || mh_t.cputype == CPU_TYPE_X86_64) &&
            (size_t)mh_t.sizeofcmds <= ct_len - sizeof(mh_t)) {
            size_t pos = sizeof(mh_t);
            size_t end = sizeof(mh_t) + (size_t)mh_t.sizeofcmds;
            int cmds_ok = 1;
            int found_main = 0;
            int found_text = 0;
            for (uint32_t i = 0U; i < mh_t.ncmds; i++) {
                if (pos + sizeof(struct load_command) > end) { cmds_ok = 0; break; }
                struct load_command lcc;
                memcpy(&lcc, work_buf + pos, sizeof(lcc));
                if (lcc.cmdsize < sizeof(struct load_command) || (size_t)lcc.cmdsize > end - pos) {
                    cmds_ok = 0;
                    break;
                }
                if (lcc.cmd == LC_MAIN && lcc.cmdsize >= 24U) {
                    found_main = 1;
                } else if (lcc.cmd == LC_SEGMENT_64 && lcc.cmdsize >= sizeof(struct segment_command_64)) {
                    struct segment_command_64 sg;
                    memcpy(&sg, work_buf + pos, sizeof(sg));
                    if (strncmp(sg.segname, "__TEXT", 16U) == 0 && sg.filesize > 0ULL &&
                        sg.fileoff <= (uint64_t)ct_len && sg.filesize <= (uint64_t)ct_len - sg.fileoff) {
                        found_text = 1;
                    }
                }
                pos += (size_t)lcc.cmdsize;
            }
            if (cmds_ok && found_main && found_text) {
                macho_valid = 1;
            }
        }
    }
    if (!macho_valid) {
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        return 3;
    }

    if (verify_only) {
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        return 0;
    }

    /*
     * Stage decrypted Mach-O via pinned `dir_fd` (`O_DIRECTORY|O_NOFOLLOW`) inside exclusive 0700
     * `mkdtemp`, verify ownership via `fstat`, spawn with `posix_spawn`, and IMMEDIATELY unlink+rmdir
     * after `posix_spawn` returns 0 so no plaintext file remains on disk during child execution or SIGKILL.
     */
    /*
     * Block termination signals across the entire staging + posix_spawn window so a mid-staging
     * SIGINT/SIGTERM/SIGHUP cannot orphan the plaintext staged executable on disk.
     */
    sigset_t block_set, old_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGINT);
    sigaddset(&block_set, SIGTERM);
    sigaddset(&block_set, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &block_set, &old_set) != 0) {
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        return 4;
    }

    /*
     * Prefer macOS kernel-managed per-user temp directory (`_CS_DARWIN_USER_TEMP_DIR`, owned by euid, mode 0700)
     * so untrusted parent path renames cannot redirect `posix_spawn`; fall back to verified `/tmp`.
     */
    char user_tmp[PATH_MAX];
    const char *tmp_root = NULL;
    size_t cs_len = confstr(_CS_DARWIN_USER_TEMP_DIR, user_tmp, sizeof(user_tmp));
    if (cs_len > 1U && cs_len < sizeof(user_tmp) && user_tmp[0] == '/') {
        struct stat tst;
        if (lstat(user_tmp, &tst) == 0 && S_ISDIR(tst.st_mode) && tst.st_uid == geteuid()) {
            tmp_root = user_tmp;
        }
    }
    if (!tmp_root) {
        const char *env_tmp = getenv("TMPDIR");
        if (env_tmp && env_tmp[0] == '/') {
            struct stat tst;
            if (lstat(env_tmp, &tst) == 0 && S_ISDIR(tst.st_mode) &&
                (tst.st_uid == geteuid() || (tst.st_uid == 0 && (tst.st_mode & S_ISVTX) != 0))) {
                tmp_root = env_tmp;
            }
        }
    }
    if (!tmp_root) tmp_root = "/tmp";
    size_t tr_len = strlen(tmp_root);
    while (tr_len > 1U && tmp_root[tr_len - 1U] == '/') tr_len--;
    char dir_tmpl[PATH_MAX];
    if (tr_len + 24U >= sizeof(dir_tmpl)) {
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }
    memcpy(dir_tmpl, tmp_root, tr_len);
    memcpy(dir_tmpl + tr_len, "/vs-run-XXXXXX", 15U);
    if (!mkdtemp(dir_tmpl)) {
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }

    int dir_fd = open(dir_tmpl, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat dir_st;
    if (dir_fd < 0 || fstat(dir_fd, &dir_st) != 0 ||
        !S_ISDIR(dir_st.st_mode) || dir_st.st_uid != geteuid() || (dir_st.st_mode & 0777) != 0700) {
        if (dir_fd >= 0) (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }

    char bin_path[PATH_MAX];
    size_t dlen = strlen(dir_tmpl);
    if (dlen + 8U >= sizeof(bin_path)) {
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }
    memcpy(bin_path, dir_tmpl, dlen);
    memcpy(bin_path + dlen, "/app", 5U);

    int out_fd = openat(dir_fd, "app", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
    if (out_fd < 0) {
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        vs_secure_zero(work_buf, map_len);
        (void)munlock(work_buf, map_len);
        (void)munmap(work_buf, map_len);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }
    int w_ok = vs_write_fd_exact(out_fd, work_buf, ct_len);
    (void)close(out_fd);
    vs_secure_zero(work_buf, map_len);
    (void)munlock(work_buf, map_len);
    (void)munmap(work_buf, map_len);
    if (w_ok != 0) {
        vs_wipe_and_unlinkat(dir_fd, "app", ct_len);
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }

    int child_argc = (argc > child_arg_start) ? (argc - child_arg_start) : 0;
    char **child_argv = (char **)calloc((size_t)child_argc + 2U, sizeof(char *));
    char ***envp_ptr = _NSGetEnviron();
    size_t env_cnt = 0U;
    if (envp_ptr && *envp_ptr) {
        for (char **ep = *envp_ptr; *ep != NULL; ep++) env_cnt++;
    }
    char **child_env = (char **)calloc(env_cnt + 1U, sizeof(char *));
    if (!child_argv || !child_env) {
        free(child_argv);
        free(child_env);
        vs_wipe_and_unlinkat(dir_fd, "app", ct_len);
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }

    child_argv[0] = (argc > 0 && argv[0]) ? argv[0] : bin_path;
    for (int i = 0; i < child_argc; i++) {
        child_argv[i + 1] = argv[child_arg_start + i];
    }
    child_argv[child_argc + 1] = NULL;

    size_t eo = 0U;
    if (envp_ptr && *envp_ptr) {
        for (char **ep = *envp_ptr; *ep != NULL; ep++) {
            if (!vs_mac_is_child_strip_env(*ep)) {
                child_env[eo++] = *ep;
            }
        }
    }
    child_env[eo] = NULL;

    posix_spawnattr_t sp_attr;
    int attr_ok = (posix_spawnattr_init(&sp_attr) == 0);
    if (attr_ok) {
        if (posix_spawnattr_setflags(&sp_attr, POSIX_SPAWN_SETSIGMASK) != 0 ||
            posix_spawnattr_setsigmask(&sp_attr, &old_set) != 0) {
            (void)posix_spawnattr_destroy(&sp_attr);
            attr_ok = 0;
        }
    }
    if (!attr_ok) {
        free(child_argv);
        free(child_env);
        vs_wipe_and_unlinkat(dir_fd, "app", ct_len);
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return 4;
    }

    pid_t pid = 0;
    int sp_rc = posix_spawn(&pid, bin_path, NULL, &sp_attr, child_argv, child_env);
    (void)posix_spawnattr_destroy(&sp_attr);
    free(child_argv);
    free(child_env);

    int exit_code = 4;
    if (sp_rc == 0) {
        /* Unlink immediately (XNU already mapped the vnode); do not overwrite while mapped to avoid CS_KILL. */
        int unlinked = 0;
        for (int attempt = 0; attempt < 5; attempt++) {
            if (unlinkat(dir_fd, "app", 0) == 0 || errno == ENOENT) {
                unlinked = 1;
                break;
            }
            if (errno != EBUSY && errno != EAGAIN && errno != EINTR) break;
            usleep(5000U);
        }
        if (unlinked) {
            (void)close(dir_fd);
            dir_fd = -1;
            (void)rmdir(dir_tmpl);
        } else {
            /* Do not wait indefinitely with plaintext still staged on disk: kill child, reap, unlink, fail closed. */
            (void)kill(pid, SIGKILL);
            int kst = 0;
            while (waitpid(pid, &kst, 0) < 0 && errno == EINTR) {}
            (void)unlinkat(dir_fd, "app", 0);
            (void)close(dir_fd);
            dir_fd = -1;
            (void)rmdir(dir_tmpl);
            (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
            return 4;
        }

        g_vs_mac_child_pid = (sig_atomic_t)pid;
        struct sigaction sa_fwd;
        memset(&sa_fwd, 0, sizeof(sa_fwd));
        sa_fwd.sa_handler = vs_mac_forward_sig;
        (void)sigaction(SIGINT, &sa_fwd, NULL);
        (void)sigaction(SIGTERM, &sa_fwd, NULL);
        (void)sigaction(SIGHUP, &sa_fwd, NULL);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);

        int status = 0;
        pid_t wr;
        while ((wr = waitpid(pid, &status, 0)) < 0 && errno == EINTR) {}
        g_vs_mac_child_pid = 0;
        if (wr == pid) {
            if (WIFEXITED(status)) {
                exit_code = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                exit_code = 128 + WTERMSIG(status);
            }
        }
    } else {
        vs_wipe_and_unlinkat(dir_fd, "app", ct_len);
        (void)close(dir_fd);
        (void)rmdir(dir_tmpl);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
    }

    return exit_code;
}
