#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vs_build_cfg.h"
#include "vs_util.h"
#include "vs_win_guards.h"
#include <bcrypt.h>
#include "vibeslayer.h"

/*
 * Sealed Windows PE64 binary loader (`v2.5.0`).
 *
 * File layout on disk:
 *   [ hardened PE64 loader stub ] [ AEAD-encrypted target PE64 ciphertext ] [ 120-byte trailer ]
 *
 * Runtime guarantees:
 * 1. Zero plaintext target PE64 bytes on disk statically (no imports, strings, or .text exposed).
 * 2. TLS pre-main lockdown + PEB/NtQuery/DR0-3 anti-debug + PEB Ldr System32 DLL allowlist +
 *    VirtualQuery RWX & API-hook checks folded into HKDF-SHA256 along with live `.text`/`.rdata` hashes.
 * 3. `--vs-verify-only` authenticates and validates the target PE64 header strictly in RAM
 *    (with best-effort `VirtualLock`) without touching disk.
 * 4. Execution writes the verified target into an owner-DACL-only private temp directory, spawns it
 *    with CreateProcessW (forwarding stdin/stdout/stderr and scrubbed env), waits for exit, and
 *    overwrites with zeros + deletes immediately on exit (failing closed if cleanup cannot complete).
 */

#define VS_MAX_PE_BYTES (128ULL * 1024ULL * 1024ULL)

#if defined(_MSC_VER)
#pragma pack(push, 1)
typedef struct {
#else
typedef struct __attribute__((packed)) {
#endif
    uint8_t magic[8];           /* Per-build random 8-byte tag */
    uint32_t policy_flags;      /* XOR-masked with VS_META_MASK_32 */
    uint32_t reserved;          /* Authenticated zero */
    uint64_t cipher_len;        /* XOR-masked with VS_META_MASK_64 */
    uint8_t nonce[12];
    uint8_t tag[16];
    uint8_t asset_id_enc[64];
    uint8_t asset_id_len;       /* XOR-masked with VS_META_MASK_8 (1..63) */
    uint8_t pad[3];             /* Authenticated zero */
} vs_pe_trailer_t;
#if defined(_MSC_VER)
#pragma pack(pop)
#endif

typedef char vs_pe_trailer_size_check[(sizeof(vs_pe_trailer_t) == 120U) ? 1 : -1];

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

static int vs_win_pread_exact(HANDLE h, uint8_t *dst, size_t len, uint64_t off) {
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) return -1;
    size_t done = 0U;
    while (done < len) {
        DWORD chunk = (len - done > 0x100000U) ? 0x100000U : (DWORD)(len - done);
        DWORD rd = 0U;
        if (!ReadFile(h, dst + done, chunk, &rd, NULL) || rd == 0U) return -1;
        done += (size_t)rd;
    }
    return 0;
}

static wchar_t g_vs_stage_dir[MAX_PATH * 2];
static wchar_t g_vs_stage_exe[MAX_PATH * 2];
static size_t g_vs_stage_len = 0U;
static HANDLE g_vs_child_job = NULL;
static HANDLE g_vs_child_proc = NULL;
static volatile LONG g_vs_stage_active = 0;
static volatile LONG g_vs_interrupted = 0;
static CRITICAL_SECTION g_vs_cancel_cs;
static int g_vs_cancel_cs_init = 0;

static int vs_win_write_file_exact(HANDLE h, const uint8_t *src, size_t len) {
    size_t done = 0U;
    while (done < len) {
        if (g_vs_interrupted != 0) return -1;
        DWORD chunk = (len - done > 0x100000U) ? 0x100000U : (DWORD)(len - done);
        DWORD wr = 0U;
        if (!WriteFile(h, src + done, chunk, &wr, NULL) || wr == 0U) return -1;
        done += (size_t)wr;
    }
    return 0;
}

static int vs_win_wipe_and_delete(const wchar_t *file_path, size_t len) {
    if (!file_path || file_path[0] == L'\0') return 0;
    int wiped = (len == 0U) ? 1 : 0;
    int deleted = 0;
    for (int attempt = 0; attempt < 10; attempt++) {
        if (!wiped) {
            HANDLE hf = CreateFileW(file_path, GENERIC_WRITE, 0U, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                uint8_t zeros[4096];
                memset(zeros, 0, sizeof(zeros));
                size_t rem = len;
                while (rem > 0U) {
                    DWORD chunk = (rem > sizeof(zeros)) ? (DWORD)sizeof(zeros) : (DWORD)rem;
                    DWORD wr = 0U;
                    if (!WriteFile(hf, zeros, chunk, &wr, NULL) || wr == 0U) break;
                    rem -= (size_t)wr;
                }
                CloseHandle(hf);
                if (rem == 0U) wiped = 1;
            } else {
                DWORD oerr = GetLastError();
                if (oerr == ERROR_FILE_NOT_FOUND || oerr == ERROR_PATH_NOT_FOUND) {
                    return 0;
                }
            }
        }
        if (DeleteFileW(file_path)) {
            deleted = 1;
            break;
        }
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            deleted = 1;
            break;
        }
        Sleep(20U);
    }
    return (wiped && deleted) ? 0 : -1;
}

BOOL WINAPI vs_win_ctrl_handler(DWORD ctrl_type) {
    InterlockedExchange(&g_vs_interrupted, 1);
    if (g_vs_cancel_cs_init) {
        EnterCriticalSection(&g_vs_cancel_cs);
        if (g_vs_child_job) {
            (void)TerminateJobObject(g_vs_child_job, 130U);
        }
        if (g_vs_child_proc) {
            (void)TerminateProcess(g_vs_child_proc, 130U);
        }
        LeaveCriticalSection(&g_vs_cancel_cs);
    }
    /* For Ctrl+C / Ctrl+Break, let main unwind, close open write/process handles, wipe stage_exe, and exit 130. */
    if ((ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) &&
        InterlockedCompareExchange(&g_vs_stage_active, 0, 0) != 0) {
        return TRUE;
    }
    /* For console close/logoff/shutdown, give main up to 1s to close handles and finish cleanup, then fallback. */
    for (int i = 0; i < 50 && InterlockedCompareExchange(&g_vs_stage_active, 0, 0) != 0; i++) {
        Sleep(20U);
    }
    if (g_vs_cancel_cs_init) {
        EnterCriticalSection(&g_vs_cancel_cs);
        if (InterlockedCompareExchange(&g_vs_stage_active, 0, 0) != 0) {
            (void)vs_win_wipe_and_delete(g_vs_stage_exe, g_vs_stage_len);
            if (g_vs_stage_dir[0] != L'\0') {
                (void)RemoveDirectoryW(g_vs_stage_dir);
            }
        }
        LeaveCriticalSection(&g_vs_cancel_cs);
    }
    return FALSE;
}

static int vs_win_is_child_env_blocked(const wchar_t *entry, size_t wlen) {
    char pfx[64];
    size_t clen = (wlen < sizeof(pfx) - 1U) ? wlen : (sizeof(pfx) - 1U);
    for (size_t i = 0U; i < clen; i++) {
        pfx[i] = (entry[i] < 128U) ? (char)entry[i] : '?';
    }
    pfx[clen] = '\0';

    char p_cor[8], p_coreclr[12], p_complus[12], p_dotnet[12], p_node[20], p_py[12];
    char p_jt[24], p_jo[20], p_rb[12], p_pl[12], p_el[16], p_ld[8], p_dyld[8], p_ssl[16], p_klog[20];
    VS_DECODE_STR(p_cor, CENV_COR_);
    VS_DECODE_STR(p_coreclr, CENV_CORECLR_);
    VS_DECODE_STR(p_complus, CENV_COMPLUS_);
    VS_DECODE_STR(p_dotnet, CENV_DOTNET_);
    VS_DECODE_STR(p_node, WIN_ENV_NODE_OPTIONS);
    VS_DECODE_STR(p_py, CENV_PYTHON);
    VS_DECODE_STR(p_jt, CENV_JAVA_TOOL);
    VS_DECODE_STR(p_jo, CENV_JAVA_OPT);
    VS_DECODE_STR(p_rb, CENV_RUBYOPT);
    VS_DECODE_STR(p_pl, CENV_PERL5OPT);
    VS_DECODE_STR(p_el, CENV_ELECTRON_);
    VS_DECODE_STR(p_ld, CENV_LD_);
    VS_DECODE_STR(p_dyld, CENV_DYLD_);
    VS_DECODE_STR(p_ssl, CENV_OPENSSL_);
    VS_DECODE_STR(p_klog, CENV_SSLKEYLOG);

    int blocked =
        vs_str_starts_with_ci(pfx, clen, p_cor, VS_S_CENV_COR__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_coreclr, VS_S_CENV_CORECLR__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_complus, VS_S_CENV_COMPLUS__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_dotnet, VS_S_CENV_DOTNET__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_node, VS_S_WIN_ENV_NODE_OPTIONS_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_py, VS_S_CENV_PYTHON_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_jt, VS_S_CENV_JAVA_TOOL_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_jo, VS_S_CENV_JAVA_OPT_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_rb, VS_S_CENV_RUBYOPT_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_pl, VS_S_CENV_PERL5OPT_LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_el, VS_S_CENV_ELECTRON__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_ld, VS_S_CENV_LD__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_dyld, VS_S_CENV_DYLD__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_ssl, VS_S_CENV_OPENSSL__LEN) ||
        vs_str_starts_with_ci(pfx, clen, p_klog, VS_S_CENV_SSLKEYLOG_LEN);

    vs_secure_zero(pfx, sizeof(pfx));
    vs_secure_zero(p_cor, sizeof(p_cor));
    vs_secure_zero(p_coreclr, sizeof(p_coreclr));
    vs_secure_zero(p_complus, sizeof(p_complus));
    vs_secure_zero(p_dotnet, sizeof(p_dotnet));
    vs_secure_zero(p_node, sizeof(p_node));
    vs_secure_zero(p_py, sizeof(p_py));
    vs_secure_zero(p_jt, sizeof(p_jt));
    vs_secure_zero(p_jo, sizeof(p_jo));
    vs_secure_zero(p_rb, sizeof(p_rb));
    vs_secure_zero(p_pl, sizeof(p_pl));
    vs_secure_zero(p_el, sizeof(p_el));
    vs_secure_zero(p_ld, sizeof(p_ld));
    vs_secure_zero(p_dyld, sizeof(p_dyld));
    vs_secure_zero(p_ssl, sizeof(p_ssl));
    vs_secure_zero(p_klog, sizeof(p_klog));
    return blocked;
}

static wchar_t *vs_win_build_scrubbed_env(size_t *out_wchars) {
    *out_wchars = 0U;
    LPWCH raw = GetEnvironmentStringsW();
    if (!raw) return NULL;
    size_t total = 1U;
    for (const wchar_t *p = raw; *p != L'\0'; ) {
        size_t l = wcslen(p);
        if (!vs_win_is_child_env_blocked(p, l)) {
            total += l + 1U;
        }
        p += l + 1U;
    }
    wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (total + 1U) * sizeof(wchar_t));
    if (!buf) {
        FreeEnvironmentStringsW(raw);
        return NULL;
    }
    size_t pos = 0U;
    for (const wchar_t *p = raw; *p != L'\0'; ) {
        size_t l = wcslen(p);
        if (!vs_win_is_child_env_blocked(p, l)) {
            memcpy(buf + pos, p, (l + 1U) * sizeof(wchar_t));
            pos += l + 1U;
        }
        p += l + 1U;
    }
    buf[pos++] = L'\0';
    FreeEnvironmentStringsW(raw);
    *out_wchars = pos;
    return buf;
}

/*
 * Skip `skip_tokens` arguments in Microsoft's UTF-16 `GetCommandLineW()` string (matching CRT argv
 * tokenization rules) so child arguments stay 100% lossless UTF-16 with zero ANSI code-page corruption
 * and zero shell32.dll dependency.
 */
static const wchar_t *vs_win_skip_wide_args(const wchar_t *wcmd, int skip_tokens) {
    if (!wcmd) return L"";
    const wchar_t *p = wcmd;
    for (int t = 0; t < skip_tokens; t++) {
        while (*p == L' ' || *p == L'\t') p++;
        if (*p == L'\0') return p;
        int in_quotes = 0;
        if (t == 0) {
            /* Program name uses simpler quoting rule: quotes toggle without backslash escaping. */
            while (*p != L'\0') {
                if (*p == L'"') {
                    in_quotes = !in_quotes;
                } else if (!in_quotes && (*p == L' ' || *p == L'\t')) {
                    break;
                }
                p++;
            }
        } else {
            while (*p != L'\0') {
                size_t bs = 0U;
                while (*p == L'\\') { bs++; p++; }
                if (*p == L'"') {
                    if ((bs & 1U) == 0U) {
                        if (in_quotes && p[1] == L'"') {
                            p += 2;
                            continue;
                        }
                        in_quotes = !in_quotes;
                    }
                    p++;
                    continue;
                }
                if (*p == L'\0' || (!in_quotes && (*p == L' ' || *p == L'\t'))) {
                    break;
                }
                p++;
            }
        }
    }
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

typedef DWORD (WINAPI *vs_get_temp_path2_w_fn)(DWORD, LPWSTR);

static VS_WIN_NO_CFG DWORD vs_win_call_get_temp_path2(vs_get_temp_path2_w_fn fn, DWORD cap, LPWSTR out) {
    return fn(cap, out);
}

static DWORD vs_win_get_safe_temp_dir(wchar_t *out, DWORD cap) {
    char s_kb[24], s_k32[24], s_tp2[24];
    VS_DECODE_STR(s_kb, WIN_DLL_KERNELBASE);
    VS_DECODE_STR(s_k32, WIN_DLL_KERNEL32);
    VS_DECODE_STR(s_tp2, WIN_API_GET_TEMP_PATH2);
    HMODULE mod = GetModuleHandleA(s_kb);
    vs_get_temp_path2_w_fn fn = mod ? (vs_get_temp_path2_w_fn)(uintptr_t)GetProcAddress(mod, s_tp2) : NULL;
    if (!fn) {
        HMODULE k32 = GetModuleHandleA(s_k32);
        if (k32) {
            fn = (vs_get_temp_path2_w_fn)(uintptr_t)GetProcAddress(k32, s_tp2);
        }
    }
    DWORD len = fn ? vs_win_call_get_temp_path2(fn, cap, out) : 0U;
    vs_secure_zero(s_kb, sizeof(s_kb));
    vs_secure_zero(s_k32, sizeof(s_k32));
    vs_secure_zero(s_tp2, sizeof(s_tp2));
    if (len == 0U) {
        len = GetTempPathW(cap, out);
    }
    if (len == 0U || len >= cap) return 0U;
    DWORD attrs = GetFileAttributesW(out);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return 0U;
    }
    return len;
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
        if (tok_preload != VS_TOK_ANTI_PRELOAD) return 4;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_pre = vs_win_guard_anti_debug(VS_TOK_ANTI_DEBUG_PRE, 1);
        if (tok_dbg_pre != VS_TOK_ANTI_DEBUG_PRE) return 4;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        tok_inst = vs_win_guard_anti_instrumentation();
        if (tok_inst != VS_TOK_ANTI_INSTRUMENT) return 4;
    }

    char flag_stdin[16], flag_lease[16], flag_verify[24];
    VS_DECODE_STR(flag_stdin, FLAG_STDIN);
    VS_DECODE_STR(flag_lease, FLAG_LEASE_ARG);
    VS_DECODE_STR(flag_verify, FLAG_VERIFY_ONLY);

    int use_stdin = 0;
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
        use_stdin = 1;
        arg_idx++;
        if (arg_idx < argc && strcmp(argv[arg_idx], "--") == 0) arg_idx++;
        child_arg_start = arg_idx;
    } else if (arg_idx + 1 < argc && strcmp(argv[arg_idx], flag_lease) == 0) {
        if ((VS_POLICY_FLAGS & VS_POL_STDIN_ONLY) != 0U) {
            vs_secure_zero(flag_stdin, sizeof(flag_stdin));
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
        vs_secure_zero(flag_lease, sizeof(flag_lease));
        vs_secure_zero(flag_verify, sizeof(flag_verify));
        return 2;
    }

    vs_secure_zero(flag_stdin, sizeof(flag_stdin));
    vs_secure_zero(flag_lease, sizeof(flag_lease));
    vs_secure_zero(flag_verify, sizeof(flag_verify));

    if (use_stdin) {
        int r = vs_win_read_line_handle(GetStdHandle(STD_INPUT_HANDLE), lease_hex, sizeof(lease_hex));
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
        t_start_ns = vs_win_now_ns();
        if (t_start_ns == 0ULL) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            return 4;
        }
    }

    int bind_rodata = ((VS_POLICY_FLAGS & VS_POL_BIND_RODATA) != 0U) ? 1 : 0;
    uint8_t rx_hash[32], ro_hash[32];
    if (vs_win_measure_pe_segments(NULL, 0U, bind_rodata, rx_hash, ro_hash) != 0) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        return 3;
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_DEBUG) != 0U) {
        tok_dbg_post = vs_win_guard_anti_debug(VS_TOK_ANTI_DEBUG_POST, 0);
        if (tok_dbg_post != VS_TOK_ANTI_DEBUG_POST) {
            vs_secure_zero(lease_key, sizeof(lease_key));
            vs_secure_zero(rx_hash, sizeof(rx_hash));
            vs_secure_zero(ro_hash, sizeof(ro_hash));
            return 4;
        }
    }

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) {
        if (vs_win_guard_anti_instrumentation() != VS_TOK_ANTI_INSTRUMENT) {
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

    wchar_t self_path[MAX_PATH * 2];
    DWORD plen = GetModuleFileNameW(NULL, self_path, (DWORD)(sizeof(self_path) / sizeof(self_path[0])));
    if (plen == 0U || plen >= (DWORD)(sizeof(self_path) / sizeof(self_path[0]))) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    HANDLE exe_h = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (exe_h == INVALID_HANDLE_VALUE) {
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    LARGE_INTEGER fsz_li;
    if (!GetFileSizeEx(exe_h, &fsz_li) || fsz_li.QuadPart <= (LONGLONG)sizeof(vs_pe_trailer_t)) {
        CloseHandle(exe_h);
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }
    uint64_t file_size = (uint64_t)fsz_li.QuadPart;

    vs_pe_trailer_t tr;
    memset(&tr, 0, sizeof(tr));
    if (vs_win_pread_exact(exe_h, (uint8_t *)&tr, sizeof(tr), file_size - (uint64_t)sizeof(tr)) != 0) {
        CloseHandle(exe_h);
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
        tr_cipher_len > VS_MAX_PE_BYTES ||
        tr_cipher_len > file_size - (uint64_t)sizeof(tr) ||
        tr_asset_len == 0U || tr_asset_len >= sizeof(tr.asset_id_enc)) {
        CloseHandle(exe_h);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }

    size_t ct_len = (size_t)tr_cipher_len;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t page_sz = (si.dwPageSize >= 4096U) ? (size_t)si.dwPageSize : 4096U;
    size_t map_len = ((ct_len + 16U) + page_sz - 1U) & ~(page_sz - 1U);

    uint8_t *work_buf = (uint8_t *)VirtualAlloc(NULL, map_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!work_buf) {
        CloseHandle(exe_h);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 4;
    }
    (void)VirtualLock(work_buf, map_len);

    uint64_t ct_off = file_size - (uint64_t)sizeof(tr) - (uint64_t)ct_len;
    int ct_rc = vs_win_pread_exact(exe_h, work_buf, ct_len, ct_off);
    CloseHandle(exe_h);
    if (ct_rc != 0) {
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        vs_secure_zero(&tr, sizeof(tr));
        vs_secure_zero(lease_key, sizeof(lease_key));
        vs_secure_zero(rx_hex, sizeof(rx_hex));
        vs_secure_zero(ro_hex, sizeof(ro_hex));
        vs_secure_zero(guard_hex, sizeof(guard_hex));
        return 3;
    }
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

    uint8_t pe_key[32];
    int hkdf_rc = vs_hkdf_sha256_32(
        lease_key, 32U,
        (const uint8_t *)asset_id, tr_asset_len,
        (const uint8_t *)info, info_len,
        pe_key
    );
    vs_secure_zero(lease_key, sizeof(lease_key));
    vs_secure_zero(asset_id, sizeof(asset_id));

    int open_rc = -1;
    if (hkdf_rc == 0) {
        open_rc = vs_chacha20_poly1305_open_in_place(
            pe_key, tr.nonce,
            (const uint8_t *)info, info_len,
            work_buf, ct_len
        );
    }
    vs_secure_zero(pe_key, sizeof(pe_key));
    vs_secure_zero(info, sizeof(info));
    vs_secure_zero(&tr, sizeof(tr));

    /* Validate full MZ + PE\0\0 + COFF + PE32+ optional header & section-table bounds in memory. */
    int pe_valid = 0;
    if (open_rc == 0 && ct_len >= 128U && work_buf[0] == 'M' && work_buf[1] == 'Z') {
        uint32_t lfanew = 0U;
        memcpy(&lfanew, work_buf + 60U, 4U);
        if (lfanew >= 64U && (size_t)lfanew <= ct_len - 24U &&
            work_buf[lfanew] == 'P' && work_buf[lfanew + 1U] == 'E' &&
            work_buf[lfanew + 2U] == 0U && work_buf[lfanew + 3U] == 0U) {
            uint16_t num_secs = 0U, opt_sz = 0U, chars = 0U;
            memcpy(&num_secs, work_buf + lfanew + 6U, 2U);
            memcpy(&opt_sz, work_buf + lfanew + 20U, 2U);
            memcpy(&chars, work_buf + lfanew + 22U, 2U);
            size_t hdr_end = (size_t)lfanew + 24U + (size_t)opt_sz;
            size_t secs_bytes = (size_t)num_secs * 40U;
            if (num_secs > 0U && opt_sz >= 240U && (chars & IMAGE_FILE_DLL) == 0U &&
                hdr_end <= ct_len && secs_bytes <= ct_len - hdr_end) {
                uint16_t opt_magic = 0U, subsys = 0U;
                uint32_t entry_rva = 0U;
                memcpy(&opt_magic, work_buf + lfanew + 24U, 2U);
                memcpy(&entry_rva, work_buf + lfanew + 24U + 16U, 4U);
                memcpy(&subsys, work_buf + lfanew + 24U + 68U, 2U);
                if (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && entry_rva != 0U &&
                    (subsys == 2U || subsys == 3U)) {
                    pe_valid = 1;
                }
            }
        }
    }

    if (open_rc != 0 || !pe_valid) {
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 3;
    }

    if (verify_only) {
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 0;
    }

    /* Stage decrypted PE64 inside an owner-only DACL private temp directory, execute with scrubbed env, then wipe+delete. */
    wchar_t tmp_base[MAX_PATH];
    DWORD tlen = vs_win_get_safe_temp_dir(tmp_base, (DWORD)(sizeof(tmp_base) / sizeof(tmp_base[0])));
    if (tlen == 0U || tlen >= MAX_PATH - 48U) {
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    PSECURITY_DESCRIPTOR sd = NULL;
    {
        HANDLE tok = NULL;
        LPWSTR sid_str = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            DWORD need = 0U;
            (void)GetTokenInformation(tok, TokenUser, NULL, 0U, &need);
            if (need > 0U && need <= 4096U) {
                PTOKEN_USER tu = (PTOKEN_USER)HeapAlloc(GetProcessHeap(), 0U, need);
                if (tu) {
                    if (GetTokenInformation(tok, TokenUser, tu, need, &need)) {
                        (void)ConvertSidToStringSidW(tu->User.Sid, &sid_str);
                    }
                    HeapFree(GetProcessHeap(), 0U, tu);
                }
            }
            CloseHandle(tok);
        }
        if (sid_str) {
            wchar_t sddl[256];
            const wchar_t *pre = L"D:P(A;OICI;GA;;;";
            size_t s = 0U;
            for (size_t i = 0U; pre[i] != L'\0' && s + 4U < 256U; i++) sddl[s++] = pre[i];
            for (size_t i = 0U; sid_str[i] != L'\0' && s + 3U < 256U; i++) sddl[s++] = sid_str[i];
            sddl[s++] = L')';
            sddl[s] = L'\0';
            LocalFree(sid_str);
            (void)ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL);
        }
    }
    if (!sd) {
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }
    sa.lpSecurityDescriptor = sd;

    uint8_t rnd[8];
    if (BCryptGenRandom(NULL, rnd, (ULONG)sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        LocalFree(sd);
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }
    char rnd_hex[17];
    vs_hex_encode(rnd, sizeof(rnd), rnd_hex);

    wchar_t stage_dir[MAX_PATH * 2];
    wchar_t stage_exe[MAX_PATH * 2];
    size_t sp = 0U;
    for (DWORD i = 0U; i < tlen && sp + 32U < (sizeof(stage_dir) / sizeof(stage_dir[0])); i++) stage_dir[sp++] = tmp_base[i];
    const char *pfx = "vs-run-";
    for (size_t i = 0U; pfx[i] != '\0'; i++) stage_dir[sp++] = (wchar_t)pfx[i];
    for (size_t i = 0U; i < 16U; i++) stage_dir[sp++] = (wchar_t)rnd_hex[i];
    stage_dir[sp] = L'\0';

    if (!CreateDirectoryW(stage_dir, &sa)) {
        LocalFree(sd);
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }

    memcpy(stage_exe, stage_dir, sp * sizeof(wchar_t));
    const wchar_t *leaf = L"\\app.exe";
    size_t ep = sp;
    for (size_t i = 0U; leaf[i] != L'\0'; i++) stage_exe[ep++] = leaf[i];
    stage_exe[ep] = L'\0';

    /* Install synchronized console Ctrl+C cleanup handler BEFORE writing any plaintext bytes to disk. */
    InitializeCriticalSection(&g_vs_cancel_cs);
    g_vs_cancel_cs_init = 1;
    memcpy(g_vs_stage_dir, stage_dir, (sp + 1U) * sizeof(wchar_t));
    memcpy(g_vs_stage_exe, stage_exe, (ep + 1U) * sizeof(wchar_t));
    g_vs_stage_len = ct_len;
    InterlockedExchange(&g_vs_stage_active, 1);
    if (!SetConsoleCtrlHandler(vs_win_ctrl_handler, TRUE)) {
        LocalFree(sd);
        InterlockedExchange(&g_vs_stage_active, 0);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        g_vs_stage_exe[0] = L'\0';
        g_vs_stage_dir[0] = L'\0';
        g_vs_stage_len = 0U;
        (void)RemoveDirectoryW(stage_dir);
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }

    HANDLE out_h = CreateFileW(
        stage_exe,
        GENERIC_WRITE,
        0U,
        &sa,
        CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN,
        NULL
    );
    LocalFree(sd);
    if (out_h == INVALID_HANDLE_VALUE) {
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        g_vs_stage_exe[0] = L'\0';
        g_vs_stage_dir[0] = L'\0';
        g_vs_stage_len = 0U;
        vs_secure_zero(work_buf, map_len);
        (void)VirtualUnlock(work_buf, map_len);
        (void)VirtualFree(work_buf, 0U, MEM_RELEASE);
        return 4;
    }

    int w_ok = vs_win_write_file_exact(out_h, work_buf, ct_len);
    CloseHandle(out_h);
    vs_secure_zero(work_buf, map_len);
    (void)VirtualUnlock(work_buf, map_len);
    (void)VirtualFree(work_buf, 0U, MEM_RELEASE);

    if (w_ok != 0 || g_vs_interrupted != 0) {
        int early_wipe = vs_win_wipe_and_delete(stage_exe, ct_len);
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        g_vs_stage_exe[0] = L'\0';
        g_vs_stage_dir[0] = L'\0';
        g_vs_stage_len = 0U;
        return (g_vs_interrupted != 0 && early_wipe == 0) ? 130 : 4;
    }

    /* Build lossless UTF-16 command line (Windows 32,767-wchar limit) directly from GetCommandLineW() tail */
    wchar_t *cmdline = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32768U * sizeof(wchar_t));
    if (!cmdline) {
        (void)vs_win_wipe_and_delete(stage_exe, ct_len);
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        return 4;
    }
    const wchar_t *wide_tail = (child_arg_start < argc)
        ? vs_win_skip_wide_args(GetCommandLineW(), child_arg_start)
        : L"";
    size_t tail_len = wcslen(wide_tail);
    size_t cp = 0U;
    if (ep + 3U + (tail_len > 0U ? 1U + tail_len : 0U) >= 32768U) {
        HeapFree(GetProcessHeap(), 0U, cmdline);
        (void)vs_win_wipe_and_delete(stage_exe, ct_len);
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        return 2;
    }
    cmdline[cp++] = L'"';
    memcpy(cmdline + cp, stage_exe, ep * sizeof(wchar_t));
    cp += ep;
    cmdline[cp++] = L'"';
    if (tail_len > 0U) {
        cmdline[cp++] = L' ';
        memcpy(cmdline + cp, wide_tail, tail_len * sizeof(wchar_t));
        cp += tail_len;
    }
    cmdline[cp] = L'\0';

    size_t env_wchars = 0U;
    wchar_t *clean_env = vs_win_build_scrubbed_env(&env_wchars);
    if (!clean_env) {
        HeapFree(GetProcessHeap(), 0U, cmdline);
        (void)vs_win_wipe_and_delete(stage_exe, ct_len);
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        return 4;
    }

    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
            CloseHandle(job);
            job = NULL;
        }
    }
    if (!job) {
        vs_secure_zero(clean_env, env_wchars * sizeof(wchar_t));
        HeapFree(GetProcessHeap(), 0U, clean_env);
        HeapFree(GetProcessHeap(), 0U, cmdline);
        (void)vs_win_wipe_and_delete(stage_exe, ct_len);
        (void)RemoveDirectoryW(stage_dir);
        InterlockedExchange(&g_vs_stage_active, 0);
        (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
        DeleteCriticalSection(&g_vs_cancel_cs);
        g_vs_cancel_cs_init = 0;
        return 4;
    }
    EnterCriticalSection(&g_vs_cancel_cs);
    g_vs_child_job = job;
    LeaveCriticalSection(&g_vs_cancel_cs);

    /* Restrict child handle inheritance strictly to valid standard streams (stdin/stdout/stderr). */
    HANDLE std_in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE std_out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE std_err = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE inherit_list[3];
    size_t inherit_cnt = 0U;
    HANDLE raw_std[3] = { std_in, std_out, std_err };
    HANDLE eff_std[3] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    for (size_t i = 0U; i < 3U; i++) {
        HANDLE h = raw_std[i];
        if (!h || h == INVALID_HANDLE_VALUE) continue;
        DWORD hflags = 0U;
        if (!GetHandleInformation(h, &hflags)) continue;
        if ((hflags & HANDLE_FLAG_INHERIT) == 0U) {
            (void)SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            if (!GetHandleInformation(h, &hflags) || (hflags & HANDLE_FLAG_INHERIT) == 0U) continue;
        }
        eff_std[i] = h;
        int dup = 0;
        for (size_t j = 0U; j < inherit_cnt; j++) {
            if (inherit_list[j] == h) { dup = 1; break; }
        }
        if (!dup) inherit_list[inherit_cnt++] = h;
    }

    STARTUPINFOEXW si_ex;
    PROCESS_INFORMATION pi;
    memset(&si_ex, 0, sizeof(si_ex));
    memset(&pi, 0, sizeof(pi));
    si_ex.StartupInfo.cb = sizeof(si_ex);
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdInput = eff_std[0];
    si_ex.StartupInfo.hStdOutput = eff_std[1];
    si_ex.StartupInfo.hStdError = eff_std[2];

    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    BOOL use_inherit = FALSE;
    int attr_failed = 0;
    DWORD create_flags = CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
    if (inherit_cnt > 0U) {
        SIZE_T attr_sz = 0U;
        (void)InitializeProcThreadAttributeList(NULL, 1U, 0U, &attr_sz);
        if (attr_sz > 0U) {
            attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0U, attr_sz);
            if (attr_list &&
                InitializeProcThreadAttributeList(attr_list, 1U, 0U, &attr_sz) &&
                UpdateProcThreadAttribute(
                    attr_list,
                    0U,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inherit_list,
                    inherit_cnt * sizeof(HANDLE),
                    NULL,
                    NULL
                )) {
                si_ex.lpAttributeList = attr_list;
                use_inherit = TRUE;
                create_flags |= EXTENDED_STARTUPINFO_PRESENT;
            } else {
                if (attr_list) {
                    HeapFree(GetProcessHeap(), 0U, attr_list);
                    attr_list = NULL;
                }
                attr_failed = 1;
            }
        } else {
            attr_failed = 1;
        }
    } else {
        si_ex.StartupInfo.cb = sizeof(STARTUPINFOW);
        si_ex.StartupInfo.dwFlags = 0U;
    }

    DWORD exit_code = 4U;
    if (!attr_failed && InterlockedCompareExchange(&g_vs_interrupted, 0, 0) == 0 &&
        CreateProcessW(stage_exe, cmdline, NULL, NULL, use_inherit, create_flags, clean_env, NULL, &si_ex.StartupInfo, &pi)) {
        EnterCriticalSection(&g_vs_cancel_cs);
        g_vs_child_proc = pi.hProcess;
        LeaveCriticalSection(&g_vs_cancel_cs);

        int launch_ok = (InterlockedCompareExchange(&g_vs_interrupted, 0, 0) == 0) ? 1 : 0;
        if (launch_ok && !AssignProcessToJobObject(job, pi.hProcess)) {
            launch_ok = 0;
        }
        if (launch_ok && InterlockedCompareExchange(&g_vs_interrupted, 0, 0) != 0) {
            launch_ok = 0;
        }
        if (launch_ok && ResumeThread(pi.hThread) == (DWORD)-1) {
            launch_ok = 0;
        }
        if (!launch_ok) {
            (void)TerminateProcess(pi.hProcess, 4U);
            WaitForSingleObject(pi.hProcess, 5000U);
            exit_code = 4U;
        } else {
            WaitForSingleObject(pi.hProcess, INFINITE);
            if (!GetExitCodeProcess(pi.hProcess, &exit_code)) {
                exit_code = 4U;
            }
        }
        EnterCriticalSection(&g_vs_cancel_cs);
        g_vs_child_proc = NULL;
        LeaveCriticalSection(&g_vs_cancel_cs);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (attr_list) {
        DeleteProcThreadAttributeList(attr_list);
        HeapFree(GetProcessHeap(), 0U, attr_list);
    }

    EnterCriticalSection(&g_vs_cancel_cs);
    g_vs_child_job = NULL;
    LeaveCriticalSection(&g_vs_cancel_cs);
    CloseHandle(job);
    vs_secure_zero(clean_env, env_wchars * sizeof(wchar_t));
    HeapFree(GetProcessHeap(), 0U, clean_env);
    HeapFree(GetProcessHeap(), 0U, cmdline);

    EnterCriticalSection(&g_vs_cancel_cs);
    int wipe_rc = vs_win_wipe_and_delete(stage_exe, ct_len);
    int rmdir_ok = RemoveDirectoryW(stage_dir) ? 1 : 0;
    if (!rmdir_ok) {
        DWORD derr = GetLastError();
        if (derr == ERROR_FILE_NOT_FOUND || derr == ERROR_PATH_NOT_FOUND) rmdir_ok = 1;
    }
    InterlockedExchange(&g_vs_stage_active, 0);
    g_vs_stage_exe[0] = L'\0';
    g_vs_stage_dir[0] = L'\0';
    g_vs_stage_len = 0U;
    LeaveCriticalSection(&g_vs_cancel_cs);
    (void)SetConsoleCtrlHandler(vs_win_ctrl_handler, FALSE);
    DeleteCriticalSection(&g_vs_cancel_cs);
    g_vs_cancel_cs_init = 0;
    if (wipe_rc != 0 || !rmdir_ok) {
        return 4;
    }
    if (g_vs_interrupted != 0) {
        return 130;
    }
    return (int)exit_code;
}
