#ifndef VIBESLAYER_WIN_GUARDS_H
#define VIBESLAYER_WIN_GUARDS_H

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif
#include "vs_util.h"
#include "vibeslayer.h"

/* Policy flags (must stay 100% bit-identical to vibeslayer-suite/src/products/native.js). */
#define VS_POL_ENCRYPT_TEXT      (1U << 0)
#define VS_POL_OBF_STRINGS       (1U << 1)
#define VS_POL_BIND_RODATA       (1U << 2)
#define VS_POL_ANTI_DEBUG        (1U << 3)
#define VS_POL_ANTI_PRELOAD      (1U << 4)
#define VS_POL_ANTI_INSTRUMENT   (1U << 5)
#define VS_POL_TIMING_GUARD      (1U << 6)
#define VS_POL_STDIN_ONLY        (1U << 7)
#define VS_POL_WIPE_AFTER_EXEC   (1U << 8)
#define VS_POL_DIRECT_SYSCALLS   (1U << 9)

#if VS_OBF_STRINGS
#define VS_DECODE_STR(dst, name) \
    vs_deobf_str_ex((dst), VS_S_##name, VS_S_##name##_LEN, VS_S_##name##_KEY, VS_S_##name##_MUL, VS_S_##name##_ADD)
#else
#define VS_DECODE_STR(dst, name) \
    do { \
        memcpy((dst), VS_S_##name, VS_S_##name##_LEN); \
        (dst)[VS_S_##name##_LEN] = '\0'; \
    } while (0)
#endif

#if defined(_MSC_VER)
#define VS_WIN_NO_CFG __declspec(noinline) __declspec(guard(nocf))
#else
#define VS_WIN_NO_CFG __attribute__((noinline))
#endif

#if defined(__clang__)
#define VS_WIN_NO_SSP __attribute__((no_stack_protector))
#else
#define VS_WIN_NO_SSP
#endif

static volatile uint32_t vs_win_preinit_env_ok = 0U;
static volatile uint32_t vs_win_tls_ran = 0U;
static volatile uint32_t vs_win_tls_invoked = 0U;

static inline void vs_put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void vs_put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline char vs_ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int vs_mem_contains_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (!hay || !needle || needle_len == 0U || hay_len < needle_len) return 0;
    for (size_t i = 0U; i + needle_len <= hay_len; i++) {
        size_t j = 0U;
        while (j < needle_len && vs_ascii_lower(hay[i + j]) == vs_ascii_lower(needle[j])) {
            j++;
        }
        if (j == needle_len) return 1;
    }
    return 0;
}

static inline int vs_str_starts_with_ci(const char *s, size_t slen, const char *pfx, size_t plen) {
    if (slen < plen) return 0;
    for (size_t i = 0U; i < plen; i++) {
        if (vs_ascii_lower(s[i]) != vs_ascii_lower(pfx[i])) return 0;
    }
    return 1;
}

static inline const uint8_t *vs_win_get_peb(void) {
#if defined(_M_X64) || defined(__x86_64__)
#if defined(_MSC_VER)
    return (const uint8_t *)(uintptr_t)__readgsqword(0x60U);
#else
    uint64_t peb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return (const uint8_t *)(uintptr_t)peb;
#endif
#elif defined(_M_ARM64) || defined(__aarch64__)
#if defined(_MSC_VER)
    const uint8_t *teb = (const uint8_t *)(uintptr_t)__readx18qword(0x30U);
#else
    uint64_t teb_val = 0ULL;
    __asm__ __volatile__("mov %0, x18" : "=r"(teb_val));
    const uint8_t *teb = (const uint8_t *)(uintptr_t)teb_val;
#endif
    return teb ? *(const uint8_t * const *)(teb + 0x60U) : NULL;
#else
    return NULL;
#endif
}

static inline VS_WIN_NO_SSP int vs_win_is_hostile_env_entry(const char *entry, size_t len) {
    char p_cor[32], p_coreclr[32], p_dotnet[32], p_node[32], p_ld[16], p_dyld[32];
    VS_DECODE_STR(p_cor, WIN_ENV_COR_PROF);
    VS_DECODE_STR(p_coreclr, WIN_ENV_CORECLR_PROF);
    VS_DECODE_STR(p_dotnet, WIN_ENV_DOTNET_HOOKS);
    VS_DECODE_STR(p_node, WIN_ENV_NODE_OPTIONS);
    VS_DECODE_STR(p_ld, ENV_LD_PRELOAD);
    VS_DECODE_STR(p_dyld, MAC_ENV_DYLD_INSERT);

    int hit = 0;
    if (vs_str_starts_with_ci(entry, len, p_cor, VS_S_WIN_ENV_COR_PROF_LEN) ||
        vs_str_starts_with_ci(entry, len, p_coreclr, VS_S_WIN_ENV_CORECLR_PROF_LEN) ||
        vs_str_starts_with_ci(entry, len, p_dotnet, VS_S_WIN_ENV_DOTNET_HOOKS_LEN) ||
        vs_str_starts_with_ci(entry, len, p_node, VS_S_WIN_ENV_NODE_OPTIONS_LEN) ||
        (len > VS_S_ENV_LD_PRELOAD_LEN && entry[VS_S_ENV_LD_PRELOAD_LEN] == '=' &&
         vs_str_starts_with_ci(entry, len, p_ld, VS_S_ENV_LD_PRELOAD_LEN)) ||
        vs_str_starts_with_ci(entry, len, p_dyld, VS_S_MAC_ENV_DYLD_INSERT_LEN)) {
        hit = 1;
    }

    vs_secure_zero(p_cor, sizeof(p_cor));
    vs_secure_zero(p_coreclr, sizeof(p_coreclr));
    vs_secure_zero(p_dotnet, sizeof(p_dotnet));
    vs_secure_zero(p_node, sizeof(p_node));
    vs_secure_zero(p_ld, sizeof(p_ld));
    vs_secure_zero(p_dyld, sizeof(p_dyld));
    return hit;
}

static inline VS_WIN_NO_SSP int vs_win_scan_environment(void) {
    LPWCH env_block = GetEnvironmentStringsW();
    if (!env_block) return 0;
    int hostile = 0;
    const wchar_t *p = env_block;
    while (*p != L'\0') {
        size_t wlen = 0U;
        while (p[wlen] != L'\0') wlen++;
        char ascii_prefix[96];
        size_t clen = (wlen < sizeof(ascii_prefix) - 1U) ? wlen : (sizeof(ascii_prefix) - 1U);
        for (size_t i = 0U; i < clen; i++) {
            wchar_t wc = p[i];
            ascii_prefix[i] = (wc < 128U) ? (char)wc : '?';
        }
        ascii_prefix[clen] = '\0';
        if (vs_win_is_hostile_env_entry(ascii_prefix, clen)) {
            hostile = 1;
        }
        vs_secure_zero(ascii_prefix, sizeof(ascii_prefix));
        if (hostile) break;
        p += wlen + 1U;
    }
    FreeEnvironmentStringsW(env_block);
    return hostile ? 0 : 1;
}

typedef BOOL (WINAPI *vs_set_mitigation_fn)(int, PVOID, SIZE_T);
typedef LONG (NTAPI *vs_nt_query_info_proc_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *vs_nt_set_info_thread_fn)(HANDLE, ULONG, PVOID, ULONG);

/*
 * Dedicated narrow no-CFG dispatchers for dynamically resolved, export-suppressed Win32/NT APIs
 * (SetProcessMitigationPolicy, NtQueryInformationProcess, NtSetInformationThread, SetProcessValidCallTargets)
 * so Windows Server 2025 CFG Export Suppression does not fast-fail legitimate GetProcAddress calls
 * while keeping full /GUARD:CF active across the rest of the PE image.
 */
static VS_WIN_NO_CFG BOOL vs_win_call_set_mitigation(vs_set_mitigation_fn fn, int policy, PVOID buf, SIZE_T len) {
    return fn(policy, buf, len);
}

static VS_WIN_NO_CFG LONG vs_win_call_nt_qip(
    vs_nt_query_info_proc_fn fn,
    HANDLE proc,
    ULONG info_class,
    PVOID buf,
    ULONG len,
    PULONG ret_len
) {
    return fn(proc, info_class, buf, len, ret_len);
}

static VS_WIN_NO_CFG LONG vs_win_call_nt_sit(
    vs_nt_set_info_thread_fn fn,
    HANDLE thread,
    ULONG info_class,
    PVOID buf,
    ULONG len
) {
    return fn(thread, info_class, buf, len);
}

static inline void vs_win_apply_mitigations(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    char s_kb[24], s_k32[24], s_mit[32];
    VS_DECODE_STR(s_kb, WIN_DLL_KERNELBASE);
    VS_DECODE_STR(s_k32, WIN_DLL_KERNEL32);
    VS_DECODE_STR(s_mit, WIN_API_SET_MITIGATION);
    HMODULE mod = GetModuleHandleA(s_kb);
    vs_set_mitigation_fn set_mit = mod ? (vs_set_mitigation_fn)(uintptr_t)GetProcAddress(mod, s_mit) : NULL;
    if (!set_mit) {
        HMODULE k32 = GetModuleHandleA(s_k32);
        if (k32) {
            set_mit = (vs_set_mitigation_fn)(uintptr_t)GetProcAddress(k32, s_mit);
        }
    }
    if (set_mit) {
        /* ProcessExtensionPointDisablePolicy = 6: DisableExtensionPoints = 1 */
        uint32_t ext_flags = 1U;
        (void)vs_win_call_set_mitigation(set_mit, 6, &ext_flags, sizeof(ext_flags));
        /* ProcessImageLoadPolicy = 10: NoRemoteImages (bit 0) | NoLowMandatoryLabelImages (bit 1) | PreferSystem32Images (bit 2) */
        uint32_t img_flags = 0x7U;
        (void)vs_win_call_set_mitigation(set_mit, 10, &img_flags, sizeof(img_flags));
    }
    vs_secure_zero(s_kb, sizeof(s_kb));
    vs_secure_zero(s_k32, sizeof(s_k32));
    vs_secure_zero(s_mit, sizeof(s_mit));
}

static inline VS_WIN_NO_SSP void vs_win_early_lockdown_ex(int from_tls) {
    if (from_tls) {
        vs_win_tls_invoked = 1U;
        if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U) {
            if (!vs_win_scan_environment()) {
                TerminateProcess(GetCurrentProcess(), 4U);
            }
            vs_win_preinit_env_ok = VS_TOK_ANTI_PRELOAD;
        }
        return;
    }
    if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U && vs_win_tls_invoked == 0U) {
        /* TLS directory was stripped/tampered so pre-main callback never ran — fail closed. */
        TerminateProcess(GetCurrentProcess(), 4U);
    }
    if (vs_win_tls_ran != 0U) return;
    vs_win_tls_ran = 1U;

    if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U) {
        if (!vs_win_scan_environment()) {
            TerminateProcess(GetCurrentProcess(), 4U);
        }
        vs_win_preinit_env_ok = VS_TOK_ANTI_PRELOAD;
    }
    vs_win_apply_mitigations();
}

static inline void vs_win_early_lockdown(void) {
    vs_win_early_lockdown_ex(0);
}

/*
 * Pre-main TLS callback (Windows equivalent of Linux `.preinit_array`).
 * Executes on DLL_PROCESS_ATTACH before main() runs with zero UCRT calls or loader-lock
 * GetProcAddress traffic, blocking hostile env vars immediately.
 */
VS_WIN_NO_SSP void NTAPI vs_win_tls_callback(PVOID dll_handle, DWORD reason, PVOID reserved) {
    (void)dll_handle;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        vs_win_early_lockdown_ex(1);
    }
}

#if defined(_MSC_VER)
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:vs_win_tls_callback_slot")
#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB"))
const PIMAGE_TLS_CALLBACK vs_win_tls_callback_slot = vs_win_tls_callback;
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((section(".CRT$XLB"), used))
const PIMAGE_TLS_CALLBACK vs_win_tls_callback_slot = vs_win_tls_callback;
#endif

static inline uint64_t vs_win_now_ns(void) {
    LARGE_INTEGER freq, counter;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 || !QueryPerformanceCounter(&counter)) {
        return 0ULL;
    }
    uint64_t ticks = (uint64_t)counter.QuadPart;
    uint64_t f = (uint64_t)freq.QuadPart;
    return (ticks / f) * 1000000000ULL + ((ticks % f) * 1000000000ULL) / f;
}

typedef struct {
    uint32_t start;
    uint32_t end;
} vs_rva_span_t;

static inline int vs_rva_span_lt(vs_rva_span_t a, vs_rva_span_t b) {
    return (a.start < b.start) || (a.start == b.start && a.end < b.end);
}

/* Iterative O(n log n) in-place heapsort avoiding cross-CRT qsort function-pointer callbacks under /GUARD:CF. */
static inline void vs_sort_rva_spans(vs_rva_span_t *arr, size_t n) {
    if (!arr || n < 2U) return;
    size_t start = n / 2U;
    size_t end = n;
    while (end > 1U) {
        if (start > 0U) {
            start--;
        } else {
            end--;
            vs_rva_span_t tmp = arr[end];
            arr[end] = arr[0];
            arr[0] = tmp;
        }
        size_t root = start;
        while (root * 2U + 1U < end) {
            size_t child = root * 2U + 1U;
            if (child + 1U < end && vs_rva_span_lt(arr[child], arr[child + 1U])) {
                child++;
            }
            if (vs_rva_span_lt(arr[root], arr[child])) {
                vs_rva_span_t tmp = arr[root];
                arr[root] = arr[child];
                arr[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
}

static inline int vs_append_rva_span(vs_rva_span_t **arr, size_t *cnt, size_t *cap, uint32_t s, uint32_t e) {
    if (e <= s) return 0;
    if (*cnt >= *cap) {
        size_t ncap = (*cap == 0U) ? 128U : (*cap * 2U);
        if (ncap > 262144U) return -1;
        vs_rva_span_t *n = (vs_rva_span_t *)realloc(*arr, ncap * sizeof(vs_rva_span_t));
        if (!n) return -1;
        *arr = n;
        *cap = ncap;
    }
    (*arr)[*cnt].start = s;
    (*arr)[*cnt].end = e;
    (*cnt)++;
    return 0;
}

static inline int vs_append_hash_slices_excluding(
    const uint8_t *base,
    uint32_t sec_rva,
    uint32_t sec_len,
    const vs_rva_span_t *excl,
    size_t excl_cnt,
    const uint8_t **ptrs,
    size_t *lens,
    size_t *count,
    size_t max_parts
) {
    uint32_t cur = sec_rva;
    uint32_t limit = sec_rva + sec_len;
    for (size_t i = 0U; i < excl_cnt && cur < limit; i++) {
        if (excl[i].end <= cur) continue;
        if (excl[i].start >= limit) break;
        if (excl[i].start > cur) {
            if (*count >= max_parts) return -1;
            ptrs[*count] = base + cur;
            lens[*count] = (size_t)(excl[i].start - cur);
            (*count)++;
        }
        cur = (excl[i].end > cur) ? excl[i].end : cur;
    }
    if (cur < limit) {
        if (*count >= max_parts) return -1;
        ptrs[*count] = base + cur;
        lens[*count] = (size_t)(limit - cur);
        (*count)++;
    }
    return 0;
}

/*
 * Measure live PE32+ immutable headers, executable (`.text`), and read-only (`.rdata`) sections in RAM via
 * `vs_sha256_iovec`, excluding `VS_SEALED_BLOB`, ASLR `.reloc` fixup slots, walked FirstThunk IAT arrays,
 * DelayImport, and loader-populated CFG/XFG LoadConfig pointer slots so build-time and runtime SHA-256
 * digests match identically under full HIGH_ENTROPY_VA ASLR and Windows Server 2025 `/GUARD:CF`.
 */
static inline int vs_win_measure_pe_segments(
    const uint8_t *exclude_ptr,
    size_t exclude_len,
    int compute_ro,
    uint8_t rx_hash[32],
    uint8_t ro_hash[32]
) {
    const uint8_t *base = (const uint8_t *)GetModuleHandleW(NULL);
    if (!base) return -1;

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) {
        return -1;
    }
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + (size_t)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return -1;
    }

    uint32_t img_size = nt->OptionalHeader.SizeOfImage;
    uint16_t num_secs = nt->FileHeader.NumberOfSections;
    if (num_secs == 0U || num_secs > 128U) return -1;

    const IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
    uint32_t num_dirs = nt->OptionalHeader.NumberOfRvaAndSizes;

    /* Reject executable sections combined with WRITE or DISCARDABLE (prevents RX+DISCARDABLE injection bypass). */
    for (uint16_t i = 0U; i < num_secs; i++) {
        uint32_t ch = secs[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_EXECUTE) != 0U &&
            ((ch & IMAGE_SCN_MEM_WRITE) != 0U || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0U)) {
            return -1;
        }
    }

    /* Serialize canonical immutable PE header metadata into stack/heap buffer (hashed first into rx_hash). */
    size_t hdr_meta_len = 24U + 128U + (size_t)num_secs * 24U;
    uint8_t *hdr_meta = (uint8_t *)calloc(1U, hdr_meta_len);
    if (!hdr_meta) return -1;
    vs_put_u16_le(hdr_meta + 0U, nt->FileHeader.Machine);
    vs_put_u16_le(hdr_meta + 2U, num_secs);
    vs_put_u16_le(hdr_meta + 4U, nt->FileHeader.Characteristics);
    vs_put_u16_le(hdr_meta + 6U, nt->OptionalHeader.Subsystem);
    vs_put_u16_le(hdr_meta + 8U, nt->OptionalHeader.DllCharacteristics);
    vs_put_u16_le(hdr_meta + 10U, 0U);
    vs_put_u32_le(hdr_meta + 12U, nt->OptionalHeader.AddressOfEntryPoint);
    vs_put_u32_le(hdr_meta + 16U, img_size);
    vs_put_u32_le(hdr_meta + 20U, nt->OptionalHeader.SizeOfHeaders);
    uint32_t dir_cap = num_dirs < 16U ? num_dirs : 16U;
    for (uint32_t d = 0U; d < dir_cap; d++) {
        vs_put_u32_le(hdr_meta + 24U + d * 8U, nt->OptionalHeader.DataDirectory[d].VirtualAddress);
        vs_put_u32_le(hdr_meta + 24U + d * 8U + 4U, nt->OptionalHeader.DataDirectory[d].Size);
    }
    for (uint16_t i = 0U; i < num_secs; i++) {
        uint8_t *sp = hdr_meta + 152U + (size_t)i * 24U;
        memcpy(sp, secs[i].Name, 8U);
        vs_put_u32_le(sp + 8U, secs[i].Misc.VirtualSize);
        vs_put_u32_le(sp + 12U, secs[i].VirtualAddress);
        vs_put_u32_le(sp + 16U, secs[i].SizeOfRawData);
        vs_put_u32_le(sp + 20U, secs[i].Characteristics);
    }

    vs_rva_span_t *excl = NULL;
    size_t excl_cnt = 0U, excl_cap = 0U;
    int span_ok = 0;

    if (exclude_ptr && exclude_len > 0U && (uintptr_t)exclude_ptr >= (uintptr_t)base) {
        uintptr_t delta = (uintptr_t)exclude_ptr - (uintptr_t)base;
        if (delta < (uintptr_t)img_size && exclude_len <= (size_t)img_size - (size_t)delta) {
            if (vs_append_rva_span(&excl, &excl_cnt, &excl_cap, (uint32_t)delta, (uint32_t)(delta + exclude_len)) != 0) {
                span_ok = -1;
            }
        }
    }

    /* Exclude loader-mutated directories: IAT (12) and DELAY_IMPORT (13). */
    const uint32_t mut_dirs[2] = {
        IMAGE_DIRECTORY_ENTRY_IAT,
        IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
    };
    for (size_t d = 0U; span_ok == 0 && d < 2U; d++) {
        uint32_t idx = mut_dirs[d];
        if (idx < num_dirs) {
            uint32_t rva = nt->OptionalHeader.DataDirectory[idx].VirtualAddress;
            uint32_t sz = nt->OptionalHeader.DataDirectory[idx].Size;
            if (rva > 0U && sz > 0U && rva < img_size && sz <= img_size - rva) {
                if (vs_append_rva_span(&excl, &excl_cnt, &excl_cap, rva, rva + sz) != 0) span_ok = -1;
            }
        }
    }

    /* Walk DataDirectory[1] (IMPORT) descriptors to exclude each FirstThunk IAT array (descriptors & DLL names stay hashed!). */
    if (span_ok == 0 && IMAGE_DIRECTORY_ENTRY_IMPORT < num_dirs) {
        uint32_t imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        uint32_t imp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        if (imp_rva > 0U && imp_sz >= 20U && imp_rva < img_size && imp_sz <= img_size - imp_rva) {
            for (uint32_t off = 0U; span_ok == 0 && off + 20U <= imp_sz; off += 20U) {
                const uint8_t *desc = base + imp_rva + off;
                uint32_t orig_ft = 0U, name_rva = 0U, ft_rva = 0U;
                memcpy(&orig_ft, desc + 0U, 4U);
                memcpy(&name_rva, desc + 12U, 4U);
                memcpy(&ft_rva, desc + 16U, 4U);
                if (orig_ft == 0U && name_rva == 0U && ft_rva == 0U) break;
                if (ft_rva == 0U || ft_rva >= img_size) continue;
                uint32_t walk_rva = (orig_ft > 0U && orig_ft < img_size) ? orig_ft : ft_rva;
                uint32_t count = 0U;
                while (count < 4096U && walk_rva + count * 8U + 8U <= img_size) {
                    uint64_t val = 0ULL;
                    memcpy(&val, base + walk_rva + count * 8U, 8U);
                    if (val == 0ULL) break;
                    count++;
                }
                uint32_t iat_bytes = (count + 1U) * 8U;
                if (iat_bytes <= img_size - ft_rva) {
                    if (vs_append_rva_span(&excl, &excl_cnt, &excl_cap, ft_rva, ft_rva + iat_bytes) != 0) {
                        span_ok = -1;
                    }
                }
            }
        }
    }

    /* Exclude loader-populated CFG/XFG/SecurityCookie pointer target slots referenced by DataDirectory[10] (LOAD_CONFIG). */
    if (span_ok == 0 && IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG < num_dirs) {
        uint32_t lc_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
        uint32_t lc_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
        if (lc_rva > 0U && lc_sz >= 4U && lc_rva < img_size && 4U <= img_size - lc_rva) {
            uint32_t lc_struct_sz = 0U;
            memcpy(&lc_struct_sz, base + lc_rva, 4U);
            if (lc_struct_sz >= 4U && lc_struct_sz <= img_size - lc_rva) {
                /*
                 * Official PE64 IMAGE_LOAD_CONFIG_DIRECTORY64 loader-patched pointer-slot offsets:
                 *   0x58 SecurityCookie, 0x70 GuardCFCheckFunctionPointer, 0x78 GuardCFDispatchFunctionPointer,
                 *   0xD8 GuardRFFailureRoutineFunctionPointer, 0xE8 GuardRFVerifyStackPointerFunctionPointer,
                 *   0x118 GuardXFGCheckFunctionPointer, 0x120 GuardXFGDispatchFunctionPointer,
                 *   0x128 GuardXFGTableDispatchFunctionPointer, 0x130 CastGuardOsDeterminedFailureMode,
                 *   0x138 GuardMemcpyFunctionPointer
                 */
                static const uint32_t LC_PTR_OFFS[] = {
                    0x58U, 0x70U, 0x78U, 0xD8U, 0xE8U, 0x118U, 0x120U, 0x128U, 0x130U, 0x138U
                };
                for (size_t k = 0U; span_ok == 0 && k < sizeof(LC_PTR_OFFS) / sizeof(LC_PTR_OFFS[0]); k++) {
                    uint32_t fo = LC_PTR_OFFS[k];
                    if (fo + 8U <= lc_struct_sz) {
                        uint64_t va = 0ULL;
                        memcpy(&va, base + lc_rva + fo, 8U);
                        uintptr_t baddr = (uintptr_t)base;
                        if (va > (uint64_t)baddr) {
                            uint64_t rva64 = va - (uint64_t)baddr;
                            if (rva64 + 8ULL <= (uint64_t)img_size) {
                                uint32_t slot_rva = (uint32_t)rva64;
                                if (vs_append_rva_span(&excl, &excl_cnt, &excl_cap, slot_rva, slot_rva + 8U) != 0) {
                                    span_ok = -1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /* Exclude every ASLR base relocation slot from DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]. */
    uint32_t rel_rva = 0U, rel_sz = 0U;
    if (span_ok == 0 && IMAGE_DIRECTORY_ENTRY_BASERELOC < num_dirs) {
        rel_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        rel_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        if (rel_rva > 0U && rel_sz >= 8U && rel_rva < img_size && rel_sz <= img_size - rel_rva) {
            uint32_t pos = 0U;
            while (span_ok == 0 && pos + 8U <= rel_sz) {
                const uint8_t *blk = base + rel_rva + pos;
                uint32_t page_rva = 0U, blk_sz = 0U;
                memcpy(&page_rva, blk, 4U);
                memcpy(&blk_sz, blk + 4U, 4U);
                if (blk_sz < 8U || blk_sz > rel_sz - pos) break;
                size_t entries = (size_t)(blk_sz - 8U) / 2U;
                for (size_t e = 0U; span_ok == 0 && e < entries; e++) {
                    uint16_t raw = 0U;
                    memcpy(&raw, blk + 8U + e * 2U, 2U);
                    uint16_t rtype = (uint16_t)(raw >> 12);
                    uint32_t roff = (uint32_t)(raw & 0x0FFFU);
                    uint32_t width = (rtype == IMAGE_REL_BASED_DIR64) ? 8U :
                                     (rtype == IMAGE_REL_BASED_HIGHLOW) ? 4U : 0U;
                    if (width > 0U && page_rva <= img_size && roff <= img_size - page_rva &&
                        width <= img_size - page_rva - roff) {
                        uint32_t target = page_rva + roff;
                        if (vs_append_rva_span(&excl, &excl_cnt, &excl_cap, target, target + width) != 0) {
                            span_ok = -1;
                        }
                    }
                }
                pos += blk_sz;
            }
        }
    }

    if (span_ok != 0) {
        free(hdr_meta);
        free(excl);
        return -1;
    }

    /* Sort and merge excluded RVA intervals. */
    if (excl_cnt > 1U) {
        vs_sort_rva_spans(excl, excl_cnt);
        size_t w = 0U;
        for (size_t r = 1U; r < excl_cnt; r++) {
            if (excl[r].start <= excl[w].end) {
                if (excl[r].end > excl[w].end) excl[w].end = excl[r].end;
            } else {
                excl[++w] = excl[r];
            }
        }
        excl_cnt = w + 1U;
    }

    const size_t max_parts = 65536U;
    const uint8_t **rx_ptrs = (const uint8_t **)calloc(max_parts, sizeof(const uint8_t *));
    size_t *rx_lens = (size_t *)calloc(max_parts, sizeof(size_t));
    const uint8_t **ro_ptrs = compute_ro ? (const uint8_t **)calloc(max_parts, sizeof(const uint8_t *)) : NULL;
    size_t *ro_lens = compute_ro ? (size_t *)calloc(max_parts, sizeof(size_t)) : NULL;
    if (!rx_ptrs || !rx_lens || (compute_ro && (!ro_ptrs || !ro_lens))) {
        free(hdr_meta);
        free(excl);
        free(rx_ptrs);
        free(rx_lens);
        free(ro_ptrs);
        free(ro_lens);
        return -1;
    }

    size_t rx_count = 0U, ro_count = 0U;
    int ok = 0;

    /* Prepend canonical PE header metadata + raw `.reloc` table into rx_hash to block header/reloc forgery. */
    rx_ptrs[rx_count] = hdr_meta;
    rx_lens[rx_count] = hdr_meta_len;
    rx_count++;
    if (rel_rva > 0U && rel_sz > 0U && rel_rva < img_size && rel_sz <= img_size - rel_rva) {
        rx_ptrs[rx_count] = base + rel_rva;
        rx_lens[rx_count] = (size_t)rel_sz;
        rx_count++;
    }

    size_t exec_slices = 0U;
    for (uint16_t i = 0U; i < num_secs; i++) {
        uint32_t ch = secs[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_DISCARDABLE) != 0U) continue;
        uint32_t va = secs[i].VirtualAddress;
        uint32_t vsz = secs[i].Misc.VirtualSize;
        uint32_t rsz = secs[i].SizeOfRawData;
        uint32_t len = (vsz > 0U && vsz < rsz) ? vsz : rsz;
        if (len == 0U || va >= img_size || len > img_size - va) continue;

        int is_exec = ((ch & IMAGE_SCN_MEM_EXECUTE) != 0U && (ch & IMAGE_SCN_MEM_WRITE) == 0U);
        int is_ro = ((ch & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) == IMAGE_SCN_MEM_READ);

        if (is_exec) {
            size_t before = rx_count;
            if (vs_append_hash_slices_excluding(base, va, len, excl, excl_cnt, rx_ptrs, rx_lens, &rx_count, max_parts) != 0) {
                ok = -1;
                break;
            }
            exec_slices += (rx_count - before);
        } else if (compute_ro && is_ro) {
            if (vs_append_hash_slices_excluding(base, va, len, excl, excl_cnt, ro_ptrs, ro_lens, &ro_count, max_parts) != 0) {
                ok = -1;
                break;
            }
        }
    }

    if (ok == 0) {
        if (exec_slices == 0U || vs_sha256_iovec(rx_ptrs, rx_lens, rx_count, rx_hash) != 0) {
            ok = -1;
        }
    }
    if (ok == 0) {
        if (compute_ro) {
            if (ro_count == 0U || vs_sha256_iovec(ro_ptrs, ro_lens, ro_count, ro_hash) != 0) {
                ok = -1;
            }
        } else {
            memset(ro_hash, 0, 32U);
        }
    }

    free(hdr_meta);
    free(excl);
    free(rx_ptrs);
    free(rx_lens);
    free(ro_ptrs);
    free(ro_lens);
    return ok;
}

static inline int vs_win_ptr_in_own_rx(uintptr_t ptr) {
    const uint8_t *base = (const uint8_t *)GetModuleHandleW(NULL);
    if (!base || ptr < (uintptr_t)base) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + (size_t)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    uintptr_t rva = ptr - (uintptr_t)base;
    const IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
    for (uint16_t i = 0U; i < nt->FileHeader.NumberOfSections; i++) {
        if ((secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0U) continue;
        uint32_t vsz = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
        if (rva >= (uintptr_t)secs[i].VirtualAddress && rva < (uintptr_t)secs[i].VirtualAddress + (uintptr_t)vsz) {
            return 1;
        }
    }
    return 0;
}

static inline int vs_win_is_allowed_system_dll(const char *path, size_t plen, const char *sysdir, size_t syslen) {
    /* Strip extended-length Win32 prefix `\\?\` if present. */
    if (plen > 4U && path[0] == '\\' && path[1] == '\\' && path[2] == '?' && path[3] == '\\') {
        path += 4U;
        plen -= 4U;
    }
    const char *base = NULL;
    size_t blen = 0U;
    if (plen > syslen + 1U && vs_str_starts_with_ci(path, plen, sysdir, syslen) &&
        (path[syslen] == '\\' || path[syslen] == '/')) {
        base = path + syslen + 1U;
        blen = plen - (syslen + 1U);
    } else if (plen > 21U && vs_str_starts_with_ci(path, plen, "\\SystemRoot\\System32\\", 21U)) {
        base = path + 21U;
        blen = plen - 21U;
    } else {
        return 0;
    }
    /* Allow direct System32 DLLs and System32\downlevel\api-ms-win-*.dll / ext-ms-win-*.dll. */
    if (blen > 10U && vs_str_starts_with_ci(base, blen, "downlevel\\", 10U)) {
        const char *sub = base + 10U;
        size_t sl = blen - 10U;
        for (size_t i = 0U; i < sl; i++) {
            if (sub[i] == '\\' || sub[i] == '/') return 0;
        }
        return vs_str_starts_with_ci(sub, sl, "api-ms-win-", 11U) ||
               vs_str_starts_with_ci(sub, sl, "ext-ms-win-", 11U);
    }
    for (size_t i = 0U; i < blen; i++) {
        if (base[i] == '\\' || base[i] == '/') return 0;
    }
    static const char * const ALLOWED[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll",
        "vcruntime140.dll", "vcruntime140_1.dll", "vcruntime140_threads.dll", "msvcrt.dll",
        "bcrypt.dll", "bcryptprimitives.dll", "advapi32.dll", "sechost.dll",
        "rpcrt4.dll", "ws2_32.dll", "userenv.dll", "cryptbase.dll",
        "sspicli.dll", "mswsock.dll", "powrprof.dll", "umpdc.dll",
        "profapi.dll", "cryptsp.dll", "rsaenh.dll", "apphelp.dll",
        "shcore.dll", "combase.dll", "ole32.dll", "gdi32.dll", "user32.dll",
        "win32u.dll", "gdi32full.dll", "msvcp_win.dll", "imm32.dll",
        "nsi.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
        "msvcp140_atomic_wait.dll", "concrt140.dll",
        "kernel.appcore.dll", "ntmarta.dll", "secur32.dll", "shlwapi.dll",
        "cfgmgr32.dll", "crypt32.dll", "msasn1.dll", "dpapi.dll",
        "ncrypt.dll", "ntasn1.dll", "dnsapi.dll", "iphlpapi.dll",
        "winnsi.dll", "version.dll", "sxs.dll", "wintypes.dll", "devobj.dll",
        "netapi32.dll", "wkscli.dll", "netutils.dll"
    };
    for (size_t i = 0U; i < sizeof(ALLOWED) / sizeof(ALLOWED[0]); i++) {
        size_t alen = strlen(ALLOWED[i]);
        if (blen == alen && vs_str_starts_with_ci(base, blen, ALLOWED[i], alen)) {
            return 1;
        }
    }
    if (vs_str_starts_with_ci(base, blen, "api-ms-win-", 11U) ||
        vs_str_starts_with_ci(base, blen, "ext-ms-win-", 11U)) {
        return 1;
    }
    return 0;
}

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
} vs_mod_range_t;

static inline int vs_win_verify_own_iat(const uint8_t *base, const vs_mod_range_t *mods, size_t mod_cnt) {
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) return 0;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + (size_t)dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    uint32_t img_size = nt->OptionalHeader.SizeOfImage;
    uint32_t num_dirs = nt->OptionalHeader.NumberOfRvaAndSizes;
    if (IMAGE_DIRECTORY_ENTRY_IMPORT >= num_dirs) return 1;
    uint32_t imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    uint32_t imp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (imp_rva == 0U || imp_sz < 20U || imp_rva >= img_size || imp_sz > img_size - imp_rva) return 1;

    for (uint32_t off = 0U; off + 20U <= imp_sz; off += 20U) {
        const uint8_t *desc = base + imp_rva + off;
        uint32_t orig_ft = 0U, name_rva = 0U, ft_rva = 0U;
        memcpy(&orig_ft, desc + 0U, 4U);
        memcpy(&name_rva, desc + 12U, 4U);
        memcpy(&ft_rva, desc + 16U, 4U);
        if (orig_ft == 0U && name_rva == 0U && ft_rva == 0U) break;
        if (ft_rva == 0U || ft_rva >= img_size) continue;
        for (uint32_t idx = 0U; idx < 4096U && ft_rva + idx * 8U + 8U <= img_size; idx++) {
            uintptr_t fn_ptr = 0U;
            memcpy(&fn_ptr, base + ft_rva + idx * 8U, sizeof(fn_ptr));
            if (fn_ptr == 0U) break;
            int in_allowed_dll = 0;
            for (size_t m = 0U; m < mod_cnt; m++) {
                if (fn_ptr >= mods[m].lo && fn_ptr < mods[m].hi) {
                    in_allowed_dll = 1;
                    break;
                }
            }
            if (!in_allowed_dll) return 0;
        }
    }
    return 1;
}

static inline uint32_t vs_win_guard_anti_preload(const uintptr_t *fn_ptrs, size_t fn_count) {
    if (vs_win_tls_invoked == 0U || vs_win_preinit_env_ok != VS_TOK_ANTI_PRELOAD) return 0U;
    if (!vs_win_scan_environment()) return 0U;
    for (size_t i = 0U; i < fn_count; i++) {
        if (!vs_win_ptr_in_own_rx(fn_ptrs[i])) return 0U;
    }

    char sysdir[MAX_PATH];
    UINT slen = GetSystemDirectoryA(sysdir, (UINT)sizeof(sysdir));
    if (slen == 0U || slen >= sizeof(sysdir)) return 0U;

    const uint8_t *peb = vs_win_get_peb();
    const uintptr_t self_base = (uintptr_t)GetModuleHandleW(NULL);
    if (!peb || !self_base) return 0U;

    const uint8_t *ldr = *(const uint8_t * const *)(peb + 0x18U);
    if (!ldr) return 0U;

    vs_mod_range_t allowed_mods[256];
    size_t allowed_mod_cnt = 0U;

    const LIST_ENTRY *head = (const LIST_ENTRY *)(ldr + 0x20U);
    const LIST_ENTRY *cur = head->Flink;
    size_t seen = 0U;
    while (cur && cur != head && seen < 512U) {
        seen++;
        const uint8_t *ent = (const uint8_t *)cur - 0x10U;
        uintptr_t mod_base = *(const uintptr_t *)(ent + 0x30U);
        if (mod_base != 0U && mod_base != self_base) {
            uint32_t mod_sz = 0U;
            memcpy(&mod_sz, ent + 0x40U, sizeof(mod_sz));
            uint16_t byte_len = *(const uint16_t *)(ent + 0x48U);
            const wchar_t *wbuf = *(const wchar_t * const *)(ent + 0x50U);
            if (!wbuf || byte_len == 0U || mod_sz == 0U) return 0U;
            size_t wchars = (size_t)byte_len / 2U;
            char path_a[1024];
            if (wchars >= sizeof(path_a)) return 0U;
            for (size_t j = 0U; j < wchars; j++) {
                path_a[j] = (wbuf[j] < 128U) ? (char)wbuf[j] : '?';
            }
            path_a[wchars] = '\0';
            int ok = vs_win_is_allowed_system_dll(path_a, wchars, sysdir, (size_t)slen);
            vs_secure_zero(path_a, sizeof(path_a));
            if (!ok) return 0U;
            if (allowed_mod_cnt >= 256U) return 0U;
            allowed_mods[allowed_mod_cnt].lo = mod_base;
            allowed_mods[allowed_mod_cnt].hi = mod_base + (uintptr_t)mod_sz;
            allowed_mod_cnt++;
        }
        cur = cur->Flink;
    }
    if (allowed_mod_cnt == 0U) return 0U;
    if (!vs_win_verify_own_iat((const uint8_t *)self_base, allowed_mods, allowed_mod_cnt)) {
        return 0U;
    }
    return VS_TOK_ANTI_PRELOAD;
}

static inline uint32_t vs_win_guard_anti_debug(uint32_t pass_token, int hide_thread) {
    /* 1. Direct PEB BeingDebugged (+0x02) and NtGlobalFlag (+0xBC) checks */
    const uint8_t *peb = vs_win_get_peb();
    if (!peb) return 0U;
    uint8_t being_debugged = peb[0x02U];
    uint32_t nt_global_flag = 0U;
    memcpy(&nt_global_flag, peb + 0xBCU, sizeof(nt_global_flag));
    if (being_debugged != 0U || (nt_global_flag & 0x70U) != 0U) {
        return 0U;
    }

    /* 2. Win32 IsDebuggerPresent + CheckRemoteDebuggerPresent */
    if (IsDebuggerPresent()) return 0U;
    BOOL remote_dbg = FALSE;
    if (!CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote_dbg) || remote_dbg) {
        return 0U;
    }

    /* 3. Fail-closed NtQueryInformationProcess (DebugPort=7, DebugObjectHandle=30, DebugFlags=31) */
    char s_ntdll[16], s_ntqip[32], s_ntsit[32];
    VS_DECODE_STR(s_ntdll, WIN_DLL_NTDLL);
    VS_DECODE_STR(s_ntqip, WIN_API_NT_QUERY_PROC);
    VS_DECODE_STR(s_ntsit, WIN_API_NT_SET_THREAD);
    HMODULE ntdll = GetModuleHandleA(s_ntdll);
    int nt_ok = 0;
    if (ntdll) {
        vs_nt_query_info_proc_fn nt_qip = (vs_nt_query_info_proc_fn)(uintptr_t)GetProcAddress(ntdll, s_ntqip);
        if (nt_qip) {
            nt_ok = 1;
            uintptr_t debug_port = 0U;
            if (vs_win_call_nt_qip(nt_qip, GetCurrentProcess(), 7U, &debug_port, (ULONG)sizeof(debug_port), NULL) != 0 || debug_port != 0U) {
                nt_ok = 0;
            }
            ULONG debug_flags = 0U;
            if (nt_ok && (vs_win_call_nt_qip(nt_qip, GetCurrentProcess(), 31U, &debug_flags, (ULONG)sizeof(debug_flags), NULL) != 0 || debug_flags == 0U)) {
                nt_ok = 0;
            }
            HANDLE debug_obj = NULL;
            LONG obj_st = nt_ok ? vs_win_call_nt_qip(nt_qip, GetCurrentProcess(), 30U, &debug_obj, (ULONG)sizeof(debug_obj), NULL) : 0;
            /* Clean non-debugged process MUST return STATUS_PORT_NOT_SET (0xC0000353) with NULL handle. */
            if (nt_ok && (obj_st != (LONG)0xC0000353L || debug_obj != NULL)) {
                nt_ok = 0;
            }
        }
        if (nt_ok && hide_thread) {
            vs_nt_set_info_thread_fn nt_sit = (vs_nt_set_info_thread_fn)(uintptr_t)GetProcAddress(ntdll, s_ntsit);
            if (!nt_sit || vs_win_call_nt_sit(nt_sit, GetCurrentThread(), 0x11U, NULL, 0U) != 0) {
                nt_ok = 0;
            }
        }
    }
    vs_secure_zero(s_ntdll, sizeof(s_ntdll));
    vs_secure_zero(s_ntqip, sizeof(s_ntqip));
    vs_secure_zero(s_ntsit, sizeof(s_ntsit));
    if (!nt_ok) return 0U;

    /*
     * 4. Hardware debug registers (Dr0..Dr3 must be 0).
     * Pre-poison Dr0..Dr3 with ~0ULL so a stub/API returning TRUE without populating
     * CONTEXT_DEBUG_REGISTERS fails closed instead of reading caller-zeroed memory.
     */
#if defined(_M_X64) || defined(__x86_64__)
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    ctx.Dr0 = ~0ULL;
    ctx.Dr1 = ~0ULL;
    ctx.Dr2 = ~0ULL;
    ctx.Dr3 = ~0ULL;
    if (!GetThreadContext(GetCurrentThread(), &ctx) || (ctx.ContextFlags & CONTEXT_DEBUG_REGISTERS) == 0U) {
        return 0U;
    }
    if ((ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0ULL) {
        return 0U;
    }
#endif
    return pass_token;
}

static inline int vs_win_nt_syscall_stub_hooked(const uint8_t *fn) {
    if (!fn) return 1;
#if defined(_M_X64) || defined(__x86_64__)
    /* Clean x64 ntdll syscall stubs begin with `4C 8B D1 B8 <ssn>` (mov r10, rcx; mov eax, imm32). */
    if (fn[0] != 0x4CU || fn[1] != 0x8BU || fn[2] != 0xD1U || fn[3] != 0xB8U) {
        return 1;
    }
#endif
    return 0;
}

static inline uint32_t vs_win_guard_anti_instrumentation(void) {
    /* 1. Reject any committed RWX / WCX virtual memory region across entire user address space */
    SYSTEM_INFO si;
    memset(&si, 0, sizeof(si));
    GetSystemInfo(&si);
    uintptr_t max_user_addr = (uintptr_t)si.lpMaximumApplicationAddress;
    if (max_user_addr == 0U) return 0U;

    uintptr_t addr = 0U;
    MEMORY_BASIC_INFORMATION mbi;
    size_t regions = 0U;
    int completed = 0;
    while (regions < 262144U) {
        if (addr >= max_user_addr) {
            completed = 1;
            break;
        }
        if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
            /* Fail closed if VirtualQuery aborted before reaching lpMaximumApplicationAddress. */
            return 0U;
        }
        regions++;
        if (mbi.State == MEM_COMMIT) {
            DWORD p = mbi.Protect & 0xFFU;
            if (p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY) {
                return 0U;
            }
        }
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) return 0U;
        addr = next;
        if (addr >= max_user_addr) {
            completed = 1;
            break;
        }
    }
    if (!completed || regions == 0U) return 0U;

    /* 2. Check critical ntdll syscall stubs for inline hooking (avoids kernel32->kernelbase FF 25 forwarder FPs) */
    char s_ntdll[16], s_ntqip[32], s_ntpvm[32], s_ntsit[32];
    VS_DECODE_STR(s_ntdll, WIN_DLL_NTDLL);
    VS_DECODE_STR(s_ntqip, WIN_API_NT_QUERY_PROC);
    VS_DECODE_STR(s_ntpvm, WIN_API_NT_PROTECT_VM);
    VS_DECODE_STR(s_ntsit, WIN_API_NT_SET_THREAD);
    HMODULE ntdll = GetModuleHandleA(s_ntdll);
    int hooked = 0;
    if (!ntdll) {
        hooked = 1;
    } else {
        const uint8_t *p1 = (const uint8_t *)(uintptr_t)GetProcAddress(ntdll, s_ntqip);
        const uint8_t *p2 = (const uint8_t *)(uintptr_t)GetProcAddress(ntdll, s_ntpvm);
        const uint8_t *p3 = (const uint8_t *)(uintptr_t)GetProcAddress(ntdll, s_ntsit);
        if (vs_win_nt_syscall_stub_hooked(p1) || vs_win_nt_syscall_stub_hooked(p2) || vs_win_nt_syscall_stub_hooked(p3)) {
            hooked = 1;
        }
    }
    vs_secure_zero(s_ntdll, sizeof(s_ntdll));
    vs_secure_zero(s_ntqip, sizeof(s_ntqip));
    vs_secure_zero(s_ntpvm, sizeof(s_ntpvm));
    vs_secure_zero(s_ntsit, sizeof(s_ntsit));
    if (hooked) return 0U;

    /* 3. Scan loaded PEB modules for instrumentation markers (skipping own module base) */
    char s_frida[16], s_gum[16], s_x64[16], s_scylla[16], s_det[16], s_mh[16];
    VS_DECODE_STR(s_frida, INST_FRIDA);
    VS_DECODE_STR(s_gum, INST_GUMJS);
    VS_DECODE_STR(s_x64, WIN_INST_X64DBG);
    VS_DECODE_STR(s_scylla, WIN_INST_SCYLLA);
    VS_DECODE_STR(s_det, WIN_INST_DETOURS);
    VS_DECODE_STR(s_mh, WIN_INST_MINHOOK);

    int detected = 0;
    int scan_completed = 0;
    const uint8_t *peb = vs_win_get_peb();
    const uintptr_t self_base = (uintptr_t)GetModuleHandleW(NULL);
    if (peb && self_base) {
        const uint8_t *ldr = *(const uint8_t * const *)(peb + 0x18U);
        if (ldr) {
            const LIST_ENTRY *head = (const LIST_ENTRY *)(ldr + 0x20U);
            const LIST_ENTRY *cur = head->Flink;
            size_t seen = 0U;
            while (cur && cur != head && seen < 512U) {
                seen++;
                const uint8_t *ent = (const uint8_t *)cur - 0x10U;
                uintptr_t mod_base = *(const uintptr_t *)(ent + 0x30U);
                if (mod_base != 0U && mod_base != self_base) {
                    uint16_t byte_len = *(const uint16_t *)(ent + 0x48U);
                    const wchar_t *wbuf = *(const wchar_t * const *)(ent + 0x50U);
                    if (wbuf && byte_len > 0U) {
                        size_t wchars = (size_t)byte_len / 2U;
                        char path_a[1024];
                        size_t clen = (wchars < sizeof(path_a) - 1U) ? wchars : (sizeof(path_a) - 1U);
                        for (size_t j = 0U; j < clen; j++) {
                            path_a[j] = (wbuf[j] < 128U) ? (char)wbuf[j] : '?';
                        }
                        path_a[clen] = '\0';
                        if (vs_mem_contains_ci(path_a, clen, s_frida, VS_S_INST_FRIDA_LEN) ||
                            vs_mem_contains_ci(path_a, clen, s_gum, VS_S_INST_GUMJS_LEN) ||
                            vs_mem_contains_ci(path_a, clen, s_x64, VS_S_WIN_INST_X64DBG_LEN) ||
                            vs_mem_contains_ci(path_a, clen, s_scylla, VS_S_WIN_INST_SCYLLA_LEN) ||
                            vs_mem_contains_ci(path_a, clen, s_det, VS_S_WIN_INST_DETOURS_LEN) ||
                            vs_mem_contains_ci(path_a, clen, s_mh, VS_S_WIN_INST_MINHOOK_LEN)) {
                            detected = 1;
                        }
                        vs_secure_zero(path_a, sizeof(path_a));
                        if (detected) break;
                    }
                }
                cur = cur->Flink;
            }
            if (!detected && cur == head && seen > 0U) {
                scan_completed = 1;
            }
        }
    }

    vs_secure_zero(s_frida, sizeof(s_frida));
    vs_secure_zero(s_gum, sizeof(s_gum));
    vs_secure_zero(s_x64, sizeof(s_x64));
    vs_secure_zero(s_scylla, sizeof(s_scylla));
    vs_secure_zero(s_det, sizeof(s_det));
    vs_secure_zero(s_mh, sizeof(s_mh));
    return (!detected && scan_completed) ? VS_TOK_ANTI_INSTRUMENT : 0U;
}

static inline int vs_win_read_line_handle(HANDLE h, char *out, size_t max_len) {
    if (!h || h == INVALID_HANDLE_VALUE || !out || max_len < 2U || max_len > (size_t)INT_MAX) return -1;
    size_t n = 0U;
    int got_any = 0;
    int saw_cr = 0;
    int saw_newline = 0;
    size_t total_read = 0U;
    size_t read_limit = max_len + 1U;

    while (total_read < read_limit) {
        char ch = 0;
        DWORD rd = 0U;
        BOOL ok = ReadFile(h, &ch, 1U, &rd, NULL);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) break;
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (rd == 0U) break;
        got_any = 1;
        total_read++;
        if (ch == '\0') {
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\n') {
            saw_newline = 1;
            break;
        }
        if (saw_cr) {
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\r') {
            saw_cr = 1;
            continue;
        }
        if (n >= max_len - 1U) {
            vs_secure_zero(out, max_len);
            return -1;
        }
        out[n++] = ch;
    }
    if (!got_any || (saw_cr && !saw_newline) || (!saw_newline && total_read >= read_limit)) {
        vs_secure_zero(out, max_len);
        return -1;
    }
    out[n] = '\0';
    return (int)n;
}

static inline int vs_win_write_all_handle(HANDLE h, const char *buf, size_t len) {
    if (!h || h == INVALID_HANDLE_VALUE) return -1;
    size_t done = 0U;
    while (done < len) {
        DWORD chunk = (len - done > 0x10000U) ? 0x10000U : (DWORD)(len - done);
        DWORD wr = 0U;
        if (!WriteFile(h, buf + done, chunk, &wr, NULL) || wr == 0U) return -1;
        done += (size_t)wr;
    }
    return 0;
}

static inline size_t vs_fmt_i32(char *dst, size_t cap, int val) {
    if (!dst || cap == 0U) return 0U;
    char rev[16];
    size_t rlen = 0U;
    uint32_t mag;
    size_t pos = 0U;
    if (val < 0) {
        if (pos >= cap) return 0U;
        dst[pos++] = '-';
        mag = (uint32_t)(-(int64_t)val);
    } else {
        mag = (uint32_t)val;
    }
    do {
        rev[rlen++] = (char)('0' + (mag % 10U));
        mag /= 10U;
    } while (mag > 0U && rlen < sizeof(rev));
    while (rlen > 0U && pos < cap) {
        dst[pos++] = rev[--rlen];
    }
    return pos;
}

static inline void vs_append_bytes(char *dst, size_t cap, size_t *pos, const char *src, size_t n) {
    if (!dst || !pos || *pos >= cap) return;
    size_t avail = cap - *pos;
    size_t take = (n < avail) ? n : avail;
    if (take > 0U) {
        memcpy(dst + *pos, src, take);
        *pos += take;
    }
}

typedef struct {
    uintptr_t offset;
    uintptr_t flags;
} vs_cfg_target_info_t;

typedef BOOL (WINAPI *vs_set_valid_call_targets_fn)(HANDLE, PVOID, SIZE_T, ULONG, vs_cfg_target_info_t *);

static VS_WIN_NO_CFG BOOL vs_win_call_set_cfg_targets(
    vs_set_valid_call_targets_fn fn,
    HANDLE proc,
    PVOID base,
    SIZE_T region_size,
    ULONG count,
    vs_cfg_target_info_t *info
) {
    return fn(proc, base, region_size, count, info);
}

static inline void vs_win_mark_cfg_valid_target(void *base, size_t region_size, size_t entry_offset) {
    char s_kb[24], s_cfg[32];
    VS_DECODE_STR(s_kb, WIN_DLL_KERNELBASE);
    VS_DECODE_STR(s_cfg, WIN_API_SET_CFG_TARGETS);
    HMODULE kb = GetModuleHandleA(s_kb);
    if (kb) {
        vs_set_valid_call_targets_fn fn = (vs_set_valid_call_targets_fn)(uintptr_t)GetProcAddress(kb, s_cfg);
        if (fn) {
            vs_cfg_target_info_t info;
            info.offset = (uintptr_t)entry_offset;
            info.flags = (uintptr_t)1U; /* CFG_CALL_TARGET_VALID */
            (void)vs_win_call_set_cfg_targets(fn, GetCurrentProcess(), base, region_size, 1U, &info);
        }
    }
    vs_secure_zero(s_kb, sizeof(s_kb));
    vs_secure_zero(s_cfg, sizeof(s_cfg));
}

static inline void vs_compute_guard_digest_hex(
    uint32_t policy_flags,
    uint32_t tok_preload,
    uint32_t tok_dbg_pre,
    uint32_t tok_inst,
    uint32_t tok_rodata,
    uint32_t tok_enc_text,
    uint32_t tok_stdin,
    uint32_t tok_dbg_post,
    char out_hex[65]
) {
    uint8_t msg[32];
    vs_put_u32_le(msg + 0U,  policy_flags);
    vs_put_u32_le(msg + 4U,  tok_preload);
    vs_put_u32_le(msg + 8U,  tok_dbg_pre);
    vs_put_u32_le(msg + 12U, tok_inst);
    vs_put_u32_le(msg + 16U, tok_rodata);
    vs_put_u32_le(msg + 20U, tok_enc_text);
    vs_put_u32_le(msg + 24U, tok_stdin);
    vs_put_u32_le(msg + 28U, tok_dbg_post);

    uint8_t digest[32];
    vs_sha256(msg, sizeof(msg), digest);
    vs_hex_encode(digest, 32U, out_hex);
    vs_secure_zero(msg, sizeof(msg));
    vs_secure_zero(digest, sizeof(digest));
}

#endif /* _WIN32 */
#endif /* VIBESLAYER_WIN_GUARDS_H */
