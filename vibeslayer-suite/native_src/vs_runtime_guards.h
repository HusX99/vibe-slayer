#ifndef VIBESLAYER_RUNTIME_GUARDS_H
#define VIBESLAYER_RUNTIME_GUARDS_H

#ifdef __linux__

#include <elf.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "vs_util.h"
#include "vs_syscall.h"
#include "vibeslayer.h"

extern const Elf64_Ehdr __ehdr_start;
extern char **environ;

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

static volatile uint32_t vs_preinit_env_ok = 0U;
static volatile uint32_t vs_preinit_ran = 0U;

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
    if (needle_len == 0U || hay_len < needle_len) return 0;
    for (size_t i = 0U; i + needle_len <= hay_len; i++) {
        size_t j = 0U;
        while (j < needle_len && vs_ascii_lower(hay[i + j]) == vs_ascii_lower(needle[j])) {
            j++;
        }
        if (j == needle_len) return 1;
    }
    return 0;
}

static inline void vs_emit_err_obf(const uint8_t *enc, size_t len, uint32_t key, uint8_t mul, uint8_t add) {
    char tmp[96];
    if (len >= sizeof(tmp)) return;
#if VS_OBF_STRINGS
    vs_deobf_str_ex(tmp, enc, len, key, mul, add);
#else
    (void)key; (void)mul; (void)add;
    memcpy(tmp, enc, len);
    tmp[len] = '\0';
#endif
    (void)vs_sys_write_all_fd(2, tmp, len);
    vs_secure_zero(tmp, sizeof(tmp));
}

#define VS_EMIT_ERR(name) \
    vs_emit_err_obf(VS_S_##name, VS_S_##name##_LEN, VS_S_##name##_KEY, VS_S_##name##_MUL, VS_S_##name##_ADD)

static inline int vs_is_hostile_env_entry(const char *entry, size_t entry_len) {
    char p1[32], p2[32], p3[32], p4[32], p5[32], p6[32], p7[32], p8[32], p9[32];
    VS_DECODE_STR(p1, ENV_LD_PRELOAD);
    VS_DECODE_STR(p2, ENV_LD_AUDIT);
    VS_DECODE_STR(p3, ENV_LD_DEBUG);
    VS_DECODE_STR(p4, ENV_LD_DYNAMIC_WEAK);
    VS_DECODE_STR(p5, ENV_LD_PROFILE);
    VS_DECODE_STR(p6, ENV_LD_ORIGIN_PATH);
    VS_DECODE_STR(p7, ENV_GCONV_PATH);
    VS_DECODE_STR(p8, ENV_GLIBC_TUNABLES);
    VS_DECODE_STR(p9, ENV_LD_LIBRARY_PATH);

    const char *prefixes[9] = { p1, p2, p3, p4, p5, p6, p7, p8, p9 };
    const size_t lens[9] = {
        VS_S_ENV_LD_PRELOAD_LEN,
        VS_S_ENV_LD_AUDIT_LEN,
        VS_S_ENV_LD_DEBUG_LEN,
        VS_S_ENV_LD_DYNAMIC_WEAK_LEN,
        VS_S_ENV_LD_PROFILE_LEN,
        VS_S_ENV_LD_ORIGIN_PATH_LEN,
        VS_S_ENV_GCONV_PATH_LEN,
        VS_S_ENV_GLIBC_TUNABLES_LEN,
        VS_S_ENV_LD_LIBRARY_PATH_LEN
    };

    /* Always block injection/tunable vars; block LD_LIBRARY_PATH too under paranoid/fortress. */
    size_t limit = ((VS_POLICY_FLAGS & VS_POL_ANTI_INSTRUMENT) != 0U) ? 9U : 8U;
    int hit = 0;
    for (size_t i = 0U; i < limit; i++) {
        if (entry_len > lens[i] + 1U && memcmp(entry, prefixes[i], lens[i]) == 0 && entry[lens[i]] == '=') {
            hit = 1;
            break;
        }
    }
    vs_secure_zero(p1, sizeof(p1));
    vs_secure_zero(p2, sizeof(p2));
    vs_secure_zero(p3, sizeof(p3));
    vs_secure_zero(p4, sizeof(p4));
    vs_secure_zero(p5, sizeof(p5));
    vs_secure_zero(p6, sizeof(p6));
    vs_secure_zero(p7, sizeof(p7));
    vs_secure_zero(p8, sizeof(p8));
    vs_secure_zero(p9, sizeof(p9));
    return hit;
}

/*
 * Scan raw kernel `/proc/self/environ` BEFORE `PR_SET_DUMPABLE=0` (after dumpable=0,
 * Linux re-owns `/proc/self/environ` to root:root 0400). Fails CLOSED on open/read error.
 * Returns 1 if clean, 0 if hostile entry detected or unreadable.
 */
static inline int vs_scan_proc_environ_clean(void) {
    char env_path[32];
    VS_DECODE_STR(env_path, PROC_ENVIRON);
    long fd = vs_sys_openat(AT_FDCWD, env_path, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(env_path, sizeof(env_path));
    if (fd < 0L) {
        return 0;
    }

    char buf[4096];
    char entry_head[64];
    size_t head_len = 0U;
    size_t entry_total = 0U;
    int poisoned = 0;

    for (;;) {
        long n = vs_sys_read((int)fd, buf, sizeof(buf));
        if (n < 0L) {
            if (n == -EINTR) continue;
            poisoned = 1;
            break;
        }
        if (n == 0L) break;
        for (size_t i = 0U; i < (size_t)n; i++) {
            char c = buf[i];
            if (c == '\0') {
                if (entry_total > 0U) {
                    /* All checked prefixes are <= 16 bytes + '=' + 1 value byte <= 63 bytes. */
                    size_t chk_len = (entry_total < sizeof(entry_head)) ? entry_total : (sizeof(entry_head) - 1U);
                    entry_head[chk_len] = '\0';
                    if (vs_is_hostile_env_entry(entry_head, entry_total)) {
                        poisoned = 1;
                        break;
                    }
                }
                head_len = 0U;
                entry_total = 0U;
            } else {
                if (head_len < sizeof(entry_head) - 1U) {
                    entry_head[head_len++] = c;
                }
                entry_total++;
            }
        }
        if (poisoned) break;
    }
    if (!poisoned && entry_total > 0U) {
        size_t chk_len = (entry_total < sizeof(entry_head)) ? entry_total : (sizeof(entry_head) - 1U);
        entry_head[chk_len] = '\0';
        if (vs_is_hostile_env_entry(entry_head, entry_total)) {
            poisoned = 1;
        }
    }

    (void)vs_sys_close((int)fd);
    vs_secure_zero(buf, sizeof(buf));
    vs_secure_zero(entry_head, sizeof(entry_head));
    return poisoned ? 0 : 1;
}

static inline void vs_guard_early_lockdown(void) {
    (void)vs_sys_prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
    (void)vs_sys_prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL);
    (void)vs_sys_disable_core_dumps();
}

/*
 * Executed from `.preinit_array` BEFORE any `LD_PRELOAD` shared-library constructor
 * AND BEFORE Rust std's priority-99 `really_init` constructor!
 * Scans `/proc/self/environ` while still readable, immediately terminates with exit 4
 * if hostile LD_* injection is present (so `LD_PRELOAD` constructors never run),
 * then locks down `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and `RLIMIT_CORE=0`.
 */
static void vs_preinit_lockdown(void) {
    if (vs_preinit_ran) return;
    vs_preinit_ran = 1U;
    (void)vs_sys_disable_core_dumps();
    (void)vs_sys_prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL);
    if ((VS_POLICY_FLAGS & VS_POL_ANTI_PRELOAD) != 0U) {
        int clean = vs_scan_proc_environ_clean();
        if (!clean) {
            (void)vs_sys_prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
            VS_EMIT_ERR(ERR_SECURITY);
            vs_sys_exit_group(4);
        }
        vs_preinit_env_ok = VS_TOK_ANTI_PRELOAD;
    }
    (void)vs_sys_prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
}

static inline int vs_ptr_in_own_rx(uintptr_t addr) {
    const Elf64_Ehdr *eh = &__ehdr_start;
    if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0U) return 0;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const uint8_t *)eh + eh->e_phoff);
    uintptr_t first_vaddr = 0U;
    int have_first = 0;
    for (uint16_t i = 0U; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && ph[i].p_offset == 0U) {
            first_vaddr = (uintptr_t)ph[i].p_vaddr;
            have_first = 1;
            break;
        }
    }
    if (!have_first) return 0;
    uintptr_t load_bias = (uintptr_t)eh - first_vaddr;
    for (uint16_t i = 0U; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X) != 0U) {
            if (ph[i].p_filesz > ph[i].p_memsz) return 0;
            uintptr_t s = load_bias + (uintptr_t)ph[i].p_vaddr;
            size_t len = (size_t)ph[i].p_filesz;
            if (s > UINTPTR_MAX - len) return 0;
            uintptr_t e = s + len;
            if (addr >= s && addr < e) return 1;
        }
    }
    return 0;
}

/*
 * Measure all live PT_LOAD PF_X segments (`rx_hash`) and pure PT_LOAD PF_R segments (`ro_hash`)
 * from `&__ehdr_start`, excluding `[exclude_ptr, exclude_ptr + exclude_len)`.
 */
static inline int vs_measure_elf_segments(
    const void *exclude_ptr,
    size_t exclude_len,
    uint8_t rx_hash[32],
    uint8_t ro_hash[32],
    int compute_ro
) {
    const Elf64_Ehdr *eh = &__ehdr_start;
    if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0U) {
        return -1;
    }
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const uint8_t *)eh + eh->e_phoff);
    uintptr_t first_vaddr = 0U;
    int have_first = 0;
    for (uint16_t i = 0U; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && ph[i].p_offset == 0U) {
            first_vaddr = (uintptr_t)ph[i].p_vaddr;
            have_first = 1;
            break;
        }
    }
    if (!have_first) return -1;
    uintptr_t load_bias = (uintptr_t)eh - first_vaddr;

    const uint8_t *rx_ptrs[64];
    size_t rx_lens[64];
    size_t rx_count = 0U;

    const uint8_t *ro_ptrs[128];
    size_t ro_lens[128];
    size_t ro_count = 0U;

    uintptr_t ex_start = (uintptr_t)exclude_ptr;
    uintptr_t ex_end = 0U;
    if (exclude_ptr && exclude_len > 0U) {
        if (ex_start > UINTPTR_MAX - exclude_len) return -1;
        ex_end = ex_start + exclude_len;
    }

    for (uint16_t i = 0U; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_filesz == 0U) continue;
        if (ph[i].p_filesz > ph[i].p_memsz) return -1;
        uintptr_t seg_start = load_bias + (uintptr_t)ph[i].p_vaddr;
        size_t seg_len = (size_t)ph[i].p_filesz;
        if (seg_start > UINTPTR_MAX - seg_len) return -1;
        uintptr_t seg_end = seg_start + seg_len;

        if ((ph[i].p_flags & PF_X) != 0U) {
            if (rx_count >= 64U) return -1;
            rx_ptrs[rx_count] = (const uint8_t *)seg_start;
            rx_lens[rx_count] = seg_len;
            rx_count++;
        } else if (compute_ro && ((ph[i].p_flags & (PF_R | PF_W | PF_X)) == PF_R)) {
            if (ex_end > ex_start && ex_end > seg_start && ex_start < seg_end) {
                if (ex_start > seg_start) {
                    if (ro_count >= 128U) return -1;
                    ro_ptrs[ro_count] = (const uint8_t *)seg_start;
                    ro_lens[ro_count] = (size_t)(ex_start - seg_start);
                    ro_count++;
                }
                if (ex_end < seg_end) {
                    if (ro_count >= 128U) return -1;
                    ro_ptrs[ro_count] = (const uint8_t *)ex_end;
                    ro_lens[ro_count] = (size_t)(seg_end - ex_end);
                    ro_count++;
                }
            } else {
                if (ro_count >= 128U) return -1;
                ro_ptrs[ro_count] = (const uint8_t *)seg_start;
                ro_lens[ro_count] = seg_len;
                ro_count++;
            }
        }
    }

    if (rx_count == 0U) return -1;
    if (vs_sha256_iovec(rx_ptrs, rx_lens, rx_count, rx_hash) != 0) return -1;

    if (compute_ro) {
        if (ro_count == 0U) return -1;
        if (vs_sha256_iovec(ro_ptrs, ro_lens, ro_count, ro_hash) != 0) return -1;
    } else {
        memset(ro_hash, 0, 32U);
    }
    return 0;
}

/*
 * Verify `PT_DYNAMIC` integrity inside the RW segment:
 * - Reject injected DT_RPATH / DT_RUNPATH / DT_AUDIT / DT_DEPAUDIT entries.
 * - Verify EVERY pointer in DT_PREINIT_ARRAY / DT_INIT_ARRAY / DT_FINI_ARRAY resolves strictly
 *   inside our own PIE `PT_LOAD PF_X` segments (zero injected foreign initializers).
 */
static inline int vs_verify_dynamic_and_init_arrays(void) {
    const Elf64_Ehdr *eh = &__ehdr_start;
    if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0U) return 0;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const uint8_t *)eh + eh->e_phoff);
    uintptr_t first_vaddr = 0U;
    int have_first = 0;
    int has_interp = 0;
    const Elf64_Phdr *dyn_ph = NULL;
    for (uint16_t i = 0U; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && ph[i].p_offset == 0U && !have_first) {
            first_vaddr = (uintptr_t)ph[i].p_vaddr;
            have_first = 1;
        }
        if (ph[i].p_type == PT_INTERP) {
            has_interp = 1;
        }
        if (ph[i].p_type == PT_DYNAMIC) {
            dyn_ph = &ph[i];
        }
    }
    if (!have_first) return 0;
    if (!dyn_ph) return has_interp ? 0 : 1;
    uintptr_t load_bias = (uintptr_t)eh - first_vaddr;
    const Elf64_Dyn *dyn = (const Elf64_Dyn *)(load_bias + (uintptr_t)dyn_ph->p_vaddr);
    size_t max_entries = (size_t)(dyn_ph->p_filesz / sizeof(Elf64_Dyn));

    uintptr_t preinit_arr = 0U, init_arr = 0U, fini_arr = 0U;
    size_t preinit_sz = 0U, init_sz = 0U, fini_sz = 0U;

    for (size_t i = 0U; i < max_entries; i++) {
        Elf64_Sxword tag = dyn[i].d_tag;
        if (tag == DT_NULL) break;
        if (tag == DT_RPATH || tag == DT_RUNPATH || tag == 0x6ffffefc || tag == 0x6ffffefb) {
            return 0;
        }
        if (tag == DT_PREINIT_ARRAY) preinit_arr = (uintptr_t)dyn[i].d_un.d_ptr;
        else if (tag == DT_PREINIT_ARRAYSZ) preinit_sz = (size_t)dyn[i].d_un.d_val;
        else if (tag == DT_INIT_ARRAY) init_arr = (uintptr_t)dyn[i].d_un.d_ptr;
        else if (tag == DT_INIT_ARRAYSZ) init_sz = (size_t)dyn[i].d_un.d_val;
        else if (tag == DT_FINI_ARRAY) fini_arr = (uintptr_t)dyn[i].d_un.d_ptr;
        else if (tag == DT_FINI_ARRAYSZ) fini_sz = (size_t)dyn[i].d_un.d_val;
    }

    /* On glibc PIE, d_ptr in PT_DYNAMIC may already be relocated or un-relocated; accept either if in own RW. */
    const uintptr_t arrs[3] = { preinit_arr, init_arr, fini_arr };
    const size_t szs[3] = { preinit_sz, init_sz, fini_sz };
    for (size_t k = 0U; k < 3U; k++) {
        if (arrs[k] == 0U || szs[k] == 0U) continue;
        if ((szs[k] % sizeof(uintptr_t)) != 0U || szs[k] > 4096U) return 0;
        uintptr_t base = (arrs[k] < load_bias) ? (load_bias + arrs[k]) : arrs[k];
        const uintptr_t *fns = (const uintptr_t *)base;
        size_t cnt = szs[k] / sizeof(uintptr_t);
        for (size_t j = 0U; j < cnt; j++) {
            uintptr_t fp = fns[j];
            if (fp == 0U || fp == (uintptr_t)-1) continue;
            if (!vs_ptr_in_own_rx(fp)) return 0;
        }
    }
    return 1;
}

typedef struct {
    int valid;
    unsigned long dev_maj;
    unsigned long dev_min;
    uint64_t ino;
} vs_self_exe_id_t;

static inline vs_self_exe_id_t vs_stat_self_exe(void) {
    vs_self_exe_id_t id = { 0, 0UL, 0UL, 0ULL };
    char exe_path[32];
    VS_DECODE_STR(exe_path, PROC_EXE);
    long efd = vs_sys_openat(AT_FDCWD, exe_path, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(exe_path, sizeof(exe_path));
    if (efd < 0L) return id;
    struct stat st;
    int rc = fstat((int)efd, &st);
    (void)vs_sys_close((int)efd);
    if (rc == 0 && st.st_ino != 0) {
        id.valid = 1;
        id.dev_maj = (unsigned long)major(st.st_dev);
        id.dev_min = (unsigned long)minor(st.st_dev);
        id.ino = (uint64_t)st.st_ino;
    }
    return id;
}

static inline int vs_parse_hex_ul(const char *s, size_t len, size_t *pos, unsigned long *out) {
    size_t i = *pos;
    unsigned long v = 0UL;
    int digits = 0;
    while (i < len) {
        int d = vs_hex_nibble(s[i]);
        if (d < 0) break;
        if (v > (ULONG_MAX >> 4)) return 0;
        v = (v << 4) | (unsigned long)d;
        digits = 1;
        i++;
    }
    if (!digits) return 0;
    *pos = i;
    *out = v;
    return 1;
}

static inline int vs_parse_dec_u64(const char *s, size_t len, size_t *pos, uint64_t *out) {
    size_t i = *pos;
    uint64_t v = 0ULL;
    int digits = 0;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return 0;
        v = v * 10ULL + d;
        digits = 1;
        i++;
    }
    if (!digits) return 0;
    *pos = i;
    *out = v;
    return 1;
}

/*
 * Match a `/proc/self/maps` line against our own running executable by `(dev_maj, dev_min, ino)`.
 * Handles binary replacement during startup (` (deleted)`) and escaped pathname characters cleanly.
 */
static inline int vs_maps_line_is_self_exe(const char *line, size_t line_len, const vs_self_exe_id_t *self_id) {
    if (!self_id || !self_id->valid) return 0;
    size_t p = 0U;
    /* Skip 3 space-delimited fields: addr-range, perms, offset */
    for (int col = 0; col < 3; col++) {
        while (p < line_len && line[p] != ' ') p++;
        while (p < line_len && line[p] == ' ') p++;
    }
    unsigned long maj = 0UL, min = 0UL;
    if (!vs_parse_hex_ul(line, line_len, &p, &maj)) return 0;
    if (p >= line_len || line[p] != ':') return 0;
    p++;
    if (!vs_parse_hex_ul(line, line_len, &p, &min)) return 0;
    if (p >= line_len || line[p] != ' ') return 0;
    while (p < line_len && line[p] == ' ') p++;
    uint64_t ino = 0ULL;
    if (!vs_parse_dec_u64(line, line_len, &p, &ino)) return 0;
    if (p < line_len && line[p] != ' ') return 0;
    return (ino != 0ULL && ino == self_id->ino && maj == self_id->dev_maj && min == self_id->dev_min);
}

static inline int vs_is_allowed_system_dso_path(const char *p, size_t plen) {
    if (plen == 0U || p[0] != '/') return 1; /* anonymous / [vdso] / [heap] / [stack] */

    /* Must reside in a trusted system library directory (rejects /tmp, /dev/shm, cwd, etc.). */
    int trusted_dir = 0;
    if ((plen > 5U && memcmp(p, "/lib/", 5U) == 0) ||
        (plen > 7U && memcmp(p, "/lib64/", 7U) == 0) ||
        (plen > 9U && memcmp(p, "/usr/lib/", 9U) == 0) ||
        (plen > 11U && memcmp(p, "/usr/lib64/", 11U) == 0) ||
        (plen > 11U && memcmp(p, "/nix/store/", 11U) == 0)) {
        trusted_dir = 1;
    }
    if (!trusted_dir) return 0;

    /* Find basename after final '/' */
    size_t slash = plen;
    while (slash > 0U && p[slash - 1U] != '/') slash--;
    const char *base = p + slash;
    size_t blen = plen - slash;

    /* Allow ONLY the exact C/math/pthread/dl/gcc/ld runtime DSOs needed by VibeSlayer stubs. */
    if ((blen >= 7U && memcmp(base, "libc.so", 7U) == 0) ||
        (blen >= 5U && memcmp(base, "libc-", 5U) == 0) ||
        (blen >= 7U && memcmp(base, "libm.so", 7U) == 0) ||
        (blen >= 5U && memcmp(base, "libm-", 5U) == 0) ||
        (blen >= 10U && memcmp(base, "libpthread", 10U) == 0) ||
        (blen >= 8U && memcmp(base, "libdl.so", 8U) == 0) ||
        (blen >= 6U && memcmp(base, "libdl-", 6U) == 0) ||
        (blen >= 11U && memcmp(base, "libgcc_s.so", 11U) == 0) ||
        (blen >= 8U && memcmp(base, "ld-linux", 8U) == 0) ||
        (blen >= 7U && memcmp(base, "ld-musl", 7U) == 0) ||
        (blen >= 5U && memcmp(base, "ld-2.", 5U) == 0)) {
        return 1;
    }
    return 0;
}

/*
 * Check:
 * 1. `.preinit_array` raw `/proc/self/environ` scan passed (`vs_preinit_env_ok == VS_TOK_ANTI_PRELOAD`).
 * 2. Current `environ` has no hostile entries.
 * 3. Critical crypto & main function pointers lie strictly inside own `PT_LOAD PF_X`.
 * 4. `PT_DYNAMIC` has no DT_RPATH/DT_RUNPATH/DT_AUDIT and all init/preinit/fini array entries are in own `PF_X`.
 * 5. `/proc/self/exe` is NOT `ld-linux*` / `ld-musl*` (blocks `ld.so --preload evil.so`!).
 * 6. Every file-backed executable mapping in `/proc/self/maps` matches either the running executable's
 *    `(dev, ino)` identity or the strict system runtime DSO allowlist (blocks `--preload`, `/etc/ld.so.preload`,
 *    `unsetenv`, and shadow `LD_LIBRARY_PATH` even if the binary was replaced during startup!).
 */
static inline uint32_t vs_guard_anti_preload(const uintptr_t *fn_ptrs, size_t fn_count) {
    if (vs_preinit_env_ok != VS_TOK_ANTI_PRELOAD) {
        return 0U;
    }
    for (size_t i = 0U; i < fn_count; i++) {
        if (!vs_ptr_in_own_rx(fn_ptrs[i])) {
            return 0U;
        }
    }
    if (!vs_verify_dynamic_and_init_arrays()) {
        return 0U;
    }
    if (environ) {
        for (char **ep = environ; *ep != NULL; ep++) {
            if (vs_is_hostile_env_entry(*ep, strlen(*ep))) {
                return 0U;
            }
        }
    }

    /* Resolve /proc/self/exe and reject direct invocation via ld-linux / ld-musl (`ld.so --preload`). */
    char exe_link[32];
    VS_DECODE_STR(exe_link, PROC_EXE);
    char self_exe[4096];
    long rlen = vs_sys_readlinkat(AT_FDCWD, exe_link, self_exe, sizeof(self_exe) - 1U);
    vs_secure_zero(exe_link, sizeof(exe_link));
    if (rlen <= 0L || (size_t)rlen >= sizeof(self_exe)) {
        vs_secure_zero(self_exe, sizeof(self_exe));
        return 0U;
    }
    self_exe[(size_t)rlen] = '\0';
    size_t self_len = (size_t)rlen;

    size_t eslash = self_len;
    while (eslash > 0U && self_exe[eslash - 1U] != '/') eslash--;
    const char *ebase = self_exe + eslash;
    size_t eblen = self_len - eslash;
    int is_ld_invoked =
        ((eblen >= 8U && memcmp(ebase, "ld-linux", 8U) == 0) ||
         (eblen >= 7U && memcmp(ebase, "ld-musl", 7U) == 0) ||
         (eblen >= 5U && memcmp(ebase, "ld-2.", 5U) == 0));
    vs_secure_zero(self_exe, sizeof(self_exe));
    if (is_ld_invoked) {
        return 0U;
    }

    vs_self_exe_id_t self_id = vs_stat_self_exe();
    if (!self_id.valid) {
        return 0U;
    }

    /* Audit all executable file-backed mappings in /proc/self/maps against self (dev, ino) or strict DSO allowlist. */
    char maps_path[32];
    VS_DECODE_STR(maps_path, PROC_MAPS);
    long fd = vs_sys_openat(AT_FDCWD, maps_path, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(maps_path, sizeof(maps_path));
    if (fd < 0L) {
        return 0U;
    }

    char rbuf[4096];
    char line[4352];
    size_t line_len = 0U;
    int line_overflow = 0;
    int rejected = 0;

    for (;;) {
        long n = vs_sys_read((int)fd, rbuf, sizeof(rbuf));
        if (n < 0L) {
            if (n == -EINTR) continue;
            rejected = 1;
            break;
        }
        if (n == 0L) break;
        for (size_t i = 0U; i < (size_t)n; i++) {
            if (rbuf[i] == '\n') {
                if (line_overflow) {
                    rejected = 1;
                    break;
                }
                /* Check permissions column: only audit executable mappings */
                size_t sp = 0U;
                while (sp < line_len && line[sp] != ' ') sp++;
                int is_exec = (sp + 4U <= line_len && line[sp + 3U] == 'x');
                if (is_exec && !vs_maps_line_is_self_exe(line, line_len, &self_id)) {
                    size_t path_pos = sp;
                    while (path_pos < line_len && line[path_pos] != '/') path_pos++;
                    if (path_pos < line_len) {
                        if (!vs_is_allowed_system_dso_path(line + path_pos, line_len - path_pos)) {
                            rejected = 1;
                            break;
                        }
                    }
                }
                line_len = 0U;
                line_overflow = 0;
            } else if (line_len < sizeof(line) - 1U) {
                line[line_len++] = rbuf[i];
            } else {
                line_overflow = 1;
            }
        }
        if (rejected) break;
    }
    if (!rejected && (line_overflow || line_len > 0U)) {
        if (line_overflow) {
            rejected = 1;
        } else {
            size_t sp = 0U;
            while (sp < line_len && line[sp] != ' ') sp++;
            if (sp + 4U <= line_len && line[sp + 3U] == 'x' &&
                !vs_maps_line_is_self_exe(line, line_len, &self_id)) {
                size_t path_pos = sp;
                while (path_pos < line_len && line[path_pos] != '/') path_pos++;
                if (path_pos < line_len) {
                    if (!vs_is_allowed_system_dso_path(line + path_pos, line_len - path_pos)) {
                        rejected = 1;
                    }
                }
            }
        }
    }

    (void)vs_sys_close((int)fd);
    vs_secure_zero(rbuf, sizeof(rbuf));
    vs_secure_zero(line, sizeof(line));
    return rejected ? 0U : VS_TOK_ANTI_PRELOAD;
}

static inline int vs_read_proc_status(int *out_tracer_pid, int *out_seccomp) {
    char path_buf[32];
    char key_tracer[24];
    char key_seccomp[24];
    VS_DECODE_STR(path_buf, PROC_STATUS);
    VS_DECODE_STR(key_tracer, STATUS_TRACER_PID);
    VS_DECODE_STR(key_seccomp, STATUS_SECCOMP);

    long fd = vs_sys_openat(AT_FDCWD, path_buf, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(path_buf, sizeof(path_buf));
    if (fd < 0L) {
        vs_secure_zero(key_tracer, sizeof(key_tracer));
        vs_secure_zero(key_seccomp, sizeof(key_seccomp));
        return -1;
    }

    char buf[8192];
    size_t total = 0U;
    while (total < sizeof(buf) - 1U) {
        long n = vs_sys_read((int)fd, buf + total, (sizeof(buf) - 1U) - total);
        if (n < 0L) {
            if (n == -EINTR) continue;
            break;
        }
        if (n == 0L) break;
        total += (size_t)n;
    }
    (void)vs_sys_close((int)fd);
    buf[total] = '\0';

    int found_tracer = 0;
    int tracer_pid = -1;
    int seccomp = 0;

    size_t pos = 0U;
    while (pos < total) {
        size_t line_end = pos;
        while (line_end < total && buf[line_end] != '\n') line_end++;
        size_t line_len = line_end - pos;

        if (line_len >= VS_S_STATUS_TRACER_PID_LEN &&
            memcmp(buf + pos, key_tracer, VS_S_STATUS_TRACER_PID_LEN) == 0) {
            size_t p = pos + VS_S_STATUS_TRACER_PID_LEN;
            while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
                int val = 0;
                while (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
                    if (val < 100000000) val = val * 10 + (int)(buf[p] - '0');
                    p++;
                }
                tracer_pid = val;
                found_tracer = 1;
            }
        } else if (line_len >= VS_S_STATUS_SECCOMP_LEN &&
                   memcmp(buf + pos, key_seccomp, VS_S_STATUS_SECCOMP_LEN) == 0) {
            size_t p = pos + VS_S_STATUS_SECCOMP_LEN;
            while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
                seccomp = (int)(buf[p] - '0');
            }
        }
        pos = (line_end < total) ? (line_end + 1U) : total;
    }

    vs_secure_zero(buf, sizeof(buf));
    vs_secure_zero(key_tracer, sizeof(key_tracer));
    vs_secure_zero(key_seccomp, sizeof(key_seccomp));

    if (!found_tracer) return -1;
    *out_tracer_pid = tracer_pid;
    *out_seccomp = seccomp;
    return 0;
}

static inline uint32_t vs_guard_anti_debug(int do_ptrace, uint32_t pass_token) {
    int tracer_pid = -1;
    int seccomp = 0;
    if (vs_read_proc_status(&tracer_pid, &seccomp) != 0 || tracer_pid != 0) {
        return 0U;
    }
    if (do_ptrace) {
        long pr = vs_sys_ptrace(PTRACE_TRACEME, 0L, (void *)1, NULL);
        if (pr < 0L) {
            int tracer_pid2 = -1;
            int seccomp2 = 0;
            if (vs_read_proc_status(&tracer_pid2, &seccomp2) != 0 || tracer_pid2 != 0) {
                return 0U;
            }
            /* Only tolerate -EPERM / -ENOSYS when container seccomp BPF filter (2) blocks ptrace AND TracerPid==0. */
            if ((pr != -EPERM && pr != -ENOSYS) || seccomp2 != 2) {
                return 0U;
            }
        }
    }
    return pass_token;
}

static inline int vs_check_maps_line_hostile(
    const char *line,
    size_t line_len,
    const vs_self_exe_id_t *self_id,
    const char *s_frida,
    const char *s_gum,
    const char *s_vg,
    const char *s_pre,
    const char *s_gdb
) {
    /* Always reject ANY simultaneous write+execute mapping (`rwxp`, `rwxs`, `-wxp`, `-wxs`), regardless of file identity. */
    size_t sp = 0U;
    while (sp < line_len && line[sp] != ' ') sp++;
    if (sp + 4U <= line_len && line[sp + 2U] == 'w' && line[sp + 3U] == 'x') {
        return 1;
    }
    /* Skip marker substring matching on the executable's own (dev, ino) mappings so a benign install directory cannot false-positive. */
    if (vs_maps_line_is_self_exe(line, line_len, self_id)) {
        return 0;
    }
    size_t path_pos = sp;
    while (path_pos < line_len && line[path_pos] != '/') path_pos++;
    const char *scan_ptr = (path_pos < line_len) ? (line + path_pos) : line;
    size_t scan_len = (path_pos < line_len) ? (line_len - path_pos) : line_len;
    if (vs_mem_contains_ci(scan_ptr, scan_len, s_frida, VS_S_INST_FRIDA_LEN) ||
        vs_mem_contains_ci(scan_ptr, scan_len, s_gum, VS_S_INST_GUMJS_LEN) ||
        vs_mem_contains_ci(scan_ptr, scan_len, s_vg, VS_S_INST_VGPRELOAD_LEN) ||
        vs_mem_contains_ci(scan_ptr, scan_len, s_pre, VS_S_INST_LIBPRELOAD_LEN) ||
        vs_mem_contains_ci(scan_ptr, scan_len, s_gdb, VS_S_INST_GDBSERVER_LEN)) {
        return 1;
    }
    return 0;
}

/*
 * Scan `/proc/self/maps` line-by-line via raw syscalls (4352-byte buffer covering PATH_MAX + prefix;
 * fails closed on overflow) rejecting Frida/GumJS/Valgrind/gdbserver and any W+X mapping (`rwxp`/`rwxs`).
 */
static inline uint32_t vs_guard_anti_instrumentation(void) {
    char path_buf[32];
    char s_frida[16], s_gum[16], s_vg[16], s_pre[16], s_gdb[16];
    VS_DECODE_STR(path_buf, PROC_MAPS);
    VS_DECODE_STR(s_frida, INST_FRIDA);
    VS_DECODE_STR(s_gum, INST_GUMJS);
    VS_DECODE_STR(s_vg, INST_VGPRELOAD);
    VS_DECODE_STR(s_pre, INST_LIBPRELOAD);
    VS_DECODE_STR(s_gdb, INST_GDBSERVER);

    vs_self_exe_id_t self_id = vs_stat_self_exe();

    long fd = vs_sys_openat(AT_FDCWD, path_buf, O_RDONLY | O_CLOEXEC, 0U);
    vs_secure_zero(path_buf, sizeof(path_buf));
    if (fd < 0L) {
        vs_secure_zero(s_frida, sizeof(s_frida));
        vs_secure_zero(s_gum, sizeof(s_gum));
        vs_secure_zero(s_vg, sizeof(s_vg));
        vs_secure_zero(s_pre, sizeof(s_pre));
        vs_secure_zero(s_gdb, sizeof(s_gdb));
        return 0U;
    }

    char rbuf[4096];
    char line[4352];
    size_t line_len = 0U;
    int line_overflow = 0;
    int detected = 0;

    for (;;) {
        long n = vs_sys_read((int)fd, rbuf, sizeof(rbuf));
        if (n < 0L) {
            if (n == -EINTR) continue;
            detected = 1;
            break;
        }
        if (n == 0L) break;
        for (size_t i = 0U; i < (size_t)n; i++) {
            if (rbuf[i] == '\n') {
                if (line_overflow ||
                    vs_check_maps_line_hostile(line, line_len, &self_id, s_frida, s_gum, s_vg, s_pre, s_gdb)) {
                    detected = 1;
                    break;
                }
                line_len = 0U;
                line_overflow = 0;
            } else if (line_len < sizeof(line) - 1U) {
                line[line_len++] = rbuf[i];
            } else {
                line_overflow = 1;
            }
        }
        if (detected) break;
    }

    if (!detected && (line_overflow || line_len > 0U)) {
        if (line_overflow ||
            vs_check_maps_line_hostile(line, line_len, &self_id, s_frida, s_gum, s_vg, s_pre, s_gdb)) {
            detected = 1;
        }
    }

    (void)vs_sys_close((int)fd);
    vs_secure_zero(rbuf, sizeof(rbuf));
    vs_secure_zero(line, sizeof(line));
    vs_secure_zero(s_frida, sizeof(s_frida));
    vs_secure_zero(s_gum, sizeof(s_gum));
    vs_secure_zero(s_vg, sizeof(s_vg));
    vs_secure_zero(s_pre, sizeof(s_pre));
    vs_secure_zero(s_gdb, sizeof(s_gdb));

    return detected ? 0U : VS_TOK_ANTI_INSTRUMENT;
}

/*
 * Read one line (up to max_len-1 chars) byte-by-byte from raw fd without libc buffering.
 * Rejects overlong lines, embedded `\r`, and `\r`-flood DoS; strips only a single trailing `\r` before `\n`.
 */
static inline int vs_read_line_unbuffered(int fd, char *out, size_t max_len) {
    if (!out || max_len < 2U || max_len > (size_t)INT_MAX) return -1;
    size_t n = 0U;
    int got_any = 0;
    int saw_newline = 0;
    int saw_cr = 0;
    size_t total_read = 0U;
    size_t read_limit = max_len + 1U;

    while (total_read < read_limit) {
        char ch = 0;
        long r = vs_sys_read(fd, &ch, 1U);
        if (r < 0L) {
            if (r == -EINTR) continue;
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (r == 0L) break;
        got_any = 1;
        total_read++;
        if (ch == '\0') {
            /* Reject embedded NUL bytes so trailing garbage cannot hide after a 64-hex prefix. */
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\n') {
            saw_newline = 1;
            break;
        }
        if (saw_cr) {
            /* Reject embedded '\r' followed by non-'\n' data */
            vs_secure_zero(out, max_len);
            return -1;
        }
        if (ch == '\r') {
            saw_cr = 1;
            continue;
        }
        if (n >= max_len - 1U) {
            /* Reject overlong line rather than silently truncating */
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

static inline size_t vs_fmt_u32(char *dst, size_t cap, uint32_t val) {
    if (!dst || cap == 0U) return 0U;
    char rev[16];
    size_t rlen = 0U;
    size_t pos = 0U;
    do {
        rev[rlen++] = (char)('0' + (val % 10U));
        val /= 10U;
    } while (val > 0U && rlen < sizeof(rev));
    while (rlen > 0U && pos < cap) {
        dst[pos++] = rev[--rlen];
    }
    return pos;
}

static inline int vs_build_kdf_info(
    char *dst,
    size_t cap,
    const char *dom,
    size_t dom_len,
    const char *asset_id,
    size_t asset_len,
    const char rx_hex[65],
    const char ro_hex[65],
    const char guard_hex[65]
) {
    size_t total = dom_len + asset_len + 1U + 64U + 1U + 64U + 1U + 64U;
    if (!dst || total + 1U > cap) return -1;
    size_t p = 0U;
    memcpy(dst + p, dom, dom_len); p += dom_len;
    memcpy(dst + p, asset_id, asset_len); p += asset_len;
    dst[p++] = '|';
    memcpy(dst + p, rx_hex, 64U); p += 64U;
    dst[p++] = '|';
    memcpy(dst + p, ro_hex, 64U); p += 64U;
    dst[p++] = '|';
    memcpy(dst + p, guard_hex, 64U); p += 64U;
    dst[p] = '\0';
    return (int)p;
}

static inline void vs_append_bytes(char *dst, size_t cap, size_t *pos, const void *src, size_t len) {
    if (!dst || !pos || !src || *pos >= cap) return;
    size_t avail = cap - *pos;
    size_t n = (len <= avail) ? len : avail;
    if (n > 0U) {
        memcpy(dst + *pos, src, n);
        *pos += n;
    }
}

static inline int vs_is_child_strip_env(const char *e) {
    if (!e) return 1;
    size_t elen = strlen(e);
    if (vs_is_hostile_env_entry(e, elen)) return 1;

    char q1[16], q2[16], q3[16], q4[16], q5[16], q6[16], q7[16], q8[16];
    char q9[20], q10[16], q11[16], q12[24], q13[16];
    VS_DECODE_STR(q1, CENV_LD_);
    VS_DECODE_STR(q2, CENV_DYLD_);
    VS_DECODE_STR(q3, CENV_LOCPATH);
    VS_DECODE_STR(q4, CENV_HOSTALIASES);
    VS_DECODE_STR(q5, CENV_BASH_ENV);
    VS_DECODE_STR(q6, CENV_ENV);
    VS_DECODE_STR(q7, CENV_IFS);
    VS_DECODE_STR(q8, CENV_CDPATH);
    VS_DECODE_STR(q9, CENV_GLIBC_TUNABLES);
    VS_DECODE_STR(q10, CENV_MALLOC_);
    VS_DECODE_STR(q11, CENV_NLSPATH);
    VS_DECODE_STR(q12, CENV_RESOLV_HOST_CONF);
    VS_DECODE_STR(q13, CENV_GETCONF_DIR);

    const char *ps[13] = { q1, q2, q3, q4, q5, q6, q7, q8, q9, q10, q11, q12, q13 };
    const size_t ls[13] = {
        VS_S_CENV_LD__LEN,
        VS_S_CENV_DYLD__LEN,
        VS_S_CENV_LOCPATH_LEN,
        VS_S_CENV_HOSTALIASES_LEN,
        VS_S_CENV_BASH_ENV_LEN,
        VS_S_CENV_ENV_LEN,
        VS_S_CENV_IFS_LEN,
        VS_S_CENV_CDPATH_LEN,
        VS_S_CENV_GLIBC_TUNABLES_LEN,
        VS_S_CENV_MALLOC__LEN,
        VS_S_CENV_NLSPATH_LEN,
        VS_S_CENV_RESOLV_HOST_CONF_LEN,
        VS_S_CENV_GETCONF_DIR_LEN
    };
    int strip = 0;
    for (size_t i = 0U; i < 13U; i++) {
        if (elen >= ls[i] && memcmp(e, ps[i], ls[i]) == 0) {
            strip = 1;
            break;
        }
    }
    vs_secure_zero(q1, sizeof(q1));
    vs_secure_zero(q2, sizeof(q2));
    vs_secure_zero(q3, sizeof(q3));
    vs_secure_zero(q4, sizeof(q4));
    vs_secure_zero(q5, sizeof(q5));
    vs_secure_zero(q6, sizeof(q6));
    vs_secure_zero(q7, sizeof(q7));
    vs_secure_zero(q8, sizeof(q8));
    vs_secure_zero(q9, sizeof(q9));
    vs_secure_zero(q10, sizeof(q10));
    vs_secure_zero(q11, sizeof(q11));
    vs_secure_zero(q12, sizeof(q12));
    vs_secure_zero(q13, sizeof(q13));
    return strip;
}

#endif /* __linux__ */
#endif /* VIBESLAYER_RUNTIME_GUARDS_H */
